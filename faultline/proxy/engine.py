"""The decision engine. It joins the layers and holds no network code.

The proxy calls it with messages and PLC readings. The experiments call the very
same code with a simulated clock, which is why 30 runs take seconds.

    screen()  layer 1, trust and freshness: forward, refuse, or "needs a prediction"
    predict() layer 4, slow enough to run in a worker
    settle()  turns the prediction into a final answer
    poll()    layer 3 and the response, five times a second
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from typing import Any, Literal

from common.events import SeenRequest, make_event, measure
from common.modbus import DEVICE_BUSY, ILLEGAL_VALUE, Request
from common.registers import plc_registers
from common.site import Site
from faultline.physics.consequence import TRIP_NAMES, ConsequenceEngine, PlantState, Prediction
from faultline.physics.estimator import LevelEstimator
from faultline.physics.numbers import ShadowNumbers
from faultline.physics.replay import ReplayDetector
from faultline.proxy.policy import Mode, Policy
from faultline.proxy.response import COMPLAIN_S, RETRY_S, STATE_NAMES, Response
from faultline.proxy.rules import PARAMETER, Finding, Rules, is_burner_stop

REPORTING = "T1692.002"
POLL = ((0, 8), (1024, 8))   # the two blocks Faultline reads from the PLC: (start, count)
PLC_STARTING = 2         # status register: no reading from the field yet
LONGEST_GAP_S = 60.0     # a longer time without readings means that the computer slept, and the plant with it
AGREE_S = 5.0            # readings must agree this long before a person can confirm
STEAM_UP_S = 40.0        # after a start, the main steam valve needs this long to open
LAST_MOMENT_S = 90.0     # take the feed valve back from manual when a trip is this close
Event = dict[str, Any]
Write = tuple[int, list[int]]


@dataclass(frozen=True)
class PlcView:
    """One poll of the PLC: its readings, its outputs and its settings."""

    level: float
    pressure: float
    steam_flow: float
    feed_flow: float
    feed_valve_cmd: float
    burner_cmd: float
    status: float
    heartbeat: float
    pressure_sp: float
    level_sp: float
    feed_mode: float
    feed_manual: float
    burner_enable: float
    level_source: float
    level_estimate: float
    estimate_heartbeat: float

    @property
    def fingerprint(self) -> tuple[int, int, int, int]:
        return (round(self.level * 100), round(self.pressure * 100), round(self.steam_flow * 100),
                round(self.feed_flow * 100))

    def plant_state(self) -> PlantState:
        return PlantState(self.level, self.pressure, self.steam_flow, self.feed_flow, self.burner_cmd,
                          self.pressure_sp, self.level_sp, self.feed_mode, self.feed_manual, self.burner_enable,
                          self.status == 1)


@dataclass(frozen=True)
class Override:
    """Permission to send one dangerous command once. Two people agreed to it."""

    id: str
    device: str
    writes: Mapping[int, int]
    expires: float
    requested_by: str
    approved_by: str


@dataclass
class Screening:
    """The answer for one message."""

    decision: Literal["forward", "refuse", "predict"]
    verdict: str = "ok"                       # for the traffic screen
    code: int = 0
    rule: str = ""
    events: list[Event] = field(default_factory=list)
    state: PlantState | None = None
    writes: dict[str, float] = field(default_factory=dict)
    ticket: int = 0
    source: str = ""
    device: str = ""
    request: Request = field(default_factory=lambda: Request(0))
    raw: str = ""


@dataclass
class Turn:
    """What to do after one poll."""

    events: list[Event] = field(default_factory=list)
    writes: list[Write] = field(default_factory=list)


class Engine:
    fast: LevelEstimator
    slow: LevelEstimator

    def __init__(self, policy: Policy, digest: str, numbers: ShadowNumbers, site: Site,
                 mode: Mode | None = None, unfinished: bool = False):
        self.unfinished = unfinished           # did we stop in the middle of an incident?
        self.map, self.numbers, self.site = plc_registers(), numbers, site
        self.mode: Mode = mode or policy.starting_mode
        self.view: PlcView | None = None
        self.view_at = float("-inf")
        self.stops = 0                         # how many burner stops were let through so far
        self.overrides: list[Override] = []
        self.set_policy(policy, digest)
        self.response = Response(policy.response.untrusted_timeout_s)
        self.start_over()

    # ------------------------------------------------------------ settings

    def set_policy(self, policy: Policy, digest: str) -> None:
        """Swap to a new policy in one step. Checks in progress finish under the old one."""
        self.policy, self.digest = policy, digest
        self.rules = Rules(policy, self.site.label)
        rate = self.numbers.level_rate
        fast, slow = policy.physics.fast, policy.physics.slow
        level = self.slow.value if hasattr(self, "slow") else None
        error = policy.physics.model_error
        self.fast = LevelEstimator("fast", fast.gain, fast.threshold, fast.hold_s, rate, error, level)
        self.slow = LevelEstimator("slow", slow.gain, slow.threshold, slow.hold_s, rate, error, level)
        r, c = policy.replay, policy.consequence
        self.replay = ReplayDetector(r.memory_s, r.window_s, r.share, r.frozen_s)
        self.consequence = ConsequenceEngine(self.numbers, c.horizon_s, c.demand_spread, c.level_margin,
                                             c.pressure_margin)
        if hasattr(self, "response"):
            self.response.timeout_s = policy.response.untrusted_timeout_s

    def set_mode(self, mode: Mode, now: float, user: str) -> tuple[bool, str, list[Event]]:
        if not self.response.trusted:
            return False, ("Faultline is keeping the plant safe right now. Confirm the readings first, "
                           "then change the mode."), []
        if mode == self.mode:
            return True, f"The mode is already {mode}.", []
        old, self.mode = self.mode, mode
        self._flags()
        return True, f"The mode is now {mode}.", [self._event(
            now, type="system", layer="system", severity="warning" if mode == "off" else "info", action="logged",
            title="Protection switched off" if mode == "off" else f"Protection mode: {mode}",
            message=f"{user} changed the protection mode from {old} to {mode}.", user=user, data={"kind": "mode"})]

    def start_over(self) -> None:
        """Forget the past. Used at the start and after the simulated plant is reset."""
        self.response.clear()
        self.fast.reset()
        self.slow.reset()
        self.replay.reset()
        self.overrides.clear()
        self.polled_at: float | None = None
        self.agreeing_s = 0.0
        self.clean_s = 0.0
        self.was_tripped = False
        self.demand = self.numbers.normal_flow
        self.firing_s = float("inf")  # it has been running for long, unless we see it start
        self.valve_reported = False
        self._flags()

    def _flags(self) -> None:
        """In monitor mode nothing changes state, so remember what was already reported."""
        self.reported: set[str] = set()

    # ------------------------------------------------------------ messages

    def screen(self, source: str, request: Request, raw: str, now: float, ticket: int | None = None) -> Screening:
        """`ticket` is what self.stops was when the message arrived. It may have waited since then."""
        device, stop = self.site.name_of(source), is_burner_stop(request)
        s = Screening("forward", source=source, device=device, request=request, raw=raw,
                      ticket=self.stops if ticket is None else ticket)
        if self.mode == "off":
            s.verdict = "off"
        else:
            for finding in self.rules.check(source, device, request, now):
                if finding.refuse_with is not None:
                    return self._refuse(s, finding, now)
                s.events.append(self._alert(s, finding, now, "logged"))
                s.verdict, s.rule = "warned", finding.rule
        if stop:
            self.stops += 1
            s.verdict = "burner stop"
            return s
        if request.is_write and self.overtaken(s):
            return self.too_late(s, now)
        if self.mode == "off" or not request.is_write:
            return s

        if not self.response.trusted:
            return self._refuse(s, Finding(
                "S-01", "warning", "Command refused: readings are not trusted",
                f"{self.site.label(device)} tried to set {self.rules.describe(request)}. Faultline does not trust the "
                "readings, so nobody can tell what this command would do. Stopping the burner still works.",
                refuse_with=DEVICE_BUSY), now)
        if self.view is None or now - self.view_at > self.policy.timing.state_age_s:
            return self._refuse(s, Finding(
                "S-02", "warning", "Command refused: no fresh readings",
                f"{self.site.label(device)} tried to set {self.rules.describe(request)}, but the PLC has not answered for over "
                f"{self.policy.timing.state_age_s:g} seconds.", refuse_with=DEVICE_BUSY), now)
        s.decision = "predict"
        s.state = self.plant_state()
        s.writes = {self.map.by_address[a].name: self.map.by_address[a].decode(v) for a, v in request.writes.items()}
        return s

    def overtaken(self, s: Screening) -> bool:
        """Has a burner stop come after this command?"""
        return self.stops != s.ticket

    def too_late(self, s: Screening, now: float) -> Screening:
        """A burner stop overtakes everything. So a command that is older must not arrive after it.

        This holds in every mode. Without Faultline, the two would have arrived in the right order.
        """
        return self._refuse(s, Finding(
            "S-03", "warning", "Command refused: the burner was just stopped",
            f"{self.site.label(s.device)} tried to set {self.rules.describe(s.request)}, but a burner stop came after "
            "it. Send it again if it is still needed.", refuse_with=DEVICE_BUSY), now, always=True)

    def predict(self, state: PlantState, writes: Mapping[str, float]) -> Prediction:
        return self.consequence.judge(state, writes)

    def settle(self, s: Screening, prediction: Prediction | None, now: float) -> Screening:
        """Finish a command that needed a prediction. None means the check failed or was too slow."""
        s.decision = "forward"
        who, what = self.site.label(s.device), self.rules.describe(s.request)
        if prediction is None:
            return self._refuse(s, Finding(
                "F-01", "warning", "Command refused: the safety check failed",
                f"{who} tried to set {what}, but the check crashed or took longer than "
                f"{self.policy.timing.check_ms} ms. When in doubt, commands are refused.",
                refuse_with=DEVICE_BUSY), now)
        if self.overtaken(s):  # while we were thinking
            return self.too_late(s, now)
        if prediction.decision == "allow":
            return s
        extra: dict[str, Any] = {"evidence": self._prediction_evidence(prediction), "data": {"path": prediction.path}}
        if prediction.decision == "warn":
            s.events.append(self._alert(s, Finding("C-02", "warning", "Risky command let through",
                            f"{who} set {what}. {prediction.reason}", PARAMETER), now, "warned", **extra))
            s.verdict, s.rule = "warned", "C-02"
            return s
        if pass_ := self._use_override(s, now):
            s.events.append(self._alert(s, Finding("C-03", "warning", "Dangerous command sent with an override",
                            f"{who} set {what}. {prediction.reason} {pass_.requested_by} asked for it and "
                            f"{pass_.approved_by} approved it.", PARAMETER), now, "warned",
                            evidence=extra["evidence"], data={"path": prediction.path, "override": pass_.id}))
            s.verdict, s.rule = "override", "C-03"
            return s
        now_set = ", ".join(f"the {self.map[n].label} stays at {self.map[n].say(getattr(s.state, n))}" for n in s.writes)
        return self._refuse(s, Finding("C-01", "critical", "Dangerous command",
                            f"{who} ({s.source}) tried to set {what}. {prediction.reason} The PLC did not get "
                            f"it: {now_set}.", PARAMETER, ILLEGAL_VALUE), now, **extra)

    def wrote(self, writes: Mapping[int, int]) -> None:
        """The PLC accepted a write. Remember it now, because the next command may come before the next poll."""
        if self.view:
            known = {self.map.by_address[a].name: self.map.by_address[a].decode(v)
                     for a, v in writes.items() if a in self.map.by_address}
            self.view = replace(self.view, **known)

    def malformed(self, source: str, reason: str, raw: str, now: float) -> list[Event]:
        """R-01. The connection closes in every mode; only the alert depends on the mode."""
        if self.mode == "off":
            return []
        s = Screening("refuse", source=source, device=self.site.name_of(source), raw=raw)
        return [self._alert(s, Finding("R-01", "warning", "Malformed message",
                f"{source} sent bytes that are not valid Modbus: {reason}. The connection was closed, because nobody "
                "can tell where the next message starts."), now, "blocked")]

    def _refuse(self, s: Screening, finding: Finding, now: float, always: bool = False, **extra: Any) -> Screening:
        """Refuse in protect mode. In monitor mode, only say what would have happened."""
        protect = always or self.mode == "protect"
        if not protect:
            finding = replace(
                finding, title=finding.title.replace("Command refused", "Command would be refused"),
                message=finding.message.replace("The PLC did not get it", "In protect mode the PLC would not have got it"))
        s.events.append(self._alert(s, finding, now, "blocked" if protect else "would_block", **extra))
        s.rule = finding.rule
        s.decision, s.verdict = ("refuse", "blocked") if protect else ("forward", "would block")
        s.code = finding.refuse_with or ILLEGAL_VALUE
        return s

    def _use_override(self, s: Screening, now: float) -> Override | None:
        self.overrides = [o for o in self.overrides if o.expires > now]
        for o in self.overrides:
            if o.device == s.device and dict(o.writes) == s.request.writes:
                self.overrides.remove(o)  # good for one use
                return o
        return None

    # ------------------------------------------------------------ readings

    def poll(self, view: PlcView, now: float) -> Turn:
        """Take in fresh PLC readings, check them, and return what to write back."""
        if view.status == PLC_STARTING:
            return Turn()  # its registers are still empty, so there is nothing to check
        gap = now - self.polled_at if self.polled_at is not None else 0.0
        dt, before = min(1.0, gap), self.view
        self.polled_at = self.view_at = now
        self.view = view
        turn = Turn()

        if self.mode == "protect" and self.response.trusted and (self.unfinished or view.level_source == 1):
            self._take_over(turn, view, now)
        self.unfinished = False

        frozen = not self.response.trusted
        if gap > 1 and before:
            for estimator in (self.fast, self.slow):
                estimator.skip(view.level, (before.feed_flow, view.feed_flow), (before.steam_flow, view.steam_flow),
                               min(gap, LONGEST_GAP_S) - dt, trust_sensor=not frozen)
        fast = self.fast.update(view.level, view.feed_flow, view.steam_flow, dt, trust_sensor=not frozen)
        slow = self.slow.update(view.level, view.feed_flow, view.steam_flow, dt, trust_sensor=not frozen)
        self._learn_demand(view, dt)
        repeat = self.replay.add(view.fingerprint, now)
        self.agreeing_s = self.agreeing_s + dt if abs(self.slow.gap) <= self.slow.allowed else 0.0
        self.clean_s = self.clean_s + dt if not repeat else 0.0

        if self.mode == "off":
            self._flags()
            return turn
        if view.status == 1 and not self.was_tripped:
            turn.events.append(self._event(now, type="system", layer="system", severity="critical", action="logged",
                               title="The PLC stopped the burner", message="The PLC's own safety logic tripped. "
                               "Someone has to stop and restart the burner by hand.", evidence=self._readings()))
        self.was_tripped = view.status == 1

        if repeat:
            self._no_reading_is_safe(turn, repeat, now)
        elif fast or slow:
            self._level_is_false(turn, "fast" if fast else "slow", now)
        elif self.mode == "monitor" and self.agreeing_s > AGREE_S and self.clean_s > AGREE_S:
            self._flags()  # back to normal, so the next alarm counts as new
        if self.mode == "protect":
            self._act(turn, view, now)
        self._watch_manual_feed(turn, view, now)
        return turn

    def _learn_demand(self, view: PlcView, dt: float) -> None:
        """How much steam does the plant want?

        The steam flow shows it only while the main steam valve is open. That valve closes
        with the burner, and opens slowly after a start. Until then, keep the last number.
        """
        self.firing_s = self.firing_s + dt if view.burner_cmd > 1 else 0.0
        self.demand = view.steam_flow if self.firing_s > STEAM_UP_S else max(self.demand, view.steam_flow)

    def plant_state(self) -> PlantState:
        """Where every forecast starts."""
        assert self.view is not None
        level = self.slow.value if self.response.on_estimate and self.slow.value else self.view.level
        return replace(self.view.plant_state(), level=level, demand=self.demand)

    def _level_is_false(self, turn: Turn, which: str, now: float) -> None:
        estimate = self.slow.value or 0.0
        view = self.view
        assert view is not None
        facts = (f"The level sensor says {view.level:.1f} %. The flow meters say it should be about "
                 f"{estimate:.1f} %.")
        common = {"layer": "physics", "severity": "critical", "rule": "P-01", "technique": REPORTING,
                  "device": "gateway", "title": "False level reading", "evidence": self._readings(),
                  "data": {"estimator": which}}
        if self.mode == "monitor":
            if "level" not in self.reported:
                self.reported.add("level")
                turn.events.append(self._event(now, action="would_block", message=facts + " In protect mode, the PLC "
                                   "would now run on Faultline's estimate.", **common))
        elif self.response.state == "normal":
            self.response.enter("level_untrusted", now)
            turn.events.append(self._event(now, action="contained", message=facts + " The PLC now runs on Faultline's "
                               f"estimate. If nobody confirms within {self.response.timeout_s / 60:g} minutes, the "
                               "burner stops.", **common))

    def _no_reading_is_safe(self, turn: Turn, kind: str, now: float) -> None:
        frozen = kind == "frozen"
        facts = ("The readings have not changed at all. Real sensors always show a little noise." if frozen else
                 f"{self.replay.share * 100:.0f} % of the latest readings are exact copies of readings from "
                 f"{self.replay.delay_s:.0f} seconds earlier. Someone is playing back a recording.")
        common = {"layer": "physics", "severity": "critical", "rule": "P-03" if frozen else "P-02",
                  "technique": REPORTING, "device": "gateway", "evidence": self._readings(),
                  "title": "Frozen readings" if frozen else "Replayed readings"}
        if self.mode == "monitor":
            if "replay" not in self.reported:
                self.reported.add("replay")
                turn.events.append(self._event(now, action="would_block", message=facts + " In protect mode, the "
                                   "burner would now be stopped.", **common))
        elif self.response.state in ("normal", "level_untrusted"):
            self.response.enter("all_untrusted", now)
            turn.events.append(self._event(now, action="contained", message=facts + " No reading can be trusted, so "
                               "the burner is being stopped.", **common))

    def _take_over(self, turn: Turn, view: PlcView, now: float) -> None:
        """We were restarted in the middle of an incident. A restart must not count as "all clear"."""
        why = "Nobody has confirmed the readings yet."
        if view.level_source == 1:
            self.slow.reset(view.level_estimate)
            self.response.on_estimate = True
            why = "The PLC was still running on Faultline's estimate, which nobody was updating."
        self.response.enter("safe_stop", now)
        turn.events.append(self._event(
            now, type="response", layer="response", severity="critical", action="contained",
            title="Faultline restarted during an incident", message=f"{why} The burner is being stopped.",
            evidence=self._readings()))

    # ------------------------------------------------------------ response

    def _act(self, turn: Turn, view: PlcView, now: float) -> None:
        r = self.response
        if r.state == "all_untrusted" or (r.state == "level_untrusted" and now - r.since >= r.timeout_s):
            why = ("No reading can be trusted." if r.state == "all_untrusted" else
                   f"Nobody confirmed the level reading within {r.timeout_s / 60:g} minutes, and the estimate slowly "
                   "becomes less exact.")
            r.enter("safe_stop", now)
            turn.events.append(self._event(now, type="response", layer="response", severity="critical",
                               action="contained", title="Burner stopped for safety",
                               message=f"{why} Faultline stopped the burner and closed the feed valve. An operator must "
                               "check the level gauge on the boiler, confirm, and restart it.",
                               evidence=self._readings()))

        if r.state == "level_untrusted" or r.on_estimate:
            # Estimate first, switch second. The other way round, the PLC would act
            # on an old number for a moment.
            r.beat = (r.beat + 1) % 65536
            turn.writes.append((self.map["level_estimate"].address,
                                [self.map["level_estimate"].encode(self.slow.value or 0.0), r.beat]))
            if view.level_source != 1:
                turn.writes.append((self.map["level_source"].address, [1]))
            r.on_estimate = True

        if r.state == "safe_stop":
            self._keep_stopped(turn, view, now)

    def _keep_stopped(self, turn: Turn, view: PlcView, now: float) -> None:
        """Burner off and feed valve closed. Without fire no steam leaves the drum, so the water then stays
        where it is. With an open valve it would keep rising, because the PLC cannot see the real level."""
        r = self.response
        settings = {"feed_mode": 1, "feed_manual": 0, "burner_enable": 0}
        if r.stop_sent is None:
            r.complained = now
        elif now - r.stop_sent < RETRY_S or all(getattr(view, name) == value for name, value in settings.items()):
            return
        elif now - (r.complained or 0) >= COMPLAIN_S:  # we read back that it did not take effect
            r.complained = now
            turn.events.append(self._event(
                now, type="response", layer="response", severity="critical", action="warned",
                title="The safe stop did not work", message="Faultline told the PLC to stop the burner and close the "
                "feed valve, but the PLC still reports something else. Trying again. Stop the boiler by hand."))
        r.stop_sent = now
        turn.writes.append((self.map["feed_mode"].address, self.map.encode_block(settings)))

    def _watch_manual_feed(self, turn: Turn, view: PlcView, now: float) -> None:
        """A valve on manual needs somebody who watches it. If nobody does, take it back before a trip.

        Judging each command is not enough here. A manual position that is only slightly
        wrong trips the boiler later than any forecast looks. And a burner stop is always
        allowed, but with the feed on manual it would overfill the drum in under a minute.
        """
        if view.feed_mode != 1 or self.response.state == "safe_stop":
            self.valve_reported = False
            return
        future = self.consequence.simulate(self.plant_state(), self.demand)
        if future.trip_s is None or future.trip_s > LAST_MOMENT_S:
            return
        protect = self.mode == "protect"
        if protect:
            turn.writes.append((self.map["feed_mode"].address, [0]))
        if not self.valve_reported:
            self.valve_reported = True
            turn.events.append(self._event(
                now, layer="consequence", severity="critical", action="contained" if protect else "would_block",
                rule="C-04", title="Feed valve left on manual", device="plc", evidence=self._readings(),
                message=f"The feed valve is on manual at {view.feed_manual:g} %. This would trip the boiler on "
                f"{TRIP_NAMES[future.kind]} in about {future.trip_s:.0f} seconds. " +
                ("Faultline switched it back to automatic." if protect else
                 "In protect mode, Faultline would now switch it back to automatic."), data={"path": future.path}))

    def confirm(self, now: float, user: str) -> tuple[bool, str, Turn]:
        """A person says the readings are right again. Faultline checks that they can be."""
        r, turn = self.response, Turn()
        if r.trusted:
            return False, "There is nothing to confirm. Faultline trusts the readings.", turn
        if self.clean_s < AGREE_S:
            return False, "The readings still repeat. Fix the gateway first, then try again.", turn
        if r.on_estimate and self.agreeing_s < AGREE_S:
            return False, (f"The level sensor and the flow meters still disagree by {abs(self.slow.gap):.1f} %. "
                           "Fix the sensor first, then try again."), turn
        was = r.state
        r.clear()
        level = self.view.level if self.view else None
        self.fast.reset(level)
        self.slow.reset(level)
        self.agreeing_s = self.clean_s = 0.0
        turn.writes.append((self.map["level_source"].address, [0]))
        if was == "safe_stop":
            turn.writes.append((self.map["feed_mode"].address, [0]))  # _keep_stopped() closed the valve
        turn.events.append(self._event(
            now, type="response", layer="response", severity="info", action="logged", title="Readings confirmed",
            message=f"{user} confirmed the readings. Faultline went from \"{STATE_NAMES[was]}\" back to normal."
            + (" The feed valve is on automatic again. The burner stays off until an operator starts it."
               if was == "safe_stop" else ""), user=user,
            data={"kind": "confirm"}))
        return True, "Confirmed. Faultline trusts the readings again.", turn

    # ------------------------------------------------------------ helpers

    def _readings(self) -> list[dict[str, Any]]:
        v = self.view
        if v is None:
            return []
        return [measure("Level reported", v.level, "%"), measure("Level estimated", self.slow.value or 0.0, "%"),
                measure("Allowed gap", self.slow.allowed, "%"), measure("Feed flow", v.feed_flow, "%"),
                measure("Steam flow", v.steam_flow, "%"), measure("Pressure", v.pressure, "bar")]

    @staticmethod
    def _prediction_evidence(p: Prediction) -> list[dict[str, Any]]:
        return [measure("Predicted trip after", p.trip_s, "s", 10)] if p.trip_s is not None else []

    def _alert(self, s: Screening, f: Finding, now: float, action: str, **extra: Any) -> Event:
        r = s.request
        seen = SeenRequest(function=r.function, address=r.address if r.count else None, values=list(r.values)[:20],
                           raw=s.raw[:520])
        layer = {"R": "rules", "C": "consequence"}.get(f.rule[0], "response")
        return self._event(now, layer=layer, severity=f.severity, action=action, rule=f.rule, technique=f.technique,
                           source=s.source, device=s.device, title=f.title, message=f.message, request=seen, **extra)

    def _event(self, now: float, **fields: Any) -> Event:
        return make_event(now=now, mode=self.mode, state=self.response.state, policy=self.digest[:12], **fields)

    def snapshot(self, now: float) -> dict[str, Any]:
        """The live state for the web app."""
        r, v = self.response, self.view
        left = r.seconds_left(now)
        return {
            "mode": self.mode, "policy": self.digest[:12], "policy_name": self.policy.name,
            "state": r.state, "state_name": STATE_NAMES[r.state],
            "seconds_left": None if left is None else round(left),
            "fresh": now - self.view_at <= self.policy.timing.state_age_s,
            "reported": None if v is None else {k: getattr(v, k) for k in v.__dataclass_fields__},
            "estimate": None if self.slow.value is None else round(self.slow.value, 2),
            "estimate_fast": None if self.fast.value is None else round(self.fast.value, 2),
            "gap": round(self.slow.gap, 2), "gap_limit": round(self.slow.allowed, 2),
            "repeat_share": round(self.replay.share, 3), "repeat_limit": self.policy.replay.share,
            "can_confirm": not r.trusted and self.clean_s >= AGREE_S
            and (not r.on_estimate or self.agreeing_s >= AGREE_S),
        }
