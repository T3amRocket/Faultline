"""Rebuild an incident from the captured packets alone.

This does not read any alert. It decodes the bytes, feeds the same readings and
commands into a fresh copy of the decision engine, and looks whether the same
alarms come out. If they do, the recorded alerts were not made up.

What people decided in the web app is not in the packets. Mode changes, resets and
confirmations come from the sealed records instead. So does the state in which the
capture began, because an earlier incident may still have been going on. What is still
missing: approved overrides, the learned layer, and a lie that began before the capture.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from common.modbus import BadFrame, ModbusError, Request, parse_frame, parse_reply
from common.registers import plc_registers
from common.site import Site
from faultline.physics.numbers import ShadowNumbers
from faultline.proxy.engine import AGREE_S, POLL, Engine, PlcView
from faultline.proxy.policy import Mode, parse_policy, policy_hash
from faultline.proxy.response import State
from forensics.pcap import Packet

SHOWN = ("level", "pressure", "steam_flow", "feed_flow", "feed_valve_cmd", "burner_cmd")
# A new device, and the learned layer. Both depend on what came before a capture, so a replay cannot raise them.
NOT_IN_A_REPLAY = ("R-10", "M-01")
Decision = tuple[float, str, Mode]  # when, what (mode, reset or confirm), and the mode from then on


@dataclass(frozen=True)
class Start:
    """How things stood when a capture began."""

    mode: Mode = "protect"
    state: State = "normal"
    since: float = 0.0


def from_records(records: Iterable[dict[str, Any]], start_ms: int) -> tuple[Start, list[Decision]]:
    """How things stood when a capture began, and what people did after that. `records` are the proxy's own, oldest first."""
    start = Start()
    decisions: list[Decision] = []
    for e in records:
        if e["time_ms"] > start_ms:
            if e.get("data", {}).get("kind") in ("mode", "reset", "confirm"):
                decisions.append((e["time_ms"] / 1000, e["data"]["kind"], e["mode"]))
        elif e.get("state"):
            start = Start(e["mode"], e["state"], start.since if e["state"] == start.state else e["time_ms"] / 1000)
    return start, decisions


def rebuild(packets: Iterable[Packet], policy_text: str, start: Start, site: Site,
            decisions: Iterable[Decision] = ()) -> dict[str, Any]:
    """`decisions` is what people did while the capture ran."""
    policy, registers = parse_policy(policy_text), plc_registers()
    engine = Engine(policy, policy_hash(policy_text), ShadowNumbers.load(), site, start.mode)
    if start.state != "normal":
        engine.response.enter(start.state, start.since)
    rules, unit = engine.rules, 1
    port, proxy_side, plc_side = site.modbus_port, site.address("faultline", "ops"), site.address("faultline", "control")
    waiting: dict[tuple[Any, ...], Request] = {}
    values: dict[str, float] = {}
    frames: dict[str, list[Any]] = {k: [] for k in ("ms", *SHOWN, "estimate", "trusted")}
    messages: list[dict[str, Any]] = []
    alarms: list[dict[str, Any]] = []
    ahead = deque(decisions)

    for p in packets:
        while ahead and ahead[0][0] <= p.time:
            _decide(engine, *ahead.popleft())
        try:
            frame = parse_frame(p.payload)
            if p.target[1] == port:
                request = waiting[p.source, p.target, frame.transaction] = frame.request(unit)
                if p.target[0] == proxy_side:
                    alarms += _judge(engine, p.source[0], request, p.time)
                continue
        except BadFrame as e:
            alarms += _brief(engine.malformed(p.source[0], str(e), "", p.time))
            rules.refused(p.source[0], p.time)
            messages.append({"ms": round(p.time * 1000), "source": p.source[0], "device": site.name_of(p.source[0]),
                             "text": "Malformed message", "refused": True, "code": 0})
            continue
        answered = waiting.pop((p.target, p.source, frame.transaction), None)
        if answered is None:                                # its question came before the capture began
            continue
        request, code = answered, 0
        try:
            reply = parse_reply(request, frame.pdu)
        except ModbusError as e:                            # refused
            reply, code = (), e.code
        except BadFrame:                                    # who gets such a reply cannot use it, and neither can we
            continue
        if p.source[0] == proxy_side:                       # a reply from Faultline to someone
            if code:
                rules.refused(p.target[0], p.time)
            if request.is_write or code:
                what = f"Set {rules.describe(request)}" if request.is_write else f"Function code {request.function}"
                messages.append({"ms": round(p.time * 1000), "source": p.target[0], "device": site.name_of(p.target[0]),
                                 "text": what, "refused": code > 0, "code": code})
        elif p.target[0] != plc_side or code:
            continue
        elif request.is_write:                              # the PLC accepted it, from a person or from Faultline
            engine.wrote(request.writes)
        else:
            values |= registers.decode_block(request.address, reply)
            if engine.view:  # the recorded Faultline switched the PLC to its estimate. That must not give away its alarm
                values["level_source"] = float(engine.response.on_estimate)
            elif start.state != "normal" and values.get("level_source") == 1:  # but this one is from before the capture
                engine.slow.reset(values["level_estimate"])
                engine.response.on_estimate = True
            if (request.address, request.count) == POLL[1] and len(values) == len(registers.by_name):
                alarms += _brief(engine.poll(PlcView(**values), p.time).events)  # this block completes a poll
                frames["ms"].append(round(p.time * 1000))
                for name in SHOWN:
                    frames[name].append(round(values[name], 2))
                frames["estimate"].append(None if engine.slow.value is None else round(engine.slow.value, 2))
                frames["trusted"].append(engine.response.trusted)
    return {"frames": frames, "messages": messages, "alarms": alarms}


def _decide(engine: Engine, now: float, what: str, mode: Mode) -> None:
    """Do what a person did."""
    if what == "mode":
        engine.set_mode(mode, now, "")
    elif what == "reset":
        engine.start_over()
    else:  # Faultline checked the confirmation and accepted it. The replay knows less, so it must not judge it again
        engine.agreeing_s = engine.clean_s = AGREE_S
        engine.confirm(now, "")


def _judge(engine: Engine, source: str, request: Request, now: float) -> list[dict[str, Any]]:
    """Check a captured message again, exactly as the proxy did."""
    s = engine.screen(source, request, "", now)
    if s.decision == "predict" and s.state:
        s = engine.settle(s, engine.predict(s.state, s.writes), now)
    return _brief(s.events)


def _brief(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{"ms": e["time_ms"], "rule": e.get("rule", ""), "title": e["title"]} for e in events]
