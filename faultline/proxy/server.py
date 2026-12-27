"""The proxy itself: sockets, timing, evidence and the control API.

The operator screen connects here as if this were the PLC. Decisions are made in
engine.py. This file makes sure they are carried out, recorded and on time.

It needs neither the database nor the web app. Every event goes to the evidence
files first, and the API reads them from there. If the API is down, nothing is
lost and nothing stops being enforced.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections import Counter, deque
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.applications import Starlette
from starlette.requests import Request as HttpRequest
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Route

from common import modbus
from common.chain import ChainWriter, Journal
from common.keys import private_key
from common.registers import plc_registers
from common.service import Guard, Service
from common.site import CONFIG
from faultline.physics.learning import Learner, load_normal
from faultline.physics.numbers import ShadowNumbers
from faultline.proxy.capture import Recorder
from faultline.proxy.engine import POLL, Engine, Event, Override, PlcView, Screening, Turn
from faultline.proxy.policy import Mode, PolicyError, parse_policy, policy_hash
from faultline.proxy.rules import is_burner_start, is_burner_stop

POLL_S = 0.2
SILENT_AFTER_S = 2.0
SETTLE_S = 0.5         # after a reset, the PLC needs a few cycles to take in new readings
PAUSE_S = 0.02         # how much longer a device has to wait after each refused message
TRAFFIC_KEPT = 4000


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")
    user: str = Field(min_length=1, max_length=100)


class ModeOrder(Body):
    mode: Mode
    may_lower: bool = False  # only an admin


class PolicyOrder(Body):
    text: str = Field(max_length=20_000)
    number: int
    approved_by: str


class OverrideOrder(Body):
    id: str
    device: str
    writes: dict[int, int]
    seconds: float = Field(gt=0, le=600)
    approved_by: str


class Proxy:
    def __init__(self, service: Service):
        self.service, self.site, self.log = service, service.site, service.log
        self.folder = service.data / "policy"
        self.folder.mkdir(exist_ok=True)
        # One clock for everything. It never jumps, even if Windows corrects the time.
        self._wall, self._mono = time.time(), time.monotonic()
        self.map = plc_registers()

        self.policy_text, self.policy_number = self._last_good_policy()
        policy = parse_policy(self.policy_text, frozenset(self.site.hosts))
        self.engine = Engine(policy, policy_hash(self.policy_text), ShadowNumbers.load(), self.site, self._saved_mode(),
                             unfinished=self._read_json("incident.json", {}).get("state", "normal") != "normal")
        self.saved_state = "normal"
        self.predict: Callable[..., Any] = self.engine.predict  # tests replace this to break it on purpose
        evidence = service.data / "evidence"
        self.journal = Journal(ChainWriter(evidence / "proxy", "proxy", private_key(service.data, "proxy")), self.log)
        self.recorder = Recorder(evidence / "captures")
        self.learner: Learner | None = None
        self.learned_at = float("-inf")

        me, plc, port = self.site.address("faultline", "control"), self.site.address("plc", "control"), \
            self.site.modbus_port
        reply = policy.timing.plc_reply_s
        # Three connections to the PLC, because each carries one message at a time.
        self.main_link = modbus.Client(plc, port, me, reply, tap=self._tap)  # only for whoever holds plc_lock
        self.read_link = modbus.Client(plc, port, me, reply, tap=self._tap)  # what other devices want to read
        self.stop_link = modbus.Client(plc, port, me, reply, tap=self._tap)  # a burner stop never waits in a queue
        self.pool = ThreadPoolExecutor(2, "forecast")
        # One at a time: a reading, a command, a confirmation or a reset. Otherwise a reading that
        # is still on its way brings back old numbers, and the next decision is based on them.
        # Only a burner stop never waits for this lock.
        self.plc_lock = asyncio.Lock()
        self.connected: Counter[str] = Counter()
        self.traffic: deque[dict[str, Any]] = deque(maxlen=TRAFFIC_KEPT)
        self.traffic_number = 0
        self.counts: Counter[str] = Counter()
        self.check_ms: deque[float] = deque(maxlen=2000)
        self.plc_silent = False
        self.answered_at = self.now()
        self.devices: dict[str, dict[str, Any]] = self._read_json("devices.json", {})
        self.known_overrides: set[str] = set()

    def now(self) -> float:
        return self._wall + time.monotonic() - self._mono

    # ------------------------------------------------------- saved settings

    def _read_json(self, name: str, default: Any) -> Any:
        try:
            return json.loads((self.folder / name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return default

    def _save(self, name: str, text: str) -> bool:
        """Write to a new file and swap it in, so a crash never leaves half a file. False if that fails."""
        temporary = self.folder / f"{name}.new"
        try:
            temporary.write_text(text, encoding="utf-8", newline="\n")
            temporary.replace(self.folder / name)
        except OSError as e:  # the disk is full, or another program is reading the file right now
            self.log.error("%s could not be saved: %s", name, e)
            return False
        return True

    def _last_good_policy(self) -> tuple[str, int]:
        """The policy that two people approved, or else the one that Faultline comes with."""
        saved: Path = self.folder / "active.json"
        if saved.exists():
            try:
                policy = PolicyOrder.model_validate_json(saved.read_bytes())
                parse_policy(policy.text, frozenset(self.site.hosts))
                return policy.text, policy.number
            except (OSError, ValueError) as e:  # the web app sees the difference and raises an alarm
                self.log.error("the saved policy cannot be used, going back to the original one: %s", e)
        return (CONFIG / "policy.yaml").read_text(encoding="utf-8").replace("\r\n", "\n"), 1

    def _saved_mode(self) -> Mode | None:
        mode = self._read_json("mode.json", {}).get("mode")
        return mode if mode in ("off", "monitor", "protect") else None

    # -------------------------------------------------------------- start

    async def start(self) -> None:
        self.record(self.engine._event(
            self.now(), type="system", layer="system", severity="info", action="logged", title="Faultline started",
            message=f"Mode: {self.engine.mode}. Policy: {self.engine.policy.name}, version {self.policy_number}."
            + (" The last record was cut off and has been set aside." if self.journal.chain.recovered else "")))
        for capture in self.recorder.leftovers():
            self._capture_saved(capture, " Faultline was stopped before it was finished, so its hash is from now.")
        learning = self.engine.policy.learning
        if learning.enabled:
            try:
                rows = load_normal(CONFIG / "normal_windows.csv")
                self.learner = await asyncio.to_thread(Learner, rows, learning.consecutive)
            except (ImportError, OSError, ValueError) as e:
                self.log.error("layer 2 is not running: %s", e)

        site = self.site
        self.callers = site.callers("faultline", "ops", "modbus")
        await asyncio.start_server(self.client, site.address("faultline", "ops"), site.modbus_port)
        control = Starlette(routes=[
            Route("/live", self.live), Route("/devices", self.get_devices), Route("/metrics", self.metrics),
            Route("/mode", self.post_mode, methods=["POST"]), Route("/confirm", self.post_confirm, methods=["POST"]),
            Route("/reset", self.post_reset, methods=["POST"]), Route("/policy", self.get_policy),
            Route("/policy", self.put_policy, methods=["PUT"]),
            Route("/override", self.post_override, methods=["POST"])],
            exception_handlers={BadOrder: _bad_order})
        await self.service.web(Guard(control, site.callers("faultline", "mgmt", "control"), self.service.token),
                         site.address("faultline", "mgmt"), site.port("control"))
        self.service.spawn(self.service.every(POLL_S, self.poll))
        self.service.spawn(self.service.every(1.0, self.housekeeping))

    # ------------------------------------------------------ operator side

    async def client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer, me = writer.get_extra_info("peername")[:2], writer.get_extra_info("sockname")[:2]
        source = peer[0]
        if source not in self.callers or not self._room_for(source):
            return await modbus.close(writer)
        self.connected[source] += 1
        self._notice(source)
        try:
            while True:
                try:
                    frame = await modbus.read_frame(reader, self.engine.policy.timing.frame_s)
                    if frame is None:
                        break
                    request = frame.request(self.main_link.unit)
                except modbus.BadFrame as e:
                    self.recorder.see(peer, me, e.raw, self.now())
                    self.devices[source]["blocked"] += 1
                    self.record(*self.engine.malformed(source, str(e), e.raw.hex(" "), self.now()))
                    self._log_traffic(source, None, "malformed", "R-01", e.raw, b"", 0)
                    self.engine.rules.refused(source, self.now())
                    await asyncio.sleep(self._pause(source))
                    break
                self.recorder.see(peer, me, frame.encode(), self.now())
                reply = await self.answer(source, request, frame.pdu)
                message = modbus.Frame(frame.transaction, frame.unit, reply).encode()
                self.recorder.see(me, peer, message, self.now())
                writer.write(message)
                await writer.drain()
                # Let the others have their turn. Otherwise a flood of messages keeps us so busy
                # that a burner stop has to wait.
                await asyncio.sleep(self._pause(source) if reply[0] & 0x80 else 0)
        except ConnectionError:
            pass
        finally:
            self.connected[source] -= 1
            await modbus.close(writer)

    def _pause(self, source: str) -> float:
        """Whoever is refused again and again gets slower and slower. Each refusal costs us a sealed record."""
        return min(1.0, PAUSE_S * self.engine.rules.refusals(source, self.now()))

    def _room_for(self, source: str) -> bool:
        """Limit connections, but always keep some free for the approved screen."""
        limits = self.engine.policy.connections
        approved = self.engine.rules.may(self.site.name_of(source), "write")
        total = limits.total if approved else limits.total - limits.reserved_for_approved
        if self.connected[source] < limits.per_device and self.connected.total() < total:
            return True
        self.counts["connections_refused"] += 1
        return False

    async def answer(self, source: str, request: modbus.Request, pdu: bytes) -> bytes:
        """Decide about one message, and return the reply for the sender."""
        started, ticket = time.perf_counter(), self.engine.stops
        if request.is_write and not is_burner_stop(request):
            # Two commands can each be safe alone and dangerous together. So handle one
            # at a time, from the check until the PLC has answered.
            async with self.plc_lock:
                return await self._answer(source, request, pdu, started, ticket)
        return await self._answer(source, request, pdu, started, ticket)

    async def _answer(self, source: str, request: modbus.Request, pdu: bytes, started: float, ticket: int) -> bytes:
        s = self.engine.screen(source, request, pdu.hex(" "), self.now(), ticket)
        if s.decision == "predict":
            s = self.engine.settle(s, await self._forecast(s), self.now())
        checked_us = round((time.perf_counter() - started) * 1_000_000)
        self.check_ms.append(checked_us / 1000)
        for event in s.events:
            event["took_us"] = checked_us
        self.record(*s.events)

        if s.decision == "refuse":
            reply = modbus.exception_reply(request.function, s.code)
        else:
            link = self.stop_link if is_burner_stop(request) else self.main_link if request.is_write else self.read_link
            try:
                reply = await link.send(pdu)
                if request.is_write and reply[0] == request.function:
                    self.engine.wrote(request.writes)
            except (OSError, TimeoutError, modbus.BadFrame):
                reply = modbus.exception_reply(request.function, modbus.NO_REPLY)
            if is_burner_start(request) and self.engine.overtaken(s):
                # A stop passed it on the way. Nobody knows which one the PLC got last, so stop again.
                await self._write(self.map["burner_enable"].address, [0])
                s = self.engine.too_late(s, self.now())
                self.record(s.events[-1])
                reply = modbus.exception_reply(request.function, s.code)
        if reply and reply[0] & 0x80:
            self.engine.rules.refused(source, self.now())
        self._count(source, request, s)
        self._log_traffic(source, request, s.verdict, s.rule, pdu, reply, checked_us)
        return reply

    async def _forecast(self, s: Screening) -> Any:
        """Run layer 4 in a worker with a hard time limit. Any problem means: refuse."""
        assert s.state is not None
        try:
            work = asyncio.get_running_loop().run_in_executor(self.pool, self.predict, s.state, s.writes)
            return await asyncio.wait_for(work, self.engine.policy.timing.check_ms / 1000)
        except Exception as e:
            self.log.error("the consequence check failed: %r", e)
            return None

    # ----------------------------------------------------------- PLC side

    async def poll(self) -> None:
        """Read the PLC and let the engine check the readings."""
        async with self.plc_lock:
            await self._poll()

    async def _poll(self) -> None:
        values: dict[str, float] = {}
        try:
            for start, count in POLL:
                values |= self.map.decode_block(start, await self.main_link.read(start, count))
        except modbus.ModbusError:
            if not self.plc_silent and self.now() - self.answered_at > SILENT_AFTER_S:
                self.plc_silent = True
                self.record(self.engine._event(
                    self.now(), type="system", layer="system", severity="critical", action="logged",
                    title="The PLC does not answer", message="Faultline cannot read the PLC. Commands are refused until "
                    "it answers. A burner stop is still passed on."))
            return
        self.answered_at = self.now()
        if self.plc_silent:
            self.plc_silent = False
            self.record(self.engine._event(self.now(), type="system", layer="system", severity="info",
                        action="logged", title="The PLC answers again", message="Readings are back."))
        await self._carry_out(self.engine.poll(PlcView(**values), self.now()))
        if self.learner:
            v = self.engine.view
            assert v is not None
            self.learner.add((v.level, v.pressure, v.steam_flow, v.feed_flow, v.feed_valve_cmd, v.burner_cmd))

    async def _carry_out(self, turn: Turn) -> None:
        for address, values in turn.writes:
            await self._write(address, values)
        self.record(*turn.events)
        state = self.engine.response.state  # saved, so that a restart cannot forget an incident
        if state != self.saved_state and self._save("incident.json", json.dumps({"state": state})):
            self.saved_state = state

    async def _write(self, address: int, values: list[int]) -> None:
        """Faultline's own writes. Only for whoever holds plc_lock."""
        try:
            await self.main_link.write(address, values)
            self.engine.wrote(dict(enumerate(values, address)))
        except modbus.ModbusError as e:
            self.log.error("writing register %s failed: %s", address, e)

    async def housekeeping(self) -> None:
        """Once a second: layer 2, captures, signatures and saving the device list."""
        self.journal.tick()
        self._finish_capture()
        if self.learner and self.engine.mode != "off" and self.engine.response.trusted:
            odd = await asyncio.to_thread(self.learner.check)
            if odd and self.now() - self.learned_at > 60:
                self.learned_at = self.now()
                self.record(self.engine._event(
                    self.now(), layer="learning", severity="warning", action="warned", rule="M-01",
                    title="Unusual behaviour", device="plc", message="The last seconds do not look like the normal "
                    "running this layer has learned. It cannot say why, so it only warns.",
                    evidence=self.engine._readings()))
        self._save("devices.json", json.dumps(self.devices))

    # ------------------------------------------------------------ records

    def record(self, *events: Event) -> None:
        """Seal events in the evidence chain. Alerts also start a packet capture."""
        for event in events:
            number = self.journal.add(event)
            self.counts[f"events_{event['severity']}"] += 1
            if event["severity"] != "info" and event["type"] in ("alert", "response"):
                self.recorder.alert(f"capture-{number:06d}", self.now())

    def _finish_capture(self, stopping: bool = False) -> None:
        try:
            if capture := self.recorder.tick(self.now(), stopping):
                self._capture_saved(capture)
        except OSError as e:
            self.log.error("the packet capture cannot be written: %s", e)

    def _capture_saved(self, capture: dict[str, Any], note: str = "") -> None:
        self.record(self.engine._event(
            self.now(), type="capture", layer="system", severity="info", action="logged", title="Packet capture saved",
            message=f"{capture['file']} holds {capture['packets']} packets.{note}", data=capture))

    def _tap(self, _outgoing: bool, me: tuple[str, int], other: tuple[str, int], message: bytes) -> None:
        self.recorder.see(*((me, other) if _outgoing else (other, me)), message, self.now())

    def _notice(self, source: str) -> None:
        """Keep a list of every device that has ever connected."""
        now_ms = round(self.now() * 1000)
        if source not in self.devices:
            self.devices[source] = {"name": self.site.name_of(source), "first_ms": now_ms, "last_ms": now_ms,
                                    "reads": 0, "writes": 0, "blocked": 0}
            if self.engine.mode != "off":
                approved = self.engine.rules.may(self.site.name_of(source), "read")
                self.record(self.engine._event(
                    self.now(), layer="rules", severity="info" if approved else "warning", action="logged",
                    rule="R-10", source=source, device=self.site.name_of(source), title="New device",
                    message=f"{source} connected for the first time. It is "
                            f"{'' if approved else 'not '}on the approved list."))
        self.devices[source]["last_ms"] = now_ms

    def _count(self, source: str, request: modbus.Request, s: Screening) -> None:
        device = self.devices[source]
        device["last_ms"] = round(self.now() * 1000)
        device["writes" if request.is_write else "reads"] += 1
        if s.decision == "refuse":
            device["blocked"] += 1
        self.counts[f"messages_{s.verdict.replace(' ', '_')}"] += 1

    def _log_traffic(self, source: str, request: modbus.Request | None, verdict: str, rule: str, sent: bytes,
                     reply: bytes, took_us: int) -> None:
        self.traffic_number += 1
        self.traffic.append({
            "n": self.traffic_number, "ms": round(self.now() * 1000), "source": source,
            "device": self.site.name_of(source), "function": request.function if request else 0,
            "address": request.address if request and request.count else None,
            "count": request.count if request else 0, "values": list(request.values) if request else [],
            "verdict": verdict, "rule": rule, "sent": sent.hex(" "), "reply": reply.hex(" "), "took_us": took_us})

    # -------------------------------------------------------- control API

    async def live(self, request: HttpRequest) -> JSONResponse:
        after = int(request.query_params.get("after", self.traffic_number))
        fresh = [] if after >= self.traffic_number else [t for t in self.traffic if t["n"] > after][-500:]
        return JSONResponse({
            "state": self.engine.snapshot(self.now()) | {"ms": round(self.now() * 1000), "plc_answers": not
                     self.plc_silent, "learning": self.learner is not None, "policy_number": self.policy_number,
                     "unwritten": len(self.journal.waiting)},
            "traffic": fresh, "traffic_number": self.traffic_number, "seq": self.journal.chain.seq})

    async def get_devices(self, _: HttpRequest) -> JSONResponse:
        return JSONResponse({"devices": self.devices, "connected": {k: v for k, v in self.connected.items() if v},
                             "plc_answers": not self.plc_silent})

    async def post_mode(self, request: HttpRequest) -> JSONResponse:
        order, strength = await _body(request, ModeOrder), ("off", "monitor", "protect").index
        if strength(order.mode) < strength(self.engine.mode) and not order.may_lower:
            return JSONResponse({"ok": False, "message": "Only an admin can lower the protection."}, 403)
        ok, message, events = self.engine.set_mode(order.mode, self.now(), order.user)
        if ok:
            if not self._save("mode.json", json.dumps({"mode": order.mode})):
                message += " It could not be saved, so after a restart the old mode is back."
            self.record(*events)
        return JSONResponse({"ok": ok, "message": message}, 200 if ok else 409)

    async def post_confirm(self, request: HttpRequest) -> JSONResponse:
        order = await _body(request, Body)
        async with self.plc_lock:
            ok, message, turn = self.engine.confirm(self.now(), order.user)
            await self._carry_out(turn)
        return JSONResponse({"ok": ok, "message": message}, 200 if ok else 409)

    async def post_reset(self, request: HttpRequest) -> JSONResponse:
        """Start the simulated plant afresh. Evidence is never deleted."""
        order = await _body(request, Body)
        settings = {"pressure_sp": 10, "level_sp": 50, "feed_mode": 0, "feed_manual": 0, "burner_enable": 0,
                    "level_source": 0}
        await asyncio.sleep(SETTLE_S)  # or the estimate would start from the last reading before the reset
        async with self.plc_lock:
            stops = self.engine.stops
            self.engine.start_over()
            await self._carry_out(Turn())
            if self.learner:
                self.learner.reset()
            await self._write(self.map["pressure_sp"].address, self.map.encode_block(settings))
            if self.engine.stops == stops:  # unless somebody stopped the burner just now
                await self._write(self.map["burner_enable"].address, [1])
        self.record(self.engine._event(self.now(), type="system", layer="system", severity="info", action="logged",
                    title="Simulation reset", message=f"{order.user} reset the simulated plant.", user=order.user,
                    data={"kind": "reset"}))
        return JSONResponse({"ok": True})

    async def get_policy(self, _: HttpRequest) -> JSONResponse:
        return JSONResponse({"number": self.policy_number, "hash": self.engine.digest, "text": self.policy_text})

    async def put_policy(self, request: HttpRequest) -> JSONResponse:
        """Take an approved policy. It is checked again here: never trust, always verify."""
        order = await _body(request, PolicyOrder)
        try:
            policy = parse_policy(order.text, frozenset(self.site.hosts))
        except PolicyError as e:
            return JSONResponse({"ok": False, "message": str(e)}, 422)
        if not self.engine.response.trusted:
            return JSONResponse({"ok": False, "message": "Faultline is handling an incident. Confirm the readings "
                                                         "first, then change the policy."}, 409)
        order.text = order.text.replace("\r\n", "\n")
        if not self._save("active.json", order.model_dump_json()):
            return JSONResponse({"ok": False, "message": "The policy could not be saved. Is the disk full?"}, 503)
        self.policy_text, self.policy_number = order.text, order.number
        self.engine.set_policy(policy, policy_hash(order.text))
        self.record(self.engine._event(
            self.now(), type="system", layer="system", severity="info", action="logged", user=order.user,
            title="Policy changed", message=f"Version {order.number} is active. {order.user} proposed it and "
            f"{order.approved_by} approved it.", data={"number": order.number, "sha256": self.engine.digest}))
        return JSONResponse({"ok": True, "hash": self.engine.digest})

    async def post_override(self, request: HttpRequest) -> JSONResponse:
        order = await _body(request, OverrideOrder)
        if order.user == order.approved_by:
            return JSONResponse({"ok": False, "message": "An override needs two different people."}, 403)
        if order.id in self.known_overrides:
            return JSONResponse({"ok": False, "message": "This override was given before. It counts only once."}, 409)
        self.known_overrides.add(order.id)
        self.engine.overrides.append(Override(order.id, order.device, order.writes, self.now() + order.seconds,
                                              order.user, order.approved_by))
        return JSONResponse({"ok": True})

    async def metrics(self, _: HttpRequest) -> PlainTextResponse:
        times = sorted(self.check_ms) or [0.0]
        lines = [f'faultline_{name}_total {value}' for name, value in sorted(self.counts.items())]
        lines += [f'faultline_check_ms{{quantile="{q}"}} {times[min(len(times) - 1, int(len(times) * q))]:.3f}'
                  for q in (0.5, 0.95, 0.99)]
        lines += [f"faultline_evidence_records {self.journal.chain.seq}",
                  f"faultline_evidence_waiting {len(self.journal.waiting)}", f"faultline_plc_up {int(not self.plc_silent)}",
                  f"faultline_connections {self.connected.total()}"]
        return PlainTextResponse("\n".join(lines) + "\n")

    def finish(self) -> None:
        """Finish an open capture and sign the last records before the program ends."""
        self._finish_capture(stopping=True)
        self.journal.close()
        self.pool.shutdown(wait=False, cancel_futures=True)


class BadOrder(Exception):
    """The body of a control request does not have the right form."""


async def _bad_order(_: HttpRequest, error: Exception) -> JSONResponse:
    return JSONResponse({"ok": False, "message": str(error)}, 422)


async def _body[T: BaseModel](request: HttpRequest, model: type[T]) -> T:
    try:
        return model.model_validate_json(await request.body())
    except ValidationError as e:
        raise BadOrder(str(e)) from None
