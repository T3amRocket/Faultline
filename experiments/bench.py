"""The whole plant in one process, with a clock that runs as fast as the computer can.

Everything is the real code: boiler, gateway, PLC, Faultline's engine and the
attacks. Only the network is missing. Its delays are measured separately, on the
running system (see experiments/real_runs.py).
"""

from __future__ import annotations

import asyncio
import random
from collections.abc import Iterator, Sequence
from typing import Any

from attacks.scenarios import Attack, Tools
from common.modbus import ModbusError, Request, parse_request, read_request, write_request
from common.registers import plc_registers
from common.site import CONFIG, Site
from faultline.physics.numbers import ShadowNumbers
from faultline.proxy.engine import Engine, PlcView
from faultline.proxy.policy import Mode, parse_policy, policy_hash
from gateway.core import Gateway
from plant.model import Boiler
from plc.softplc import SoftPlc

STEP_S, POLL_EVERY = 0.1, 2
START = 1_800_000_000.0  # any fixed moment, so runs can be repeated exactly


def view_of(plc: SoftPlc) -> PlcView:
    m = plc_registers()
    return PlcView(**{name: r.decode(plc.memory[r.address]) for name, r in m.by_name.items()})


class Bench:
    def __init__(self, seed: int, mode: Mode, policy_text: str | None = None):
        text = policy_text or (CONFIG / "policy.yaml").read_text(encoding="utf-8")
        site = Site.load()
        self.hmi, self.lab = site.address("hmi", "ops"), site.address("attack_lab", "ops")
        self.boiler, self.gateway, self.plc = Boiler(seed), Gateway(), SoftPlc()
        self.engine = Engine(parse_policy(text), policy_hash(text), ShadowNumbers.load(), site, mode)
        self.now, self.ticks = START, 0
        self.events: list[dict[str, Any]] = []

    @property
    def elapsed(self) -> float:
        return self.now - START

    @property
    def tripped(self) -> str | None:
        """Why the boiler stopped by itself, or None. This is what we call harm.

        Usually the boiler's own safety device acts. Now and then the PLC trips a
        moment before it. A stop by Faultline is something else, and not counted.
        """
        return self.boiler.trip or ("plc_trip" if self.plc.tripped else None)

    def step(self) -> None:
        readings = self.gateway.pass_on(self.boiler.sensors())
        commands = self.plc.cycle(readings.__dict__)
        self.boiler.command(commands["feed_valve_cmd"], commands["burner_cmd"])
        self.boiler.step(STEP_S)
        self.ticks += 1
        self.now = START + self.ticks * STEP_S
        if self.ticks % POLL_EVERY == 0:
            self.apply(self.engine.poll(view_of(self.plc), self.now))

    def apply(self, turn) -> None:  # type: ignore[no-untyped-def]
        self.events += turn.events
        for address, values in turn.writes:
            request = parse_request(write_request(address, values))
            self.plc.handle(request)
            self.engine.wrote(request.writes)

    def run(self, seconds: float) -> None:
        for _ in range(round(seconds / STEP_S)):
            self.step()

    def send(self, source: str, address: int, values: Sequence[int]) -> int:
        """Send a write through Faultline. Returns 0, or the exception code."""
        return self.message(source, parse_request(write_request(address, values)))

    def message(self, source: str, request: Request) -> int:
        s = self.engine.screen(source, request, "", self.now)
        if s.decision == "predict":
            assert s.state is not None
            s = self.engine.settle(s, self.engine.predict(s.state, s.writes), self.now)
        self.events += s.events
        if s.decision == "refuse":
            self.engine.rules.refused(source, self.now)
            return s.code
        try:
            self.plc.handle(request)
        except ModbusError as e:
            self.engine.rules.refused(source, self.now)
            return e.code
        self.engine.wrote(request.writes)
        return 0

    def launch(self, kind: type[Attack]) -> Attack:
        """Run one of the attack lab's own attacks on this bench."""
        attack = kind()
        asyncio.run(attack.start(BenchTools(self)))
        return attack


class BenchTools(Tools):
    """What the attack lab's tools do, without a network."""

    def __init__(self, bench: Bench):
        self.bench = bench
        self.lines: list[str] = []
        self.say = self.lines.append

    async def gateway(self, mode: str, rate: float = 0) -> None:
        self.bench.gateway.set_mode(mode, rate)  # type: ignore[arg-type]

    async def hacked_screen(self, address: int, values: list[int]) -> bool:
        return self.bench.send(self.bench.hmi, address, values) == 0

    async def wait(self, seconds: float) -> None:
        self.bench.run(seconds)

    def laptop(self) -> BenchLaptop:  # type: ignore[override]
        return BenchLaptop(self.bench)


class BenchLaptop:
    """Stands in for modbus.Client on the attacker's laptop."""

    def __init__(self, bench: Bench):
        self.bench = bench

    async def send(self, pdu: bytes) -> int:
        return self.bench.message(self.bench.lab, parse_request(pdu))

    async def read(self, address: int, count: int) -> None:
        if code := await self.send(read_request(address, count)):
            raise ModbusError(code)

    async def write(self, address: int, values: Sequence[int]) -> None:
        if code := await self.send(write_request(address, values)):
            raise ModbusError(code)

    async def close(self) -> None:
        pass


def normal_shift(bench: Bench, r: random.Random, minutes: float) -> Iterator[int]:
    """Normal running with an operator who changes something every few minutes. Yields after every step.

    Normal has to include setpoint changes, burner stops and short spells of manual
    feed. Otherwise every ordinary change would look like an attack.
    """
    change_at, undo = r.uniform(60, 240), None
    for tick in range(round(minutes * 60 / STEP_S)):
        bench.step()
        yield tick
        if bench.elapsed < change_at:
            continue
        if undo:  # a stop or a manual spell always ends before anything else happens
            bench.send(bench.hmi, *undo)
            undo, change_at = None, bench.elapsed + r.uniform(60, 240)
            continue
        what = r.choice(("pressure", "level", "stop", "manual"))
        change_at = bench.elapsed + (r.uniform(10, 30) if what in ("stop", "manual") else r.uniform(60, 240))
        if what == "pressure":
            bench.send(bench.hmi, 1024, [round(r.uniform(9, 12) * 100)])
        elif what == "level":
            bench.send(bench.hmi, 1025, [round(r.uniform(45, 58) * 100)])
        elif what == "stop":
            bench.send(bench.hmi, 1028, [0])
            undo = (1028, [1])
        else:
            bench.send(bench.hmi, 1026, [1, round(view_of(bench.plc).steam_flow * 100)])
            undo = (1026, [0])


def random_command(bench: Bench, r: random.Random) -> int:
    """Send anything that the operator screen may send, safe or not, and wait a moment. Returns the answer.

    One kind of manual feed is close to the steam flow. The level then drifts slowly, which is the hardest to judge.
    """
    near = view_of(bench.plc).steam_flow + r.uniform(-6, 6)
    code = bench.send(bench.hmi, *r.choice((
        (1024, [r.randint(700, 1500)]), (1025, [r.randint(1000, 9500)]), (1026, [1, r.randint(0, 10_000)]),
        (1026, [1, max(0, round(near * 100))]), (1026, [0]), (1028, [0]), (1028, [1]))))
    bench.run(r.choice((0.1, 0.5, 1, 1, 2, 5)))
    return code
