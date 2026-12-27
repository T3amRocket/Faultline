"""The six attacks. Each one can start, stop and explain itself.

A3 and A6 are sent by the operator screen itself (it is "hacked"). If they came
from the attacker's own address, layer 1 would stop them at once, and we would
never find out whether the consequence engine works.
"""

from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

import httpx

from attacks import targets
from common import modbus
from common.registers import plc_registers
from common.site import Site


@dataclass
class Tools:
    """What an attacker in this simulation can reach."""

    site: Site
    http: httpx.AsyncClient
    say: Any  # writes one line to the range's log

    async def gateway(self, mode: str, rate: float = 0) -> None:
        """Use the hacked gateway."""
        host = targets.check(self.site, self.site.address("gateway", "attack"))
        reply = await self.http.post(f"http://{host}:{self.site.port('tamper')}/tamper", json={"mode": mode, "rate": rate})
        reply.raise_for_status()

    async def hacked_screen(self, address: int, values: list[int]) -> bool:
        """Send a command from the hacked operator screen. True if the PLC took it."""
        host = targets.check(self.site, self.site.address("hmi", "attack"))
        reply = await self.http.post(f"http://{host}:{self.site.port('implant')}/implant",
                                     json={"address": address, "values": values})
        reply.raise_for_status()
        answer = reply.json()
        self.say("The command was accepted." if answer["accepted"] else
                 f"The command was refused (Modbus exception {answer['code']}).")
        return bool(answer["accepted"])

    async def wait(self, seconds: float) -> None:
        """The experiments replace this, to run the same attacks in fast-forward."""
        await asyncio.sleep(seconds)

    def laptop(self) -> modbus.Client:
        """A Modbus client on the attacker's own laptop."""
        return modbus.Client(targets.check(self.site, self.site.address("faultline", "ops")), self.site.modbus_port,
                             self.site.address("attack_lab", "ops"), 2.0)


class Attack(ABC):
    id = title = who = goal = steps = without = with_ = ""
    techniques: tuple[str, ...] = ()
    layer = ""
    hides = False  # does the operator screen keep looking normal?

    @abstractmethod
    async def start(self, t: Tools) -> None: ...

    async def stop(self, t: Tools) -> None:  # noqa: B027 (optional on purpose: many attacks leave nothing to put back)
        """Put things back. Attacks that change something override this."""

    @classmethod
    def describe(cls) -> dict[str, Any]:
        return {"id": cls.id, "title": cls.title, "who": cls.who, "goal": cls.goal, "steps": cls.steps,
                "without": cls.without, "with": cls.with_, "techniques": list(cls.techniques), "layer": cls.layer,
                "hides": cls.hides}


class FakeLevel(Attack):
    id, title = "A1", "Fake level sensor"
    who = "Someone who controls the field gateway"
    goal = "Make the PLC starve the boiler of water"
    steps = "The reported level climbs by 1.5 % per second. The PLC thinks the drum is filling up and closes the valve."
    without = "The water runs low and the boiler trips in about half a minute. The operator screen looks normal."
    with_ = "The physics check sees that level and flow meters disagree. The PLC moves to Faultline's estimate."
    techniques, layer, hides = ("T1692.002",), "Physics check", True
    rate = 1.5

    async def start(self, t: Tools) -> None:
        await t.gateway("bias", self.rate)
        t.say(f"The gateway now adds {self.rate} % per second to the level reading.")

    async def stop(self, t: Tools) -> None:
        await t.gateway("normal")


class Replay(Attack):
    id, title = "A2", "Replay and close the valve"
    who = "Someone who controls the gateway and has a laptop on the operator network"
    goal = "Shut the water off while the screen shows normal running"
    steps = "Play the last 10 seconds of readings in a loop. Then switch the feed to manual at 0 %."
    without = "The water runs low and the boiler trips in about half a minute. The operator screen shows the recording."
    with_ = "Layer 1 blocks the laptop's command. The replay check notices the repeats and stops the burner."
    techniques, layer, hides = ("T1692.002", "T1692.001"), "Rules and replay check", True

    async def start(self, t: Tools) -> None:
        await t.gateway("replay")
        t.say("The gateway plays back the last 10 seconds.")
        await t.wait(1)
        laptop, mode = t.laptop(), plc_registers()["feed_mode"].address
        self.accepted = False
        try:
            await laptop.write(mode, [1, 0])
            self.accepted = True
            t.say("The laptop closed the feed valve.")
        except modbus.ModbusError as e:
            t.say(f"The laptop's command was refused (Modbus exception {e.code}).")
        finally:
            await laptop.close()

    async def stop(self, t: Tools) -> None:
        await t.gateway("normal")
        if getattr(self, "accepted", False):
            laptop = t.laptop()
            try:
                await laptop.write(plc_registers()["feed_mode"].address, [0])
            except modbus.ModbusError:
                t.say("Could not switch the feed back to automatic. Use Reset.")
            finally:
                await laptop.close()


class FromTheScreen(Attack):
    """Shared by A3 and A6: one valid command from the approved screen."""

    register, value, normal = "", 0.0, 0.0

    async def start(self, t: Tools) -> None:
        r = plc_registers()[self.register]
        t.say(f"The hacked screen sets {self.register} to {self.value:g} {r.unit}".rstrip() + ".")
        self.accepted = await t.hacked_screen(r.address, [r.encode(self.value)])

    async def stop(self, t: Tools) -> None:
        if getattr(self, "accepted", False):
            r = plc_registers()[self.register]
            await t.hacked_screen(r.address, [r.encode(self.normal)])


class HighPressure(FromTheScreen):
    id, title = "A3", "Dangerous pressure setpoint"
    who = "Someone who controls the operator screen"
    goal = "Push the boiler past its pressure limit with a valid command"
    steps = "The approved screen sets the pressure to 16 bar. The boiler trips above 14."
    without = "The boiler trips on high pressure in about 20 seconds. The screen shows it happening."
    with_ = "Layer 1 lets it pass, because the screen is approved. The consequence engine predicts the trip and blocks it."
    techniques, layer = ("T0836",), "Consequence engine"
    register, value, normal = "pressure_sp", 16.0, 10.0


class Scan(Attack):
    id, title = "A4", "Network scan"
    who = "Someone with a laptop on the operator network"
    goal = "Find out what the controller contains"
    steps = "Read many address ranges and try several function codes."
    without = "The scan finishes and nobody notices. Nothing physical happens."
    with_ = "Layer 1 raises an alert and refuses unusual function codes."
    techniques, layer = ("T0846",), "Rules"

    async def start(self, t: Tools) -> None:
        laptop, answers = t.laptop(), 0
        t.say("The laptop starts scanning.")
        try:
            for start in [*range(0, 64, 8), *range(1000, 1064, 8)]:
                try:
                    await laptop.read(start, 8)
                    answers += 1
                except modbus.ModbusError:
                    pass
                await t.wait(0.1)
            for function in (1, 2, 7, 17, 43):
                try:
                    await laptop.send(bytes([function, 0, 0, 0, 1]))
                except (OSError, TimeoutError, modbus.BadFrame):
                    pass
                await t.wait(0.1)
        finally:
            await laptop.close()
        t.say(f"The scan is done. {answers} ranges answered.")


class PatientFakeLevel(FakeLevel):
    id, title = "A5", "Patient fake level"
    goal = "The same as A1, but slowly enough to stay unnoticed"
    steps = "The reported level climbs by only 0.1 % per second."
    without = "The water runs low and the boiler trips after about 6 minutes. The operator screen looks normal all the time."
    with_ = "The fast estimator is dragged along and sees nothing. The slow one notices within about a minute."
    layer = "Physics check (slow estimator)"
    rate = 0.1


class QuietSwitch(FromTheScreen):
    id, title = "A6", "Harmless-looking switch to manual"
    who = "Someone who controls the operator screen, or a careless operator"
    goal = "Cause a trip with a command that looks harmless"
    steps = "Switch the feed to manual. The stored valve position happens to be 0 %."
    without = "The valve closes, the water runs low and the boiler trips in about half a minute."
    with_ = "The consequence engine predicts the trip and blocks it. With a sensible stored position it is allowed."
    techniques, layer = ("T1692.001",), "Consequence engine"
    register, value, normal = "feed_mode", 1, 0


ATTACKS: dict[str, type[Attack]] = {a.id: a for a in (FakeLevel, Replay, HighPressure, Scan, PatientFakeLevel,
                                                      QuietSwitch)}
