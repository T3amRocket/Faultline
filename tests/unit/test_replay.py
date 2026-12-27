"""Does a replay of the captured packets raise the same alarms that Faultline did?

Incidents with random numbers go through the real proxy and its packet capture. The plant runs
in a closed loop, as in experiments/bench.py. But here no two turns take exactly the same time,
and the replay knows nothing from before the capture, as in real life.
"""

import random
import unittest
from typing import Any
from unittest import mock

from common import modbus
from common.registers import plc_registers
from faultline.proxy import server
from forensics.pcap import read_pcap
from forensics.replay import NOT_IN_A_REPLAY, Start, from_records, rebuild
from gateway.core import Gateway, Mode
from plant.model import Boiler
from tests.unit.test_proxy import HMI, POLICY, SITE, ProxyTest, message

PLANTS = range(4)
AT = {name: register.address for name, register in plc_registers().by_name.items()}


class ReplayTest(ProxyTest):
    async def new_plant(self, seed: int) -> random.Random:
        """A plant that has been running for a while."""
        await self.asyncSetUp()
        self.boiler, self.gateway, self.r = Boiler(seed), Gateway(), random.Random(seed)
        self.clock, self.turns = self.proxy.now(), 0
        self.proxy.now = self.now  # type: ignore[method-assign]
        await self.pass_time(self.r.uniform(35, 40))
        return self.r

    def now(self) -> float:
        """A little time passes between any two messages."""
        self.clock += self.r.uniform(0.00002, 0.0003)
        return self.clock

    async def pass_time(self, seconds: float) -> None:
        end = self.clock + seconds
        while self.clock < end:
            begin, self.turns = self.clock, self.turns + 1
            for _ in range(2):
                commands = self.plc.cycle(self.gateway.pass_on(self.boiler.sensors()).__dict__)
                self.boiler.command(commands["feed_valve_cmd"], commands["burner_cmd"])
                self.boiler.step(0.1)
            await self.proxy.poll()
            if self.turns % 5 == 0:
                await self.proxy.housekeeping()
            self.clock = max(self.clock, begin + self.r.uniform(0.196, 0.204))

    async def set(self, **settings: float) -> None:
        """Send one command from the operator screen, over a connection that is captured."""
        for name, value in settings.items():
            register = plc_registers()[name]
            await self.call(HMI, message(modbus.write_request(register.address, [register.encode(value)])))

    async def lie(self, percent_per_second: float, seconds: float) -> None:
        self.gateway.set_mode("bias", percent_per_second)
        await self.pass_time(seconds)

    async def until_noticed(self) -> None:
        for _ in range(600):
            if not self.proxy.engine.response.trusted:
                return
            await self.pass_time(0.2)
        self.fail("two minutes have passed, and Faultline has not noticed the lie")

    async def confirm(self) -> None:
        """Somebody presses the button again and again, until Faultline accepts it."""
        for _ in range(100):
            if (await self.proxy.post_confirm(self.order('{"user": "olga"}'))).status_code == 200:
                return
            await self.pass_time(0.2)
        self.fail("the readings are fine again, but Faultline does not accept it")

    def same_alarms(self, *expected: str) -> list[dict[str, Any]]:
        """Compare every capture with the records that were sealed before it, as the web app does.
        Returns the replays."""
        self.proxy.finish()
        records, replays = self.records(), []
        self.assertLessEqual(set(expected), {e.get("rule") for e in records}, "this incident is not the one we wanted")
        for i, e in enumerate(records):
            if "sha256" not in e.get("data", {}):
                continue
            capture, before = e["data"], records[:i]
            start, decisions = from_records(before, capture["from_ms"])
            again = rebuild(read_pcap(self.data / "evidence" / "captures" / capture["file"]), POLICY, start, SITE, decisions)
            recorded = [b["rule"] for b in before if b["time_ms"] >= capture["from_ms"] and b.get("rule")]
            self.assertEqual([a["rule"] for a in again["alarms"] if a["rule"]],
                             [rule for rule in recorded if rule not in NOT_IN_A_REPLAY], capture["file"])
            replays.append(again)
        return replays


class SameAlarms(ReplayTest):
    async def test_a_lie_that_grows(self) -> None:
        for seed in PLANTS:
            with self.subTest(plant=seed):
                r = await self.new_plant(seed)
                await self.lie(r.uniform(0.3, 0.8), 25)
                self.same_alarms("P-01")

    async def test_a_sudden_lie(self) -> None:
        for seed in PLANTS:
            with self.subTest(plant=seed):
                await self.new_plant(seed)
                await self.lie(8, 5)
                self.same_alarms("P-01")

    async def test_a_patient_lie_that_ends_as_soon_as_it_is_noticed(self) -> None:
        """It takes up to a minute and a half. So a capture has to reach back that far."""
        for seed in PLANTS:
            with self.subTest(plant=seed):
                r = await self.new_plant(seed)
                self.gateway.set_mode("bias", r.uniform(0.07, 0.1))
                await self.until_noticed()
                await self.pass_time(r.uniform(1, 4))
                self.gateway.set_mode("normal")
                await self.pass_time(5)
                self.same_alarms("P-01")

    async def test_two_incidents_in_a_row(self) -> None:
        """The second capture often begins while the first incident is still going on."""
        for seed in PLANTS:
            with self.subTest(plant=seed):
                r = await self.new_plant(seed)
                lies: list[tuple[Mode, float]] = [("bias", 0.1), ("replay", 0)]
                for lie in r.sample(lies, 2):
                    self.gateway.set_mode(*lie)
                    await self.until_noticed()
                    await self.pass_time(r.uniform(1, 40))
                    self.gateway.set_mode("normal")
                    await self.confirm()
                    await self.pass_time(1)
                    await self.set(burner_enable=1, pressure_sp=r.choice((11, 16)))
                    await self.pass_time(r.uniform(1, 40))
                self.same_alarms("P-01", "P-02")

    async def test_two_lies_and_a_confirmation_between_them(self) -> None:
        for seed in PLANTS:
            with self.subTest(plant=seed):
                r = await self.new_plant(seed)
                await self.lie(r.uniform(0.6, 0.9), 12)
                self.gateway.set_mode("normal")
                await self.confirm()
                await self.pass_time(r.uniform(1, 5))
                await self.lie(r.uniform(0.6, 0.9), 12)
                self.same_alarms("P-01")

    async def test_a_recording_and_frozen_readings(self) -> None:
        for seed in PLANTS:
            with self.subTest(plant=seed):
                await self.new_plant(seed)
                self.gateway.set_mode("replay")
                await self.pass_time(15)
                self.same_alarms("P-02")
            with self.subTest(plant=seed, frozen=True):
                await self.new_plant(seed)
                still = self.boiler.sensors()
                with mock.patch.object(self.gateway, "pass_on", return_value=still):
                    await self.pass_time(15)
                self.same_alarms("P-03")

    async def test_a_reset_and_a_new_mode_just_before(self) -> None:
        for seed in PLANTS:
            with self.subTest(plant=seed):
                r = await self.new_plant(seed)
                await self.proxy.post_mode(self.order('{"mode": "off", "user": "ada", "may_lower": true}'))
                await self.lie(0.5, 35)
                self.boiler.reset()
                self.gateway.set_mode("normal")
                with mock.patch.object(server, "SETTLE_S", 0):
                    await self.proxy.post_reset(self.order('{"user": "ada"}'))
                await self.pass_time(r.uniform(1, 3))
                await self.proxy.post_mode(self.order('{"mode": "protect", "user": "ada"}'))
                await self.pass_time(r.uniform(2, 10))
                await self.lie(0.5, 15)
                self.same_alarms("P-01")

    async def test_commands(self) -> None:
        for seed in PLANTS:
            with self.subTest(plant=seed):
                r = await self.new_plant(seed)
                for _ in range(8):
                    await self.set(pressure_sp=r.choice((9, 10, 11, 15, 16)))
                    await self.pass_time(r.uniform(0.5, 5))
                self.same_alarms("C-01")

    async def test_a_valve_that_is_forgotten_on_manual(self) -> None:
        for seed in PLANTS:
            with self.subTest(plant=seed):
                r = await self.new_plant(seed)
                await self.call(HMI, message(modbus.write_request(AT["feed_mode"], [1, 5000])))
                await self.pass_time(r.uniform(1, 8))
                await self.set(burner_enable=0)  # without fire no steam leaves, so the drum fills up
                await self.pass_time(60)
                self.same_alarms("C-02", "C-04")


class Limits(ReplayTest):
    async def test_a_capture_that_begins_during_an_incident(self) -> None:
        """A minute after the alarm somebody sends a command. By then the first capture is finished. The second one
        begins after the alarm, so only the sealed records can say that the readings are not trusted."""
        lies: tuple[tuple[Mode, str], ...] = (("bias", "P-01"), ("replay", "P-02"))
        for lie, rule in lies:
            with self.subTest(rule):
                await self.new_plant(1)
                self.gateway.set_mode(lie, 8)
                await self.until_noticed()
                await self.pass_time(60)
                await self.set(pressure_sp=11)
                await self.pass_time(35)
                replays = self.same_alarms()
                self.assertEqual([[a["rule"] for a in r["alarms"] if a["rule"]] for r in replays], [[rule], ["S-01"]])
                if rule == "P-01":  # the PLC was running on Faultline's estimate, and the replay goes on with that
                    level, estimate = (replays[1]["frames"][name][0] for name in ("level", "estimate"))
                    self.assertGreater(level, 60, "the lie")
                    self.assertAlmostEqual(estimate, 50, delta=3)

    async def test_a_recorded_confirmation_is_not_judged_again(self) -> None:
        """Faultline checked and accepted it. The replay knows less, so it could find a reason to refuse it: here
        the lie has ended only one second before. Without any confirmation, the readings must stay distrusted."""
        await self.new_plant(1)
        await self.lie(10, 3)
        self.gateway.set_mode("normal")
        await self.pass_time(1)
        confirmed = self.clock
        await self.pass_time(10)
        self.proxy.finish()
        file = next((self.data / "evidence" / "captures").glob("*.pcap"))
        for decisions, trusted in (([(confirmed, "confirm", "protect")], True), ([], False)):
            again = rebuild(read_pcap(file), POLICY, Start(), SITE, decisions)  # type: ignore[arg-type]
            self.assertEqual([a["rule"] for a in again["alarms"] if a["rule"]], ["P-01"])
            self.assertEqual(again["frames"]["trusted"][-1], trusted)

    async def test_a_capture_that_starts_late(self) -> None:
        """Then the replay needs longer than Faultline did. By then the packets already show that Faultline
        switched the PLC to its estimate, and that must not hide the alarm."""
        await self.new_plant(1)
        await self.lie(0.5, 20)
        self.proxy.finish()
        alert = next(e["time_ms"] / 1000 for e in self.records() if e.get("rule") == "P-01")
        packets = list(read_pcap(next((self.data / "evidence" / "captures").glob("*.pcap"))))
        for seconds, later in ((40, 2), (10, 10), (5, 10), (2, 10)):
            with self.subTest(starts_before_the_alert=seconds):
                late = [p for p in packets if p.time > alert - seconds]
                alarms = [a for a in rebuild(late, POLICY, Start(), SITE)["alarms"] if a["rule"]]
                self.assertEqual([a["rule"] for a in alarms], ["P-01"])
                self.assertLess(abs(alarms[0]["ms"] / 1000 - alert), later)

    async def test_a_damaged_capture_never_crashes_it(self) -> None:
        await self.new_plant(1)
        await self.set(pressure_sp=16)
        self.proxy.finish()
        file = next((self.data / "evidence" / "captures").glob("*.pcap"))
        good, r, refused = file.read_bytes(), random.Random(1), 0
        for _ in range(100):
            bad = bytearray(good)
            for _ in range(10):
                bad[r.randrange(24, len(bad))] = r.randrange(256)
            file.write_bytes(bad)
            try:
                rebuild(read_pcap(file), POLICY, Start(), SITE)
            except ValueError:  # which the web app turns into a clear message
                refused += 1
        self.assertTrue(0 < refused < 100, refused)


if __name__ == "__main__":
    unittest.main()
