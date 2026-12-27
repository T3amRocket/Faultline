"""The decision engine with the simulated plant: modes, trust, safe stop and the way back."""

import itertools
import random
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest import mock

from common import modbus as m
from common.site import CONFIG
from experiments.bench import STEP_S, Bench, random_command, view_of
from faultline.proxy import capture
from faultline.proxy.engine import Engine, Override, PlcView, Turn
from faultline.proxy.policy import Mode, parse_policy
from faultline.proxy.response import State
from faultline.proxy.rules import is_burner_stop
from forensics.pcap import read_pcap
from plc.softplc import SoftPlc

STOP = m.parse_request(m.write_request(1028, [0]))


def rules_of(bench: Bench) -> list[str]:
    return [e.get("rule") or e["title"] for e in bench.events]


class BurnerStop(unittest.TestCase):
    """An approved screen can always stop the burner. No mode, state, limit or failure may prevent it."""

    def test_in_every_mode_and_state(self) -> None:
        modes: tuple[Mode, ...] = ("off", "monitor", "protect")
        states: tuple[State, ...] = ("normal", "level_untrusted", "all_untrusted", "safe_stop")
        for mode, state in itertools.product(modes, states):
            with self.subTest(mode=mode, state=state):
                bench = Bench(1, mode)
                bench.run(1)
                bench.engine.response.enter(state, bench.now)
                self.assertEqual(bench.engine.screen(bench.hmi, STOP, "", bench.now).decision, "forward")

    def test_without_any_reading(self) -> None:
        bench = Bench(1, "protect")  # not a single poll has happened
        self.assertEqual(bench.engine.screen(bench.hmi, STOP, "", bench.now).decision, "forward")

    def test_after_too_many_commands(self) -> None:
        bench = Bench(1, "protect")
        bench.run(1)
        codes = [bench.send(bench.hmi, 1024, [1000 + i]) for i in range(15)]
        self.assertEqual(codes[-1], m.DEVICE_BUSY)
        self.assertEqual(bench.send(bench.hmi, 1028, [0]), 0)
        self.assertEqual(bench.plc.get("burner_enable"), 0)

    def test_it_never_needs_a_forecast(self) -> None:
        bench = Bench(1, "protect")
        bench.run(1)
        bench.engine.predict = None  # type: ignore[assignment]  # would crash if anyone called it
        self.assertEqual(bench.send(bench.hmi, 1028, [0]), 0)

    def test_nothing_else_gets_this_privilege(self) -> None:
        for values, address in (([1], 1028), ([0, 1], 1028), ([0, 0], 1027), ([0], 1027)):
            request = m.parse_request(m.write_request(address, values))
            self.assertFalse(is_burner_stop(request), (address, values))

    def test_a_stop_beats_an_older_start(self) -> None:
        """The start was still waiting, or being checked, when somebody pressed stop. No mode may undo that stop."""
        start = m.parse_request(m.write_request(1028, [1]))
        for mode in ("off", "monitor", "protect"):
            with self.subTest(mode=mode):
                bench = Bench(1, mode)
                bench.run(1)
                bench.send(bench.hmi, 1028, [0])
                bench.run(1)
                ticket = bench.engine.stops  # the start arrives now
                checking = bench.engine.screen(bench.hmi, start, "", bench.now, ticket)
                bench.send(bench.hmi, 1028, [0])
                waited = bench.engine.screen(bench.hmi, start, "", bench.now, ticket)
                self.assertEqual((waited.decision, waited.rule), ("refuse", "S-03"))
                if checking.state:  # in "off" mode nothing is checked, so nothing can take long
                    answer = bench.engine.settle(checking, bench.engine.predict(checking.state, checking.writes), bench.now)
                    self.assertEqual((answer.decision, answer.rule), ("refuse", "S-03"))
                self.assertEqual(bench.send(bench.hmi, 1028, [1]), 0, "a new start is fine")


class Modes(unittest.TestCase):
    def test_off_and_monitor_change_nothing(self) -> None:
        """Same boiler, same attack: the plant must behave exactly as without Faultline."""
        ends = {}
        for mode in ("off", "monitor"):
            bench = Bench(5, mode)
            bench.run(20)
            self.assertEqual(bench.send(bench.hmi, 1024, [1600]), 0)
            bench.run(30)
            ends[mode] = (bench.boiler.trip, bench.boiler.trip_time, bench.boiler.level, bench.boiler.pressure)
            self.assertEqual(bool(bench.events), mode == "monitor")
        self.assertEqual(ends["off"], ends["monitor"])
        self.assertEqual(ends["off"][0], "high_pressure")

    def test_monitor_says_what_it_would_have_done(self) -> None:
        bench = Bench(5, "monitor")
        bench.run(1)
        bench.send(bench.hmi, 1024, [1600])
        self.assertEqual(bench.events[-1]["action"], "would_block")
        self.assertIn("would not have got it", bench.events[-1]["message"])

    def test_monitor_reports_a_forgotten_valve_once(self) -> None:
        bench = Bench(1, "monitor")
        bench.run(60)
        bench.send(bench.hmi, 1026, [1, 5000])
        bench.run(10)
        bench.send(bench.hmi, 1028, [0])
        bench.run(120)
        self.assertEqual([e["action"] for e in bench.events if e.get("rule") == "C-04"], ["would_block"])
        self.assertEqual(bench.tripped, "high_water", "monitor mode only watches")

    def test_no_change_of_mode_during_an_incident(self) -> None:
        bench = Bench(5, "protect")
        bench.run(5)
        bench.gateway.set_mode("bias", 1.5)
        bench.run(6)
        self.assertFalse(bench.engine.set_mode("off", bench.now, "eve")[0])
        self.assertEqual(bench.engine.mode, "protect")


class FailSafe(unittest.TestCase):
    def test_a_crashed_check_refuses_the_command(self) -> None:
        bench = Bench(1, "protect")
        bench.run(1)
        s = bench.engine.screen(bench.hmi, m.parse_request(m.write_request(1024, [1050])), "", bench.now)
        answer = bench.engine.settle(s, None, bench.now)
        self.assertEqual((answer.decision, answer.rule, answer.code), ("refuse", "F-01", m.DEVICE_BUSY))

    def test_old_readings_refuse_the_command(self) -> None:
        bench = Bench(1, "protect")
        bench.run(1)
        for engine, when in ((bench.engine, bench.now + 1.5), (Bench(1, "protect").engine, 0)):  # old, or none yet
            s = engine.screen(bench.hmi, m.parse_request(m.write_request(1024, [1050])), "", when)
            self.assertEqual((s.decision, s.rule), ("refuse", "S-02"))

    def test_two_commands_that_are_only_dangerous_together(self) -> None:
        bench = Bench(1, "protect")
        bench.run(1)
        self.assertEqual(bench.send(bench.hmi, 1027, [0]), 0)  # harmless: the PLC is in automatic
        self.assertEqual(bench.send(bench.hmi, 1026, [1]), m.ILLEGAL_VALUE)  # before the next poll

    def test_an_empty_plc_is_not_an_attack(self) -> None:
        """Right after the start the PLC's registers are all 0."""
        bench = Bench(1, "protect")
        view = PlcView(**{**view_of(bench.plc).__dict__, "level": 0, "status": 2})
        for i in range(50):
            self.assertEqual(bench.engine.poll(view, bench.now + i / 5).events, [])


class Gap(unittest.TestCase):
    """For some seconds no readings arrive. That is no attack, but it must not hide one either."""

    @staticmethod
    def without_plc(bench: Bench, seconds: float) -> None:
        """The PLC crashes and comes back with its burner off. The boiler goes on without it."""
        for _ in range(round(seconds / STEP_S)):
            bench.boiler.step(STEP_S)
            bench.ticks += 1
        bench.plc = SoftPlc()
        bench.plc.handle(STOP)

    def test_a_plc_restart_is_not_an_attack(self) -> None:
        for seed, seconds, burner in itertools.product(range(1, 6), (2, 4, 8, 20, 90), (0, 1)):
            with self.subTest(seed=seed, seconds=seconds, burner=burner):
                bench = Bench(seed, "protect")
                bench.run(30)
                if not burner:
                    bench.send(bench.hmi, 1028, [0])
                    bench.run(3)
                self.without_plc(bench, seconds)
                bench.run(30)
                self.assertEqual(rules_of(bench), [])
                self.assertEqual(bench.engine.response.state, "normal")

    def test_a_lie_after_a_gap_is_noticed(self) -> None:
        """Only the connection to Faultline is cut, and the plant runs on. Meanwhile someone starts to lie."""
        for seed, seconds in itertools.product(range(1, 6), (2, 4, 8, 20, 90)):
            with self.subTest(seed=seed, seconds=seconds):
                bench = Bench(seed, "protect")
                bench.run(30)
                with mock.patch.object(bench.engine, "poll", return_value=Turn()):
                    bench.run(seconds)
                bench.gateway.set_mode("bias", 1.5)
                bench.run(10)
                self.assertEqual(rules_of(bench)[:1], ["P-01"])

    def test_a_lie_during_the_gap_is_noticed(self) -> None:
        for seed in range(1, 6):
            with self.subTest(seed=seed):
                bench = Bench(seed, "protect")
                bench.run(30)
                bench.gateway.set_mode("bias", 1.5)
                with mock.patch.object(bench.engine, "poll", return_value=Turn()):
                    bench.run(8)
                bench.run(3)
                self.assertEqual(rules_of(bench)[:1], ["P-01"])

    def test_a_known_liar_has_no_say_after_a_gap(self) -> None:
        """Whatever the sensor says after the gap, the estimate must be the same."""
        estimates = []
        for lie in (5, 90):
            bench = Bench(3, "protect")
            bench.run(20)
            bench.gateway.set_mode("bias", 1.5)
            bench.run(8)
            self.assertEqual(bench.engine.response.state, "level_untrusted")
            assert bench.engine.view
            bench.engine.poll(replace(bench.engine.view, level=lie), bench.now + 10)
            estimates.append(bench.engine.slow.value)
        self.assertEqual(*estimates)


class Distrust(unittest.TestCase):
    def attacked(self, seconds: float, rate: float = 1.5) -> Bench:
        bench = Bench(3, "protect")
        bench.run(20)
        bench.gateway.set_mode("bias", rate)
        bench.run(seconds)
        return bench

    def test_estimate_first_then_the_switch(self) -> None:
        bench = Bench(3, "protect")
        bench.run(20)
        bench.gateway.set_mode("bias", 1.5)
        turns = []
        while bench.engine.response.trusted:
            bench.apply = lambda turn: turns.append(turn)  # type: ignore[method-assign]
            bench.step()
        self.assertEqual([address for address, _ in turns[-1].writes], [1030, 1029])

    def test_the_boiler_keeps_running_on_the_estimate(self) -> None:
        bench = self.attacked(60)
        self.assertEqual(bench.engine.response.state, "level_untrusted")
        self.assertIsNone(bench.boiler.trip)
        self.assertGreater(bench.boiler.burner, 40)
        self.assertTrue(45 < bench.boiler.level < 55)

    def test_commands_wait_until_someone_confirms(self) -> None:
        bench = self.attacked(6)
        self.assertEqual(bench.send(bench.hmi, 1024, [1050]), m.DEVICE_BUSY)
        self.assertEqual(rules_of(bench)[-1], "S-01")

    def test_two_minutes_then_a_safe_stop(self) -> None:
        bench = self.attacked(6)
        since = bench.engine.response.since
        while bench.engine.response.state != "safe_stop":
            bench.step()
        self.assertAlmostEqual(bench.now - since, 120, delta=0.5)
        bench.run(3)
        self.assertEqual(bench.plc.get("burner_enable"), 0)

    def test_it_never_goes_back_by_itself(self) -> None:
        bench = self.attacked(6)
        bench.gateway.set_mode("normal")
        bench.run(60)
        self.assertEqual(bench.engine.response.state, "level_untrusted")

    def test_confirming_works_only_when_the_readings_agree(self) -> None:
        bench = self.attacked(10)
        ok, why, _ = bench.engine.confirm(bench.now, "olga")
        self.assertFalse(ok)
        self.assertIn("still disagree", why)
        bench.gateway.set_mode("normal")
        bench.run(8)
        ok, _, turn = bench.engine.confirm(bench.now, "olga")
        self.assertTrue(ok)
        bench.apply(turn)
        bench.run(60)
        self.assertEqual((bench.engine.response.state, bench.plc.get("level_source")), ("normal", 0))
        self.assertIsNone(bench.boiler.trip)

    def test_replay_stops_the_burner_at_once(self) -> None:
        bench = Bench(3, "protect")
        bench.run(20)
        bench.gateway.set_mode("replay")
        bench.run(10)
        self.assertEqual(bench.engine.response.history, ["all_untrusted", "safe_stop"])
        self.assertEqual(bench.plc.get("burner_enable"), 0)
        self.assertFalse(bench.engine.confirm(bench.now, "olga")[0], "the recording still runs")

    def test_a_stop_that_does_not_work_is_repeated_and_reported(self) -> None:
        bench = Bench(3, "protect")
        bench.run(20)
        stuck = view_of(bench.plc)  # a PLC that ignores the stop and still says "enabled"
        bench.engine.response.enter("all_untrusted", bench.now)
        writes, titles = [], []
        for i in range(60):
            noisy = PlcView(**{**stuck.__dict__, "level": 50 + (i % 7) / 100, "pressure": 10 + i / 100})
            turn = bench.engine.poll(noisy, bench.now + i / 5)
            writes += [a for a, _ in turn.writes]
            titles += [e["title"] for e in turn.events]
        self.assertGreater(writes.count(1026), 5)
        self.assertIn("The safe stop did not work", titles)


class SafeStop(unittest.TestCase):
    """Without fire no steam leaves the drum. So a feed valve that stays open would overfill it."""

    def test_the_drum_stays_safe_for_an_hour(self) -> None:
        for name, attack, manual in (("replay", ("replay", 0.0), False), ("replay, feed on manual", ("replay", 0.0), True),
                                     ("false level", ("bias", 1.5), False), ("false level, manual", ("bias", 1.5), True)):
            with self.subTest(name):
                bench = Bench(2, "protect")
                bench.run(60)
                if manual:
                    self.assertEqual(bench.send(bench.hmi, 1026, [1, round(view_of(bench.plc).steam_flow * 100)]), 0)
                    bench.run(10)
                bench.gateway.set_mode(*attack)  # type: ignore[arg-type]
                bench.run(3600)
                self.assertEqual((bench.engine.response.state, bench.tripped), ("safe_stop", None))
                self.assertTrue(20 < bench.boiler.level < 80, f"real level {bench.boiler.level:.0f} %")

    def test_the_way_back(self) -> None:
        """After the confirmation the feed is on automatic again, and a start works at once."""
        bench = Bench(2, "protect")
        bench.run(60)
        bench.gateway.set_mode("replay")
        bench.run(600)
        bench.gateway.set_mode("normal")
        bench.run(10)
        ok, _, turn = bench.engine.confirm(bench.now, "olga")
        self.assertTrue(ok)
        bench.apply(turn)
        self.assertEqual(bench.plc.get("feed_mode"), 0)
        self.assertEqual(bench.send(bench.hmi, 1028, [1]), 0, "before the next reading arrives")
        bench.run(300)
        self.assertIsNone(bench.tripped)
        self.assertTrue(45 < bench.boiler.level < 55)


class HackedScreen(unittest.TestCase):
    """An approved screen in the wrong hands, sending only commands that look harmless."""

    def test_it_cannot_sneak_past_the_safety_margin(self) -> None:
        """Park the pressure just below the margin, wait for a reading above it, and then push."""
        for name, push in (("in one step", lambda reading: 16.0), ("a little each time", lambda reading: reading)):
            for seed in (1, 2, 3):
                with self.subTest(name, seed=seed):
                    bench = Bench(seed, "protect")
                    bench.run(60)
                    self.assertEqual(bench.send(bench.hmi, 1024, [1369]), 0)
                    for _ in range(600):
                        bench.run(1)
                        assert bench.engine.view
                        if bench.engine.view.pressure > 13.7:
                            bench.send(bench.hmi, 1024, [round(push(bench.engine.view.pressure) * 100)])
                    self.assertIsNone(bench.tripped)
                    self.assertLess(bench.plc.get("pressure_sp"), 13.7)

    def test_manual_feed_and_then_a_burner_stop(self) -> None:
        """Both are allowed. But together they would overfill the drum in 40 seconds."""
        for seed in (1, 2, 3):
            with self.subTest(seed=seed):
                bench = Bench(seed, "protect")
                bench.run(60)
                self.assertEqual(bench.send(bench.hmi, 1026, [1, round(view_of(bench.plc).steam_flow * 100)]), 0)
                bench.run(10)
                self.assertEqual(bench.send(bench.hmi, 1028, [0]), 0, "a stop always goes through")
                bench.run(600)
                self.assertIsNone(bench.tripped)
                self.assertEqual((rules_of(bench), bench.plc.get("feed_mode")), (["C-02", "C-04"], 0))

    def test_manual_feed_that_is_slightly_wrong(self) -> None:
        """Too little water by 3 %. The boiler would trip after about seven minutes, later than any forecast looks."""
        bench = Bench(1, "protect")
        bench.run(60)
        self.assertEqual(bench.send(bench.hmi, 1026, [1, round(view_of(bench.plc).steam_flow * 100) - 300]), 0)
        bench.run(1800)
        self.assertIsNone(bench.tripped)
        self.assertEqual(rules_of(bench), ["C-02", "C-04"])

    def test_right_after_a_start(self) -> None:
        """The main steam valve opens slowly. The small steam flow of the first seconds is not what the plant needs."""
        for seconds in (1, 3, 8, 15, 30, 45):
            with self.subTest(seconds=seconds):
                bench = Bench(1, "protect")
                bench.run(60)
                bench.send(bench.hmi, 1028, [0])
                bench.run(60)
                self.assertEqual(bench.send(bench.hmi, 1028, [1]), 0)
                bench.run(seconds)
                code = bench.send(bench.hmi, 1026, [1, round(view_of(bench.plc).steam_flow * 100)])
                if seconds <= 8:
                    self.assertEqual(code, m.ILLEGAL_VALUE)
                bench.run(900)
                self.assertIsNone(bench.tripped)

    def test_a_bad_setpoint_cannot_wait_behind_a_manual_valve(self) -> None:
        """On manual, the level setpoint does nothing. But it would, once the valve is back on automatic."""
        for stopped in (False, True):
            with self.subTest(burner="off" if stopped else "on"):
                bench = Bench(1, "protect")
                bench.run(60)
                self.assertEqual(bench.send(bench.hmi, 1026, [1, round(view_of(bench.plc).steam_flow * 100)]), 0)
                if stopped:
                    bench.send(bench.hmi, 1028, [0])
                for address, value in ((1025, 9384), (1025, 1500), (1024, 1600)):
                    # Low water and high pressure cannot trip a boiler that is off. The next start is checked.
                    expected = 0 if stopped and value != 9384 else m.ILLEGAL_VALUE
                    self.assertEqual(bench.send(bench.hmi, address, [value]), expected, (address, value))
                self.assertEqual(bench.send(bench.hmi, 1025, [6000]), 0)
                bench.run(600)
                self.assertIsNone(bench.tripped)

    def test_random_commands_never_trip_the_boiler(self) -> None:
        """No plan at all, but every combination of settings. Seed 114 once found the hole above."""
        for seed in (114, 1, 2):
            with self.subTest(seed=seed):
                bench, choose = Bench(seed, "protect"), random.Random(seed)
                bench.run(30)
                for _ in range(300):
                    random_command(bench, choose)
                self.assertIsNone(bench.tripped)


class Standstill(unittest.TestCase):
    """With the burner off nothing flows. The sensors then show so little noise that
    true readings repeat by chance. That must not look like a recording."""

    def test_an_hour_with_the_burner_off_is_quiet(self) -> None:
        for seed in (1, 2, 3):
            with self.subTest(seed=seed):
                bench = Bench(seed, "protect")
                bench.run(60)
                bench.send(bench.hmi, 1028, [0])
                bench.run(3600)
                self.assertEqual(rules_of(bench), [])
                self.assertEqual(bench.send(bench.hmi, 1028, [1]), 0)
                bench.run(300)
                self.assertEqual(rules_of(bench), [])

    def test_a_recording_is_still_noticed(self) -> None:
        """Both ways: a recording of the standstill, and one of normal running, played while nothing runs."""
        for running in (False, True):
            with self.subTest(recorded_while_running=running):
                bench = Bench(1, "protect")
                bench.run(60)
                if not running:
                    bench.send(bench.hmi, 1028, [0])
                    bench.run(900)
                bench.gateway.set_mode("replay")
                bench.send(bench.hmi, 1028, [0])
                bench.run(20)
                self.assertEqual(rules_of(bench)[:1], ["P-02"])
                self.assertFalse(bench.engine.confirm(bench.now, "olga")[0], "still being replayed")


class Restart(unittest.TestCase):
    """Killing Faultline during an incident must not count as "all clear"."""

    def test_while_the_plc_runs_on_the_estimate(self) -> None:
        bench = Bench(3, "protect")
        bench.run(20)
        bench.gateway.set_mode("bias", 1.5)
        bench.run(6)
        old = bench.engine
        bench.engine = Engine(old.policy, old.digest, old.numbers, old.site, "protect")
        bench.run(1)
        self.assertEqual(bench.engine.response.state, "safe_stop")
        self.assertEqual(bench.plc.get("burner_enable"), 0)

    def test_after_a_replay(self) -> None:
        bench = Bench(3, "protect")
        old = bench.engine
        bench.engine = Engine(old.policy, old.digest, old.numbers, old.site, "protect", unfinished=True)
        bench.run(1)
        self.assertEqual(bench.engine.response.state, "safe_stop")


class Overrides(unittest.TestCase):
    def setUp(self) -> None:
        self.bench = Bench(1, "protect")
        self.bench.run(1)

    def allow(self, **changes: Any) -> None:
        fields: dict[str, Any] = {"id": "7", "device": "hmi", "writes": {1024: 1600}, "expires": self.bench.now + 60,
                                  "requested_by": "olga", "approved_by": "egon", **changes}
        self.bench.engine.overrides.append(Override(**fields))

    def test_exactly_this_command_exactly_once(self) -> None:
        self.allow()
        self.assertEqual(self.bench.send(self.bench.hmi, 1024, [1650]), m.ILLEGAL_VALUE, "another value")
        self.assertEqual(self.bench.send(self.bench.hmi, 1024, [1600]), 0)
        self.assertEqual(self.bench.events[-1]["data"]["override"], "7")
        self.assertEqual(self.bench.engine.overrides, [])

    def test_too_late_or_from_another_device(self) -> None:
        self.allow(expires=self.bench.now - 1)
        self.allow(device="attack_lab")
        self.assertEqual(self.bench.send(self.bench.hmi, 1024, [1600]), m.ILLEGAL_VALUE)

    def test_never_while_the_readings_are_not_trusted(self) -> None:
        self.allow()
        self.bench.engine.response.enter("level_untrusted", self.bench.now)
        self.assertEqual(self.bench.send(self.bench.hmi, 1024, [1600]), m.DEVICE_BUSY)


class NewPolicy(unittest.TestCase):
    def test_a_policy_change_keeps_the_state(self) -> None:
        bench = Bench(1, "protect")
        bench.run(60)
        level = bench.engine.slow.value
        text = (CONFIG / "policy.yaml").read_text(encoding="utf-8").replace("pressure_sp: [0, 20]", "pressure_sp: [0, 11]")
        bench.engine.set_policy(parse_policy(text), "new")
        self.assertEqual(bench.engine.slow.value, level)
        self.assertEqual(bench.send(bench.hmi, 1024, [1200]), m.ILLEGAL_VALUE)
        bench.run(30)
        self.assertEqual(rules_of(bench), ["R-06"])


class Captures(unittest.TestCase):
    def test_it_cannot_fill_the_memory(self) -> None:
        recorder = capture.Recorder(Path(tempfile.mkdtemp()))
        with mock.patch.object(capture, "MOST_PACKETS", 100):
            recorder.alert("capture-000001", 0)
            for port in range(5000):  # thousands of connections, and a disk that takes nothing
                recorder.see(("127.10.1.66", port), ("127.10.1.20", 502), b"x", 0)
        self.assertLessEqual(len(recorder.buffer), 201)
        self.assertLessEqual(len(recorder.sequence), 2000)

    def test_a_file_that_ends_in_the_middle(self) -> None:
        recorder = capture.Recorder(Path(tempfile.mkdtemp()))
        recorder.alert("capture-000001", 0)
        for i in range(3):
            recorder.see(("127.10.1.66", 1), ("127.10.1.20", 502), bytes([i]), i)
        recorder.tick(3, stopping=True)
        file = recorder.folder / "capture-000001.pcap"
        content = file.read_bytes()
        for cut, left in ((1, 2), (45, 2), (60, 1)):
            file.write_bytes(content[:-cut])
            self.assertEqual([p.payload for p in read_pcap(file)], [b"\0", b"\1", b"\2"][:left])
        file.write_bytes(b"something else entirely, and long enough")
        with self.assertRaisesRegex(ValueError, "not a capture written by Faultline"):
            list(read_pcap(file))

    def test_what_goes_in_comes_out(self) -> None:
        recorder = capture.Recorder(Path(tempfile.mkdtemp()))
        a, b = ("127.10.1.10", 50000), ("127.10.1.20", 502)
        for i in range(200):
            recorder.see(a, b, bytes([i]) * 12, 1000 + i)
        recorder.alert("capture-000001", 1200)
        self.assertIsNone(recorder.tick(1210))
        recorder.see(b, a, b"answer", 1215)
        done = recorder.tick(1231)
        assert done
        packets = list(read_pcap(recorder.folder / "capture-000001.pcap"))
        self.assertEqual(len(packets), done["packets"])
        self.assertEqual(packets[0].payload, bytes([79]) * 12, "it starts two minutes before the alert")
        self.assertEqual((packets[-1].source, packets[-1].payload), (b, b"answer"))
        raw = (recorder.folder / "capture-000001.pcap").read_bytes()
        self.assertEqual(capture.checksum(raw[40:60]), 0, "Wireshark would complain about a wrong IP checksum")

    def test_the_next_capture_does_not_reach_back_past_the_last_alert(self) -> None:
        recorder, found = capture.Recorder(Path(tempfile.mkdtemp())), []
        for t in range(500):
            recorder.see(("127.10.1.10", 50000), ("127.10.1.20", 502), b"one message each second", t)
            if t in (200, 210, 280, 450):
                recorder.alert(f"capture-{t:06d}", t)
            if done := recorder.tick(t):
                found.append((done["from_ms"] // 1000, done["to_ms"] // 1000))
        self.assertEqual(found, [(80, 240), (211, 310), (330, 480)])


if __name__ == "__main__":
    unittest.main()
