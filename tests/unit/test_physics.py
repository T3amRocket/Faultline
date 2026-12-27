"""Layers 2, 3 and 4: the estimators, the replay check, the forecast and the learned model."""

import random
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import ClassVar

from common.registers import plc_registers
from common.site import CONFIG
from experiments.bench import Bench, view_of
from faultline.physics.consequence import ConsequenceEngine, PlantState
from faultline.physics.estimator import LevelEstimator
from faultline.physics.learning import Learner, Window, load_normal
from faultline.physics.numbers import ShadowNumbers
from faultline.physics.replay import ReplayDetector
from plant.model import Boiler, Numbers

NORMAL = PlantState(level=50, pressure=10, steam_flow=50, feed_flow=50, burner_cmd=50, pressure_sp=10, level_sp=50,
                    feed_mode=0, feed_manual=0, burner_enable=1)


def forecast() -> ConsequenceEngine:
    return ConsequenceEngine(ShadowNumbers.load(), 300, 5, 2.0, 0.3)


class Estimators(unittest.TestCase):
    @staticmethod
    def alarm_after(gain: float, bias_per_s: float, seconds: int) -> float | None:
        """The PLC closes the valve as the false level rises, so the feed flow falls."""
        estimator, true_level = LevelEstimator("x", gain, 4.0, 1.0, 0.028, 0.1), 50.0
        for i in range(seconds * 5):
            t = i / 5
            shown = true_level + bias_per_s * t
            feed = max(0.0, min(100.0, 50 + 15 * (50 - shown)))
            true_level += 0.028 * (feed - 50) * 0.2
            if estimator.update(shown, feed, 50, 0.2):
                return t
        return None

    def test_sudden_lie(self) -> None:
        self.assertLess(self.alarm_after(0.05, 1.5, 60) or 99, 6)

    def test_patient_lie_fools_the_fast_one_only(self) -> None:
        self.assertIsNone(self.alarm_after(0.05, 0.1, 300))
        self.assertLess(self.alarm_after(0.005, 0.1, 300) or 999, 70)

    def test_a_lying_sensor_loses_its_influence(self) -> None:
        estimator = LevelEstimator("x", 0.05, 4.0, 1.0, 0.028, value=50.0)
        for _ in range(500):
            estimator.update(100, 50, 50, 0.2, trust_sensor=False)
        self.assertAlmostEqual(estimator.value or 0, 50)


class Replay(unittest.TestCase):
    def setUp(self) -> None:
        self.check, self.random = ReplayDetector(600, 3.0, 0.4, 2.0), random.Random(1)

    def reading(self) -> tuple[int, int, int, int]:
        g = self.random.gauss
        return round(5000 + g(0, 15)), round(1000 + g(0, 1.2)), round(5000 + g(0, 15)), round(5000 + g(0, 15))

    def test_an_hour_of_real_noise(self) -> None:
        for i in range(18_000):
            self.assertIsNone(self.check.add(self.reading(), i / 5))

    def test_recording(self) -> None:
        tape = [self.reading() for _ in range(50)]
        for i, r in enumerate(tape):
            self.check.add(r, i / 5)
        found = [self.check.add(tape[i % 50], 10 + i / 5) for i in range(15)]
        self.assertIn("replay", found)

    def test_frozen(self) -> None:
        one = self.reading()
        found = [self.check.add(one, i / 5) for i in range(15)]
        self.assertEqual((found[5], found[-1]), (None, "frozen"))


class Forecasts(unittest.TestCase):
    def test_the_guides_examples(self) -> None:
        """The same command can be harmless or dangerous. Only the state decides."""
        cases: dict[str, tuple[dict[str, float], str]] = {
                 "16 bar": ({"pressure_sp": 16}, "block"), "12 bar": ({"pressure_sp": 12}, "allow"),
                 "just over the trip": ({"pressure_sp": 14.1}, "block"),
                 "manual, valve shut": ({"feed_mode": 1}, "block"),
                 "manual, valve at demand": ({"feed_mode": 1, "feed_manual": 50}, "warn"),
                 "manual, valve wide open": ({"feed_mode": 1, "feed_manual": 100}, "block"),
                 "level almost empty": ({"level_sp": 10}, "block"), "small level change": ({"level_sp": 55}, "allow"),
                 "burner off": ({"burner_enable": 0}, "allow")}
        for name, (writes, expected) in cases.items():
            with self.subTest(name):
                self.assertEqual(forecast().judge(NORMAL, writes).decision, expected)

    def test_a_rescue_is_never_blocked(self) -> None:
        falling = PlantState(20, 10, 50, 0, 50, 10, 50, 1, 0, 1)  # manual at 0 %, almost dry
        self.assertNotEqual(forecast().judge(falling, {"feed_mode": 0}).decision, "block")
        self.assertNotEqual(forecast().judge(falling, {"feed_manual": 60}).decision, "block")

    def test_making_things_worse_is_not_a_rescue(self) -> None:
        slowly_falling = PlantState(40, 10, 50, 44, 50, 10, 50, 1, 44, 1)  # it would trip in a few minutes
        self.assertEqual(forecast().judge(slowly_falling, {"feed_manual": 0}).decision, "block")
        self.assertNotEqual(forecast().judge(slowly_falling, {"feed_manual": 46}).decision, "block")

    def test_close_to_a_limit_nothing_may_get_worse(self) -> None:
        """Both boilers run steadily just inside the safety margin. Left alone, neither would trip."""
        pressure = PlantState(50, 13.71, 50, 50, 50, 13.69, 50, 0, 0, 1)
        level = PlantState(16.9, 10, 50, 50, 50, 10, 17.1, 0, 0, 1)
        for state, writes, blocked in ((pressure, {"pressure_sp": 16}, True), (pressure, {"pressure_sp": 13.72}, True),
                                       (pressure, {"feed_mode": 1}, True), (pressure, {"pressure_sp": 12}, False),
                                       (pressure, {"level_sp": 52}, False), (level, {"feed_mode": 1}, True),
                                       (level, {"pressure_sp": 16}, True), (level, {"level_sp": 50}, False)):
            with self.subTest(pressure=state.pressure, level=state.level, writes=writes):
                self.assertEqual(forecast().judge(state, writes).decision == "block", blocked)
        self.assertEqual(forecast().judge(level, {"pressure_sp": 16}).trip_type, "high_pressure", "the right reason")

    def test_trouble_with_water_is_no_excuse_for_more_pressure(self) -> None:
        """Somebody feeds by hand, a little too little. A trip on low water is already in sight.
        Automatic would prevent it. So a setting that would then be dangerous is refused as well."""
        for level in (18, 25, 30, 38):  # the trip is 36 to 274 seconds away
            drying = PlantState(level, 10, 50, 47, 50, 10, 50, 1, 47, 1)
            self.assertIsNotNone(forecast().simulate(drying, 50).trip_s)
            for writes, blocked in (({"pressure_sp": 13.99}, True), ({"pressure_sp": 11}, False), ({"feed_mode": 0}, False),
                                    ({"feed_manual": 60}, level > 30), ({"feed_manual": 40}, True)):  # 60 % overfills it sooner
                with self.subTest(level=level, writes=writes):
                    self.assertEqual(forecast().judge(drying, writes).decision == "block", blocked)

    def test_a_trap_set_while_the_burner_is_off(self) -> None:
        off = PlantState(50, 9, 0, 0, 0, 10, 50, 0, 0, 0)
        setting = forecast().judge(off, {"pressure_sp": 16})
        self.assertEqual(setting.decision, "warn")
        self.assertIn("After a start", setting.reason)
        trapped = PlantState(50, 9, 0, 0, 0, 16, 50, 0, 0, 0)
        self.assertEqual(forecast().judge(trapped, {"burner_enable": 1}).decision, "block", "the start is refused")
        self.assertEqual(forecast().judge(replace(off, level=15.9), {"pressure_sp": 13.95}).decision, "warn",
                         "low water must not hide the pressure")

    def test_a_start_without_enough_water(self) -> None:
        """The PLC would refuse it too, but with a trip that somebody has to clear by hand."""
        off = PlantState(14.8, 7, 40, 33, 0, 10, 50, 0, 0, 0)
        start = forecast().judge(off, {"burner_enable": 1})
        self.assertEqual((start.decision, start.trip_type), ("block", "low_water"))
        self.assertIn("at once", start.reason)
        self.assertEqual(forecast().judge(replace(off, level=30), {"burner_enable": 1}).decision, "allow")

    def test_it_predicts_what_the_real_program_does(self) -> None:
        """Run the forecast beside the real PLC program and a boiler with the same numbers."""
        for writes in ({}, {"pressure_sp": 13}, {"level_sp": 60}, {"feed_mode": 1, "feed_manual": 45}, {"burner_enable": 0}):
            with self.subTest(writes):
                bench = Bench(1, "off")
                bench.boiler = Boiler(1, Numbers.load())
                bench.run(60)
                state = view_of(bench.plc).plant_state()
                bench.boiler._change_demand = lambda dt: None  # type: ignore[method-assign]  # hold the demand still
                path = forecast().simulate(PlantState(**{**state.__dict__, **writes}), bench.boiler.demand).path
                for name, value in writes.items():
                    r = plc_registers()[name]
                    bench.plc.memory[r.address] = r.encode(value)
                for seconds, level, pressure in path[1:]:
                    while bench.elapsed - 60 < seconds - 0.05:
                        bench.step()
                    self.assertAlmostEqual(bench.boiler.level, level / 100, delta=1.0, msg=f"level after {seconds} s")
                    self.assertAlmostEqual(bench.boiler.pressure, pressure / 100, delta=0.2, msg=f"pressure, {seconds} s")

    def test_fast_enough(self) -> None:
        import time

        engine, started = forecast(), time.perf_counter()
        for _ in range(20):
            engine.judge(NORMAL, {"pressure_sp": 11})
        self.assertLess((time.perf_counter() - started) / 20, 0.05, "one check must stay far below 200 ms")


class Learned(unittest.TestCase):
    learner: ClassVar[Learner]

    @classmethod
    def setUpClass(cls) -> None:
        cls.learner = Learner(load_normal(CONFIG / "normal_windows.csv"), consecutive=5)

    def test_other_columns_are_refused(self) -> None:
        """The columns have no names inside the model. Mixed up, they would only make it useless, without an error."""
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "normal.csv"
            text = (CONFIG / "normal_windows.csv").read_text(encoding="utf-8")
            first, second, rest = text.split(",", 2)
            file.write_text(f"{second},{first},{rest}", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "does not match"):
                load_normal(file)

    def test_normal_running_is_quiet(self) -> None:
        self.learner.reset()
        bench = Bench(77, "off")
        for i in range(1200):
            bench.step()
            if i % 2 == 0:
                v = view_of(bench.plc)
                self.learner.add((v.level, v.pressure, v.steam_flow, v.feed_flow, v.feed_valve_cmd, v.burner_cmd))
            if i % 10 == 0:
                self.assertFalse(self.learner.check())

    def test_an_extreme_state_looks_odd_after_five_checks(self) -> None:
        """Almost no water, none coming in, full fire. The attacks are far less extreme, and
        docs/RESULTS.md says so: at this strict setting the layer notices none of them."""
        self.learner.reset()
        for i in range(50):
            self.learner.add((12 - 0.2 * i, 13.5 + 0.06 * i, 50, 0, 0, 100))
        self.assertEqual([self.learner.check() for _ in range(5)], [False] * 4 + [True])

    def test_a_burner_stop_is_not_judged(self) -> None:
        window = Window()
        for _ in range(60):
            window.add((50, 10, 50, 50, 50, 50))
        self.assertTrue(window.ready)
        window.add((50, 10, 50, 50, 50, 0))
        self.assertFalse(window.ready)


if __name__ == "__main__":
    unittest.main()
