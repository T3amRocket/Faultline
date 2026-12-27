"""All six attacks in fast-forward: harm with protection off, none with it on.

The attacks, the boiler and the engine are the same code as in the real services.
Only the network is left out.
"""

import asyncio
import unittest

from attacks.scenarios import ATTACKS
from experiments.bench import Bench, BenchTools
from plc.softplc import SoftPlc

# attack: (the rules that may catch it, latest detection in seconds, harm without protection)
EXPECTED = {
    "A1": ({"P-01"}, 8, "low_water"),
    "A2": ({"R-03", "P-02"}, 2, "low_water"),
    "A3": ({"C-01"}, 1, "high_pressure"),
    "A4": ({"R-02", "R-08"}, 5, None),  # a scan: its harm is that nobody notices
    "A5": ({"P-01"}, 75, "low_water"),
    "A6": ({"C-01"}, 1, "low_water"),
}
SEEDS = (11, 12, 13)


def play(name: str, mode: str, seed: int) -> tuple[Bench, float]:
    bench = Bench(seed, mode)  # type: ignore[arg-type]
    bench.run(40)
    started = bench.now
    bench.launch(ATTACKS[name])
    while bench.now - started < (30 if name == "A4" else 600) and not bench.boiler.trip:
        bench.step()
    return bench, started


class EveryAttack(unittest.TestCase):
    def test_the_list_is_complete(self) -> None:
        self.assertEqual(set(ATTACKS), set(EXPECTED))

    def test_off_does_harm(self) -> None:
        for name, (_, _, harm) in EXPECTED.items():
            for seed in SEEDS:
                with self.subTest(attack=name, seed=seed):
                    bench, _ = play(name, "off", seed)
                    self.assertEqual(bench.boiler.trip, harm)
                    self.assertEqual(bench.events, [])

    def test_protect_prevents_it(self) -> None:
        for name, (rules, limit, _) in EXPECTED.items():
            for seed in SEEDS:
                with self.subTest(attack=name, seed=seed):
                    bench, started = play(name, "protect", seed)
                    self.assertIsNone(bench.boiler.trip)
                    first = next(e for e in bench.events if e.get("rule") in rules)
                    self.assertLessEqual(first["time_ms"] / 1000 - started, limit)

    def test_monitor_sees_it_but_does_not_interfere(self) -> None:
        for name, (rules, _, harm) in EXPECTED.items():
            with self.subTest(attack=name):
                bench, _ = play(name, "monitor", 11)
                self.assertEqual(bench.boiler.trip, harm)
                self.assertTrue(any(e.get("rule") in rules for e in bench.events))

    def test_a_stopped_attack_leaves_nothing_behind(self) -> None:
        """Even without protection, when the attacker's commands were accepted."""
        fresh = SoftPlc()
        for name, kind in ATTACKS.items():
            with self.subTest(attack=name):
                bench = Bench(11, "off")
                bench.run(40)
                attack = bench.launch(kind)
                bench.run(5)
                asyncio.run(attack.stop(BenchTools(bench)))
                bench.run(300)
                self.assertIsNone(bench.tripped)
                self.assertEqual(bench.gateway.mode, "normal")
                for setting in ("pressure_sp", "level_sp", "feed_mode", "burner_enable"):
                    self.assertEqual(bench.plc.get(setting), fresh.get(setting), setting)

    def test_cleaning_up_can_be_refused(self) -> None:
        """The laptop closed the valve while protection was off. Now it is on, and nobody listens to the laptop."""
        bench = Bench(11, "off")
        bench.run(40)
        attack = bench.launch(ATTACKS["A2"])
        bench.run(5)
        bench.engine.set_mode("protect", bench.now, "")
        tools = BenchTools(bench)
        asyncio.run(attack.stop(tools))
        self.assertEqual(bench.gateway.mode, "normal")
        self.assertIn("Use Reset", tools.lines[-1])


if __name__ == "__main__":
    unittest.main()
