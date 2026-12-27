"""The results pages: every number comes from a measurement, and the sentences around them are true too."""

import json
import unittest

from attacks.scenarios import ATTACKS
from experiments import report
from experiments.report import load
from faultline.physics.numbers import ShadowNumbers


class Pages(unittest.TestCase):
    def test_the_pages_show_what_was_measured(self) -> None:
        for page in report.PAGES:
            text = page.read_text(encoding="utf-8")
            self.assertIn("<!-- begin ", text, page.name)
            self.assertEqual(report.fill(text), text, f"{page.name} is out of date. Run: python -m experiments.report")

    def test_every_file_names_the_command_that_made_it(self) -> None:
        for file in (report.DOCS / "results").glob("*.json"):
            result = json.loads(file.read_text(encoding="utf-8"))
            self.assertRegex(result["command"], r"^python -m (experiments|tests)\.", file.name)
            self.assertRegex(result["date"], r"^\d{4}-\d\d-\d\d$", file.name)


class Words(unittest.TestCase):
    """docs/RESULTS.md also says things in words. If a new measurement makes one of them wrong, this fails."""

    def rows(self, file: str = "attacks") -> dict[tuple[str, str], report.Row]:
        return {(r["attack"], r["mode"]): r for r in load(file)["rows"]}

    def test_every_attack_ran_often_enough(self) -> None:
        for row in self.rows().values():
            self.assertGreaterEqual(row["runs"], 30, row["attack"])
        for row in self.rows("real_attacks").values():  # these take real time, so there are fewer
            self.assertGreaterEqual(row["runs"], 3 if row["mode"] == "monitor" else 5, row["attack"])

    def test_attacks_do_harm_without_protection_and_none_with_it(self) -> None:
        for file in ("attacks", "real_attacks"):
            rows = self.rows(file)
            for name in ATTACKS:
                off, on = rows[name, "off"], rows[name, "protect"]
                self.assertEqual(off["harm"], 0 if name == "A4" else off["runs"], f"{file} {name}")
                self.assertEqual((on["harm"], on["noticed"]), (0, on["runs"]), f"{file} {name}")

    def test_scans_in_a_row_are_mostly_noticed_by_the_forbidden_function(self) -> None:
        row = self.rows("real_attacks")["A4", "protect"]
        self.assertEqual(row["rules"]["R-02"]["runs"], row["runs"])
        self.assertLess(row["rules"]["R-07"]["runs"], row["runs"] / 2)

    def test_random_commands_do_harm_only_without_protection(self) -> None:
        result = load("random")
        off, on = result["rows"]
        self.assertEqual((result["commands_each"], on["runs"], on["commands"]), (200, 100, 20_000))
        self.assertGreater(off["harm"], 50)
        self.assertEqual(on["harm"], 0)

    def test_monitor_mode_notices_the_same_and_prevents_nothing(self) -> None:
        rows = self.rows()
        for name in ATTACKS:
            off, monitor, protect = (rows[name, mode] for mode in ("off", "monitor", "protect"))
            self.assertEqual(monitor["harm"], off["harm"], name)
            self.assertEqual(monitor["noticed"], protect["noticed"], name)
            self.assertAlmostEqual(monitor["noticed_after_s"], protect["noticed_after_s"], delta=0.2, msg=name)

    def test_false_readings_end_with_the_burner_off(self) -> None:
        for name in ("A1", "A2", "A5"):
            row = self.rows()[name, "protect"]
            self.assertEqual(row["burner_stopped"], row["runs"], name)

    def test_every_warning_in_normal_running_is_about_manual_feed(self) -> None:
        day = load("normal")
        self.assertEqual(day["about_manual_feed"], day["events"].get("C-02", 0))
        self.assertEqual((day["trips"], day["events_off"]), (0, {}))

    def test_a_slow_lie_wins_and_costs_half_an_hour(self) -> None:
        slow = [r for r in load("drift")["rows"] if r["rate"] < 0.02]
        self.assertTrue(slow)
        for row in slow:
            self.assertEqual((row["noticed"], row["harm"]), (0, row["runs"]), row["rate"])
            self.assertGreaterEqual(row["harm_off_after_s"], 1800)

    def test_a_wrong_flow_meter_looks_like_a_slow_lie(self) -> None:
        n = ShadowNumbers.load()
        self.assertAlmostEqual(0.02 / (n.level_rate * n.normal_flow) * 100, 1.4, delta=0.05)
        for row in load("meter")["rows"]:
            if abs(row["error"]) <= 1:
                self.assertEqual(row["false_alarms"], 0, row["error"])
            elif abs(row["error"]) >= 2:
                self.assertEqual(row["false_alarms"], row["runs"], row["error"])

    def test_the_learned_layer_uses_the_setting_that_the_rule_gave(self) -> None:
        result = load("learning")
        self.assertEqual(result["in_use"], result["chosen"])
        row = next(r for r in result["table"] if r["share"] == result["in_use"])
        self.assertEqual(set(row["noticed"].values()), {0}, "the page says that it noticed no attack")


if __name__ == "__main__":
    unittest.main()
