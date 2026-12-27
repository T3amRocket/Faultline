"""Layer 1 and the policy file."""

import re
import unittest

from common import modbus as m
from common.registers import plc_registers
from common.site import CONFIG
from faultline.proxy.policy import PolicyError, parse_policy, policy_hash
from faultline.proxy.rules import Rules

TEXT = (CONFIG / "policy.yaml").read_text(encoding="utf-8")
HMI, LAPTOP = ("10", "hmi"), ("66", "attack_lab")


def write(address: int, *values: int) -> m.Request:
    return m.parse_request(m.write_request(address, values))


def read(address: int, count: int = 1) -> m.Request:
    return m.parse_request(m.read_request(address, count))


class Documents(unittest.TestCase):
    def test_the_table_lists_every_rule_in_the_code(self) -> None:
        root = CONFIG.parent
        code = "".join(file.read_text(encoding="utf-8") for file in (root / "faultline" / "proxy").glob("*.py"))
        table = re.findall(r"^\| ([A-Z]-\d\d) \|", (root / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8"), re.M)
        self.assertEqual(sorted(table), sorted(set(re.findall(r'"([A-Z]-\d\d)"', code))))


class LayerOne(unittest.TestCase):
    def setUp(self) -> None:
        self.rules, self.now = Rules(parse_policy(TEXT)), 1000.0

    def ask(self, who: tuple[str, str], request: m.Request, after: float = 1.0) -> tuple[str, int | None]:
        """The last finding: (rule, exception code)."""
        self.now += after
        found = self.rules.check(*who, request, self.now)
        return (found[-1].rule, found[-1].refuse_with) if found else ("", None)

    def test_each_rule(self) -> None:
        cases = {
            "normal read": (HMI, read(0, 8), ("", None)),
            "normal write": (HMI, write(1024, 1100), ("", None)),
            "R-02 function code": (LAPTOP, m.Request(43), ("R-02", m.ILLEGAL_FUNCTION)),
            "R-03 unapproved device": (LAPTOP, write(1024, 1100), ("R-03", m.ILLEGAL_VALUE)),
            "R-03 also for a burner stop": (LAPTOP, write(1028, 0), ("R-03", m.ILLEGAL_VALUE)),
            "R-04 protected register": (HMI, write(1029, 1), ("R-04", m.ILLEGAL_ADDRESS)),
            "R-04 hidden in a longer write": (HMI, write(1027, 0, 0, 1), ("R-04", m.ILLEGAL_ADDRESS)),
            "R-05 outside": (HMI, write(5, 100), ("R-05", m.ILLEGAL_ADDRESS)),
            "R-06 impossible value": (HMI, write(1024, 60000), ("R-06", m.ILLEGAL_VALUE)),
            "R-06 neither auto nor manual": (HMI, write(1026, 7), ("R-06", m.ILLEGAL_VALUE)),
            "burner stop": (HMI, write(1028, 0), ("", None)),
        }
        for name, (who, request, expected) in cases.items():
            with self.subTest(name):
                self.setUp()
                self.assertEqual(self.ask(who, request), expected)

    def test_reading_without_approval_only_warns(self) -> None:
        self.assertEqual(self.ask(LAPTOP, read(0)), ("R-07", None))
        self.assertEqual(self.ask(LAPTOP, read(0)), ("", None), "and not again for every message")
        self.assertEqual(self.ask(LAPTOP, read(0), after=61), ("R-07", None))

    def test_too_many_commands_but_the_stop_still_works(self) -> None:
        for _ in range(10):
            self.assertEqual(self.ask(HMI, write(1024, 1100), 0.1), ("", None))
        self.assertEqual(self.ask(HMI, write(1024, 1100), 0.1), ("R-09", m.DEVICE_BUSY))
        for _ in range(50):
            self.assertEqual(self.ask(HMI, write(1028, 0), 0.01), ("", None))
        self.assertEqual(self.ask(HMI, write(1024, 1100), 11), ("", None))

    def test_scan(self) -> None:
        self.ask(LAPTOP, read(0))
        found = [self.ask(LAPTOP, read(a, 8), 0.1)[0] for a in range(0, 64, 8)]
        self.assertEqual(found.count("R-08"), 1)

    def test_the_operator_screen_is_not_a_scanner(self) -> None:
        for _ in range(500):  # what the real screen does, plus an operator who sets everything
            for request in (read(0, 8), read(1024, 5)):
                self.assertEqual(self.ask(HMI, request, 0.1), ("", None))
        self.assertEqual(self.ask(HMI, write(1024, 1000, 5000, 0, 0, 1)), ("", None))


class PolicyFile(unittest.TestCase):
    def refused(self, old: str, new: str, why: str) -> None:
        self.assertIn(old, TEXT)
        with self.assertRaises(PolicyError) as e:
            parse_policy(TEXT.replace(old, new), frozenset({"hmi"}))
        self.assertIn(why, str(e.exception))

    def test_dangerous_changes_are_refused(self) -> None:
        self.refused("protected: {from: 1029, to: 1031}", "protected: {from: 1030, to: 1031}", "must stay protected")
        self.refused("writable: {from: 1024, to: 1028}", "writable: {from: 1024, to: 1029}", "must stay protected")
        self.refused("writable: {from: 1024, to: 1028}", "writable: {from: 1024, to: 1027}", "able to stop the burner")
        self.refused("function_codes: [3, 4, 6, 16]", "function_codes: [3, 4]", "able to stop the burner")
        self.refused("rights: [read, write]", "rights: [read]", "nobody can stop the burner")
        self.refused("name: hmi", "name: laptop", "not on the site map")
        self.refused("check_ms: 200", "check_ms: 5000", "timing.check_ms")
        self.refused("pressure_sp: [0, 20]", "pressure_sp: [20, 0]", "wrong way round")
        self.refused("  feed_manual: [0, 100]\n", "", "feed_manual can be written, so it needs a value limit")
        self.refused("  level_sp:", "  water:", "level_sp can be written, so it needs a value limit")
        self.refused("value_limits:", "value_limits:\n  water: [0, 1]\n #", "unknown register in value_limits: water")
        self.refused("reserved_for_approved: 5", "reserved_for_approved: 20", "fewer than the total")

    def test_broken_text(self) -> None:
        for text in ("", "- a\n- b", "a: [", "name: x\nunknown: 1", "&a [*a]", "x" * 30_000):
            with self.subTest(text[:20]), self.assertRaises(PolicyError):
                parse_policy(text)

    def test_yaml_must_mean_what_it_says(self) -> None:
        bomb = ["base: &a0 {k: 1}"] + [f"m{i}: &a{i} {{<<: [*a{i - 1}, *a{i - 1}]}}" for i in range(1, 25)]
        cases = {"aliases": "\n".join(bomb), "twice": TEXT + "\nname: another name\n",
                 "nested too deeply": "a: " + "[" * 9000}
        for reason, text in cases.items():
            with self.subTest(reason), self.assertRaisesRegex(PolicyError, reason):
                parse_policy(text)

    def test_yaml_cannot_run_code(self) -> None:
        with self.assertRaises(PolicyError):
            parse_policy("name: !!python/object/apply:os.getcwd []")

    def test_hash_ignores_only_line_endings(self) -> None:
        self.assertEqual(policy_hash(TEXT), policy_hash(TEXT.replace("\n", "\r\n")))
        self.assertNotEqual(policy_hash(TEXT), policy_hash(TEXT + " "))

    def test_every_writable_register_has_a_limit(self) -> None:
        policy = parse_policy(TEXT)
        for r in plc_registers().by_name.values():
            if r.address in policy.writable:
                self.assertIn(r.name, policy.value_limits)


if __name__ == "__main__":
    unittest.main()
