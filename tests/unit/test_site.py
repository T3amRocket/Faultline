"""The configuration must keep its promises: who can reach what, and on which computer."""

import ast
import ipaddress
import unittest

from attacks import targets
from common.registers import RegisterMap, plc_registers
from common.site import CONFIG, ROOT, Site, load_yaml
from common.site import Site as SiteMap

SITE = Site(load_yaml(CONFIG / "site.yaml"))


class Conduits(unittest.TestCase):
    def test_only_faultline_reaches_the_plc(self) -> None:
        self.assertEqual({c.source for c in SITE.conduits if c.target == "plc"}, {"faultline"})

    def test_faultline_only_talks_to_the_plc(self) -> None:
        """So it can never read the true values from the boiler."""
        self.assertEqual({c.target for c in SITE.conduits if c.source == "faultline"}, {"plc"})

    def test_every_conduit_uses_a_shared_zone(self) -> None:
        for c in SITE.conduits:
            self.assertIn(c.zone, SITE.hosts[c.source], c)
            self.assertIn(c.zone, SITE.hosts[c.target], c)

    def test_every_address_stays_on_this_computer(self) -> None:
        for address in SITE.names:
            self.assertTrue(ipaddress.ip_address(address).is_loopback)
        with self.assertRaises(ValueError):
            SiteMap(load_yaml(CONFIG / "site.yaml"), base="192.0")

    def test_register_owners(self) -> None:
        m = plc_registers()
        self.assertEqual({r.name for r in m.by_name.values() if r.writer == "faultline"},
                         {"level_source", "level_estimate", "estimate_heartbeat"})
        with self.assertRaisesRegex(ValueError, "share one address"):
            RegisterMap({name: {"address": 1024, "scale": 100, "unit": "bar"} for name in ("pressure", "pressure_sp")})


class AttackTargets(unittest.TestCase):
    def test_our_own_devices_are_fine(self) -> None:
        for address in SITE.names:
            self.assertEqual(targets.check(SITE, address), address)

    def test_everything_else_is_refused(self) -> None:
        # Addresses reserved for documentation, a private network, this computer's
        # usual address, and a loopback address that is not on the site map.
        for address in ("192.0.2.1", "198.51.100.7", "10.0.0.5", "0.0.0.0", "127.0.0.1", "127.10.1.99", "::1"):
            with self.subTest(address), self.assertRaises(targets.NotOurDevice):
                targets.check(SITE, address)


def imports(package: str) -> dict[str, set[str]]:
    """Which top-level packages each file of a package imports."""
    found = {}
    for file in (ROOT / package).rglob("*.py"):
        names: set[str] = set()
        for node in ast.walk(ast.parse(file.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                names |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module:
                names.add(node.module.split(".")[0])
        found[str(file.relative_to(ROOT))] = names
    return found


class Independence(unittest.TestCase):
    def test_faultline_never_sees_the_simulation(self) -> None:
        """If the detector could look at the real boiler, detecting an attack would prove nothing."""
        for file, names in imports("faultline").items():
            self.assertFalse(names & {"plant", "gateway", "plc", "attacks", "experiments"}, file)

    def test_faultline_does_not_depend_on_the_web_app(self) -> None:
        for part in ("faultline/proxy", "faultline/physics", "plc", "gateway", "hmi"):
            for file, names in imports(part).items():
                self.assertNotIn("api", names, file)

    def test_the_attacker_gets_no_help_from_the_defender(self) -> None:
        for file, names in imports("attacks").items():
            self.assertFalse(names & {"faultline", "api", "plant"}, file)


if __name__ == "__main__":
    unittest.main()
