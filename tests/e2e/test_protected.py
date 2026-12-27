"""Protection on: all six attacks, started from the web app's own API, on real processes."""

import time
import unittest
from typing import Any, ClassVar

from tests.stack import EVERYTHING, Browser, Stack, Watch


class FromTheWebApp(unittest.TestCase):
    """The base for the two test classes below. Each has its own copy of the system."""

    number: ClassVar[int]
    stack: ClassVar[Stack]
    engineer: ClassVar[Browser]
    watch: ClassVar[Watch]

    @classmethod
    def setUpClass(cls) -> None:
        cls.stack = Stack(cls.number, EVERYTHING)
        cls.stack.__enter__()
        cls.addClassCleanup(cls.stack.__exit__)
        cls.engineer = cls.stack.login("engineer")
        cls.watch = cls.stack.watch()
        time.sleep(11)

    def play(self, name: str, wait: float, settle: float = 1.0) -> dict[str, Any]:
        """Start an attack, wait until it is noticed, give it time to do harm, then clean up."""
        self.watch.forget()
        self.assertEqual(self.engineer.post(f"/range/start/{name}").status_code, 200)

        def newest() -> dict[str, Any]:
            return dict(self.engineer.get("/range").json()["runs"][0])

        noticed = self.stack.wait_for(lambda: newest()["detected_ms"] is not None, wait)
        time.sleep(settle)
        result = newest()
        print(name, {k: result[k] for k in ("detected_ms", "rule", "alert", "action")}, "real", self.watch.real)
        self.assertTrue(noticed, f"{name} was not noticed within {wait} s")
        self.assertIsNone(self.watch.trip, f"{name} tripped the boiler")
        self.assertEqual(self.engineer.post("/range/reset").status_code, 200)
        self.assertTrue(self.stack.wait_for(lambda: self.state() == "normal", 5))
        time.sleep(11)  # fill the gateway's memory again, so the next replay has something to play
        return result

    def state(self) -> str:
        with self.stack.proxy() as proxy:
            return str(proxy.get("/live?after=0").json()["state"]["state"])

    def finish(self, incidents: int) -> None:
        """Every attack became its own incident, and the evidence is intact."""
        found = self.engineer.get("/incidents", status="all").json()["incidents"]
        self.assertEqual(len(found), incidents, [i["title"] for i in found])
        self.assertTrue(all(self.stack.verify(s).ok for s in ("proxy", "hmi", "api")))


class Commands(FromTheWebApp):
    number = 5

    def test_dangerous_commands_and_a_scan(self) -> None:
        with self.subTest("A3: valid sender, dangerous value"):
            self.assertEqual(self.play("A3", 5)["rule"], "C-01")
        with self.subTest("A6: valid sender, valve shut by hand"):
            self.assertEqual(self.play("A6", 5)["rule"], "C-01")
        with self.subTest("A4: scan"):
            self.assertIn(self.play("A4", 10)["rule"], ("R-02", "R-05", "R-08"))
        self.finish(3)


class Readings(FromTheWebApp):
    number = 6

    def test_false_readings(self) -> None:
        with self.subTest("A2: replay and close the valve"):
            self.assertEqual(self.play("A2", 10, settle=10)["rule"], "R-03")
        with self.subTest("A1: fake level, watched for longer than it needs to do harm"):
            self.assertEqual(self.play("A1", 10, settle=35)["rule"], "P-01")
        self.finish(2)


class PatientAttack(unittest.TestCase):
    """A5 needs most of a minute, so it gets its own copy and runs beside the others."""

    def test_slow_drift(self) -> None:
        with Stack(7) as stack, stack.lab() as lab:
            watch = stack.watch()
            time.sleep(11)
            started = time.time()
            lab.post("/range/start/A5").raise_for_status()
            found = stack.wait_for(lambda: any(e.get("rule") == "P-01" for e in stack.events()), 75, 0.5)
            print("A5 noticed after", round(time.time() - started, 1), "s, real", watch.real)
            self.assertTrue(found)
            time.sleep(3)
            self.assertIsNone(watch.trip)
            self.assertAlmostEqual(watch.real["level"], 50, delta=8)
            watch.stop()


del FromTheWebApp  # only a base: without this line unittest would try to run it


if __name__ == "__main__":
    unittest.main()
