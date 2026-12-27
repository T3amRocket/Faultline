"""Protection off: every attack must do real harm. Otherwise stopping it proves nothing.

A4 is only a scan, so its harm is that nobody notices. A5 needs six minutes, so it
runs in fast-forward instead: see tests/unit/test_attacks.py.
"""

import time
import unittest
from concurrent.futures import ThreadPoolExecutor

from tests.stack import Stack

EXPECTED = {"A1": "low_water", "A2": "low_water", "A3": "high_pressure", "A6": "low_water"}


def attack(number: int, name: str) -> dict[str, object]:
    stack = Stack(number, mode="off")
    with stack, stack.lab() as lab:
        watch = stack.watch()
        time.sleep(11)  # the replay needs ten seconds of recorded readings
        watch.banners.clear()
        started = time.time()
        lab.post(f"/range/start/{name}").raise_for_status()
        stack.wait_for(lambda: watch.trip, 50, 0.1)
        watch.stop()
    result = {"trip": watch.trip, "after": round(watch.trip_at - started, 1), "banners": watch.banners,
              "level shown": watch.screen["values"]["level"], "real level": watch.real["level"],
              "alerts": [e["title"] for e in stack.events() if e["type"] == "alert"]}
    stack.delete()
    return result


class WithoutProtection(unittest.TestCase):
    def test_every_attack_does_harm(self) -> None:
        with ThreadPoolExecutor(4) as pool:
            results = dict(zip(EXPECTED, pool.map(attack, range(1, 5), EXPECTED), strict=True))
        for name, r in results.items():
            print(name, r)
            with self.subTest(name):
                self.assertEqual(r["trip"], EXPECTED[name])
                self.assertEqual(r["alerts"], [], "switched off means switched off")
        for name in ("A1", "A2"):
            with self.subTest(f"{name}: the operator screen says normal while the water runs low"):
                self.assertEqual(results[name]["banners"], ["normal"])


if __name__ == "__main__":
    unittest.main()
