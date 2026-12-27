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
        stack.wait_for(lambda: watch.trip or "alarm" in watch.banners, 50, 0.1)
        stack.wait_for(lambda: watch.trip, 2, 0.1)  # the screen can be a moment faster than the boiler's own report
        watch.stop()
    # Now and then the PLC stops the burner a moment before the boiler's own safety device does. That is harm too.
    # The warning must come first: the PLC also trips when it gets no readings, and that would prove nothing.
    trip = watch.trip or ("plc_trip" if watch.banners[-2:] == ["warn", "alarm"] else None)
    result = {"trip": trip, "after": round((watch.trip_at or time.time()) - started, 1), "banners": watch.banners,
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
                # The PLC cannot notice A1 and A2, because it believes the false readings.
                self.assertIn(r["trip"], (EXPECTED[name], "plc_trip") if name in ("A3", "A6") else (EXPECTED[name],))
                self.assertEqual(r["alerts"], [], "switched off means switched off")
        for name in ("A1", "A2"):
            with self.subTest(f"{name}: the operator screen says normal while the water runs low"):
                self.assertEqual(results[name]["banners"], ["normal"])


if __name__ == "__main__":
    unittest.main()
