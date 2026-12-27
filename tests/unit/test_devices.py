"""The simulated boiler, the gateway and the PLC."""

import unittest

from common.modbus import ModbusError, parse_request, read_request, write_request
from common.registers import plc_registers
from experiments.bench import Bench
from gateway.core import Gateway
from plant.model import Boiler, Numbers, Reading, real_numbers
from plc.softplc import STARTING, TRIPPED, SoftPlc

GOOD = {"level": 50.0, "pressure": 10.0, "steam_flow": 50.0, "feed_flow": 50.0}


class BoilerModel(unittest.TestCase):
    def test_real_numbers_differ_from_what_faultline_believes(self) -> None:
        believed = Numbers.load()
        for seed in range(50):
            for name in ("level_rate", "pressure_rate", "valve_lag_s", "burner_lag_s"):
                off = abs(getattr(real_numbers(seed), name) / getattr(believed, name) - 1)
                self.assertTrue(0.05 <= off <= 0.10, (seed, name, off))

    def test_holds_steady_for_an_hour(self) -> None:
        for seed in (1, 2):
            bench = Bench(seed, "off")
            for _ in range(36_000):
                bench.step()
                self.assertTrue(48 < bench.boiler.level < 52 and 9.5 < bench.boiler.pressure < 10.5)

    def test_no_water_trips_it(self) -> None:
        boiler = Boiler(1)
        for _ in range(600):
            boiler.command(0, 50)
            boiler.step(0.1)
        self.assertEqual(boiler.trip, "low_water")

    def test_no_commands_no_fire(self) -> None:
        """A dead PLC or gateway cannot put out the fire, so the boiler does it by itself."""
        boiler = Boiler(1)
        for _ in range(10):
            boiler.command(50, 50)
            for _ in range(10):
                boiler.step(0.1)
        self.assertGreater(boiler.burner, 45, "one command per second is enough")
        for _ in range(200):
            boiler.step(0.1)
        self.assertLess(max(boiler.burner, boiler.valve), 1)
        self.assertIsNone(boiler.trip)

    def test_an_empty_boiler_without_fire_is_not_harm(self) -> None:
        boiler = Boiler(1)
        for _ in range(3000):
            boiler.command(0, 0)
            boiler.step(0.1)
        self.assertIsNone(boiler.trip)


class FieldGateway(unittest.TestCase):
    def test_bias_grows_and_touches_only_the_level(self) -> None:
        g = Gateway()
        g.set_mode("bias", 1.5)
        for _ in range(100):  # 10 seconds
            shown = g.pass_on(Reading(50, 10, 49, 51))
        self.assertAlmostEqual(shown.level, 65, places=6)
        self.assertEqual((shown.pressure, shown.steam_flow, shown.feed_flow), (10, 49, 51))

    def test_replay_repeats_the_last_ten_seconds(self) -> None:
        g = Gateway()
        for i in range(150):
            g.pass_on(Reading(i, 0, 0, 0))
        g.set_mode("replay")
        shown = [g.pass_on(Reading(999, 0, 0, 0)).level for _ in range(200)]
        self.assertEqual(shown, [*range(50, 150)] * 2)

    def test_nothing_to_replay(self) -> None:
        with self.assertRaises(ValueError):
            Gateway().set_mode("replay")


class PlcProgram(unittest.TestCase):
    def setUp(self) -> None:
        self.plc = SoftPlc()
        self.run_for(1)

    def run_for(self, seconds: float, readings: dict[str, float] | None = GOOD) -> dict[str, float]:
        for _ in range(round(seconds * 10)):
            out = self.plc.cycle(readings)
        return out

    def write(self, address: int, *values: int) -> None:
        self.plc.handle(parse_request(write_request(address, values)))

    def test_waiting_for_the_first_reading_is_not_a_trip(self) -> None:
        plc = SoftPlc()
        for _ in range(100):
            self.assertEqual(plc.cycle(None)["burner_cmd"], 0)
        self.assertEqual(plc.get("status"), STARTING)
        self.assertGreater(plc.cycle(GOOD)["burner_cmd"], 0)

    def test_lost_readings_stop_the_burner(self) -> None:
        self.assertGreater(self.run_for(0.9, None)["burner_cmd"], 0)
        self.assertEqual(self.run_for(0.3, None)["burner_cmd"], 0)
        self.assertEqual(self.run_for(5)["burner_cmd"], 0, "it must not come back by itself")

    def test_a_slow_turn_counts_for_as_long_as_it_took(self) -> None:
        """With a dead gateway, the PLC waits for an answer in every turn."""
        self.assertGreater(self.plc.cycle(None, 0.6)["burner_cmd"], 0)
        self.assertEqual(self.plc.cycle(None, 0.6)["burner_cmd"], 0)

    def test_only_stop_then_start_clears_a_trip(self) -> None:
        self.run_for(1, GOOD | {"level": 10.0})
        self.assertEqual(self.plc.get("status"), TRIPPED)
        self.write(1028, 1)  # a start without a stop first
        self.assertEqual(self.run_for(1)["burner_cmd"], 0)
        self.write(1028, 0)
        self.write(1028, 1)
        self.assertGreater(self.run_for(1)["burner_cmd"], 0)

    def test_a_dead_faultline_cannot_leave_a_frozen_estimate(self) -> None:
        for beat in range(1, 30):  # Faultline updates the estimate...
            self.write(1029, 1, 5000, beat)
            self.assertGreater(self.run_for(0.2)["burner_cmd"], 0)
        self.assertGreater(self.run_for(1.5)["burner_cmd"], 0)
        self.assertEqual(self.run_for(1.0)["burner_cmd"], 0, "...and then dies")

    def test_it_steers_by_the_estimate_when_told_to(self) -> None:
        self.write(1029, 1, 3000, 1)  # the estimate says 30 %, the sensor 50 %
        self.assertEqual(self.run_for(0.1)["feed_valve_cmd"], 100)

    def test_outputs_and_unknown_registers_are_closed(self) -> None:
        for pdu in (write_request(5, [100]), write_request(1032, [1]), read_request(8, 1), read_request(0, 9)):
            with self.subTest(pdu.hex()), self.assertRaises(ModbusError):
                self.plc.handle(parse_request(pdu))

    def test_the_register_map_matches_the_program(self) -> None:
        self.assertEqual(sorted(self.plc.memory), plc_registers().addresses())


if __name__ == "__main__":
    unittest.main()
