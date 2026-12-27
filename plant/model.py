"""The simulated boiler.

Two equations do most of the work:

    level changes by    level_rate    x (feed - steam)
    pressure changes by pressure_rate x (burner - steam)

If more water enters than steam leaves, the level rises. If the burner adds more
heat than the steam carries away, the pressure rises.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, replace

from common.site import CONFIG, load_yaml

# After this long without a command, the valve and the burner close by themselves. Real ones do that too.
# When the PLC or the gateway is dead, nobody else could put out the fire.
COMMANDS_LOST_S = 2.0


@dataclass(frozen=True)
class Numbers:
    level_rate: float
    pressure_rate: float
    valve_lag_s: float
    burner_lag_s: float
    steam_valve_lag_s: float
    normal_level: float
    normal_pressure: float
    normal_flow: float
    low_water: float
    high_water: float
    high_pressure: float
    level_gain: float
    pressure_gain: float

    @classmethod
    def load(cls) -> Numbers:
        raw = load_yaml(CONFIG / "plant.yaml")
        nested = ("normal", "trips", "control")
        return cls(**{k: v for k, v in raw.items() if k not in nested}, **raw["trips"], **raw["control"],
                   **{f"normal_{k}": v for k, v in raw["normal"].items()})


def real_numbers(seed: int) -> Numbers:
    """The boiler's true numbers: 5 to 10 % away from what Faultline believes."""
    r = random.Random(f"boiler-{seed}")

    def off(value: float) -> float:
        return value * (1 + r.choice((-1, 1)) * r.uniform(0.05, 0.10))

    n = Numbers.load()
    return replace(n, level_rate=off(n.level_rate), pressure_rate=off(n.pressure_rate),
                   valve_lag_s=off(n.valve_lag_s), burner_lag_s=off(n.burner_lag_s))


@dataclass(frozen=True)
class Reading:
    level: float
    pressure: float
    steam_flow: float
    feed_flow: float


class Boiler:
    def __init__(self, seed: int = 1, numbers: Numbers | None = None):
        self.seed = seed
        self.n = numbers or real_numbers(seed)
        self.random = random.Random(seed)
        self.reset()

    def reset(self) -> None:
        n = self.n
        self.time = 0.0
        self.level, self.pressure = n.normal_level, n.normal_pressure
        self.demand = self.demand_target = n.normal_flow
        self.valve = self.burner = self.valve_cmd = self.burner_cmd = n.normal_flow
        self.steam_valve = 1.0
        self.trip: str | None = None
        self.trip_time: float | None = None
        self._silence_s = 0.0  # since the last command
        self._next_step = self.random.uniform(60, 180)

    @property
    def steam(self) -> float:
        return self.demand * self.steam_valve

    def command(self, valve: float, burner: float) -> None:
        self.valve_cmd, self.burner_cmd = valve, burner
        self._silence_s = 0.0

    def step(self, dt: float) -> None:
        n = self.n
        self.time += dt
        self._silence_s += dt
        if self._silence_s > COMMANDS_LOST_S:
            self.valve_cmd = self.burner_cmd = 0.0
        self._change_demand(dt)
        self.valve += (self.valve_cmd - self.valve) * min(1.0, dt / n.valve_lag_s)
        self.burner += ((0.0 if self.trip else self.burner_cmd) - self.burner) * min(1.0, dt / n.burner_lag_s)
        # When the burner goes out, the main steam valve closes and keeps the heat in.
        firing = self.burner > 1.0
        self.steam_valve += ((1.0 if firing else 0.0) - self.steam_valve) * min(1.0, dt / n.steam_valve_lag_s)
        self.level = max(0.0, min(100.0, self.level + n.level_rate * (self.valve - self.steam) * dt))
        self.pressure = max(0.0, self.pressure + n.pressure_rate * (self.burner - self.steam) * dt)
        if self.trip is None:
            self._safety_device(firing)

    def _safety_device(self, firing: bool) -> None:
        """The boiler's own protection. It sees the real values, not the readings.

        This is what we call harm: water too low or pressure too high while the
        burner is on, or a drum so full that water reaches the steam pipe.
        """
        n = self.n
        if firing and self.level < n.low_water:
            self.trip = "low_water"
        elif firing and self.pressure > n.high_pressure:
            self.trip = "high_pressure"
        elif self.level > n.high_water:
            self.trip = "high_water"
        if self.trip:
            self.trip_time = self.time

    def _change_demand(self, dt: float) -> None:
        """Steam demand wanders, and now and then jumps to a new level."""
        self._next_step -= dt
        if self._next_step <= 0:
            self.demand_target = self.random.uniform(45, 55)
            self._next_step = self.random.uniform(60, 180)
        pull = (self.demand_target - self.demand) * 0.1 * dt
        self.demand = max(42.0, min(58.0, self.demand + pull + self.random.gauss(0, 0.5) * dt**0.5))

    def sensors(self) -> Reading:
        """What the sensors report: the truth plus a little noise."""
        g = self.random.gauss
        return Reading(max(0.0, self.level + g(0, 0.15)), max(0.0, self.pressure + g(0, 0.012)),
                       max(0.0, self.steam + g(0, 0.15)), max(0.0, self.valve + g(0, 0.15)))

    def truth(self) -> dict[str, float | str | None]:
        """The real values, for the demo's truth view only. Faultline never sees these."""
        return {"level": round(self.level, 2), "pressure": round(self.pressure, 3), "steam_flow": round(self.steam, 2),
                "feed_flow": round(self.valve, 2), "burner": round(self.burner, 2), "trip": self.trip,
                "trip_after_s": None if self.trip_time is None else round(self.trip_time, 1), "time": round(self.time, 1)}
