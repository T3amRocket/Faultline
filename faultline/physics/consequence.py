"""Layer 4: what would this command do?

Before a write reaches the PLC, Faultline copies the current state, applies the
write to the copy, and runs the boiler and its controller forward for five
minutes. If the copy trips, the real command is dangerous.

Why not simply set a maximum pressure? You should do that too. But switching the
feed to manual is harmless when the valve stays open, and trips the boiler when
the stored position is 0. Only a prediction from the current state can tell.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from typing import Any, Literal, cast

from faultline.physics.numbers import ShadowNumbers

DT = 0.1
Decision = Literal["allow", "warn", "block"]
LIMITS = ("high_water", "low_water", "high_pressure")
TRIP_NAMES = {"low_water": "low water", "high_water": "too much water", "high_pressure": "high pressure"}
Depths = tuple[float, ...]  # one number for each of the LIMITS: 0 outside its safety margin, 1 at the limit itself
CLEAR: Depths = (0.0, 0.0, 0.0)


@dataclass(frozen=True)
class PlantState:
    level: float
    pressure: float
    steam_flow: float
    feed_flow: float
    burner_cmd: float
    pressure_sp: float
    level_sp: float
    feed_mode: float
    feed_manual: float
    burner_enable: float
    tripped: bool = False
    demand: float | None = None          # the steam the plant wants. Without it, the steam flow is taken


@dataclass(frozen=True)
class Forecast:
    """How one simulated future ends."""

    trip_s: float | None = None          # when a real limit is crossed
    close_s: float | None = None         # when it comes within the safety margin
    kind: str = ""
    path: list[list[int]] = field(default_factory=list)  # [seconds, level x100, pressure x100]
    worst: Depths = CLEAR                # how far it gets into each safety margin
    end: Depths = CLEAR                  # and how far inside it is at the last moment

    @property
    def bad(self) -> bool:
        return self.close_s is not None

    @property
    def time(self) -> float | None:
        return self.trip_s if self.trip_s is not None else self.close_s

    def worse_than(self, other: Forecast) -> bool:
        """At any limit, at its worst moment or at the end.

        Each limit counts by itself. Otherwise trouble with the water would be an excuse
        for more pressure. And the end counts, or someone could wait until noise lifts the
        pressure a little into the margin, and move the setpoint up behind it, again and again.
        """
        never = float("inf")
        return ((self.trip_s or never) < (other.trip_s or never)
                or any(a > b for a, b in zip(self.worst + self.end, other.worst + other.end, strict=True)))


@dataclass(frozen=True)
class Prediction:
    decision: Decision
    reason: str
    trip_s: float | None = None
    trip_type: str = ""
    path: list[list[int]] = field(default_factory=list)


class ConsequenceEngine:
    def __init__(self, numbers: ShadowNumbers, horizon_s: float, demand_spread: float, level_margin: float,
                 pressure_margin: float):
        self.n, self.horizon_s, self.spread = numbers, horizon_s, demand_spread
        self.level_margin, self.pressure_margin = max(level_margin, 1e-6), max(pressure_margin, 1e-6)

    def judge(self, state: PlantState, writes: Mapping[str, float]) -> Prediction:
        """Predict what these register writes would do, all of them together."""
        after = replace(state, **cast(dict[str, Any], writes))
        if writes.get("burner_enable") and not state.burner_enable:
            after = replace(after, tripped=False)       # stop then start clears the PLC's trip
        demand = state.demand or (state.steam_flow if state.steam_flow > 5 else self.n.normal_flow)

        if after.feed_mode == 1:
            # On manual, a bad level setpoint does nothing yet. It would wait there until the valve
            # is back on automatic, and Faultline itself may do that (C-04). So look at that moment too.
            later = self._compare(replace(state, feed_mode=0), replace(after, feed_mode=0), demand)
            if isinstance(later, Prediction) and later.decision == "block":
                return replace(later, reason=f"{later.reason} That is, once the feed valve is back on automatic.")
        expected = self._compare(state, after, demand)
        if isinstance(expected, Prediction):
            return expected
        for other in (demand + self.spread, demand - self.spread):
            changed = self.simulate(after, other)
            if changed.bad:
                direction = "rises" if other > demand else "falls"
                return self._answer("warn", changed, f"Safe at the current steam demand. If demand {direction} by "
                                                     f"{self.spread:g} %: {self._sentence(changed).lower()}")
        if after.tripped or not after.burner_enable:
            # Nothing can trip while the burner is off. But a bad setting would wait
            # there for the next start, so say it now.
            started = self.simulate(replace(after, burner_enable=1, tripped=False), demand)
            before = self.simulate(replace(state, burner_enable=1, tripped=False), demand)
            if started.bad and started.worse_than(before):
                return self._answer("warn", started, "Harmless while the burner is off. After a start: "
                                                     f"{self._sentence(started).lower()}")
        return Prediction("allow", "No trip is expected in the next "
                                   f"{self.horizon_s / 60:g} minutes.", path=expected.path)

    def _compare(self, state: PlantState, after: PlantState, demand: float) -> Forecast | Prediction:
        """The future with this command. If that is bad, compare it with the future without the command."""
        expected = self.simulate(after, demand)
        if not expected.bad:
            return expected
        # Never stand in the way of a rescue. If the boiler is in trouble anyway, a command
        # may pass when it makes nothing worse before the moment of that trip.
        without = self.simulate(state, demand)
        if without.bad and not self.simulate(after, demand, without.trip_s).worse_than(without):
            trouble = "is already heading for a trip" if without.trip_s else "is already very close to a limit"
            return self._answer("warn", expected, f"The boiler {trouble}. This command does not make it worse.")
        return self._answer("block", expected, self._sentence(expected))

    def _sentence(self, f: Forecast) -> str:
        name, seconds = TRIP_NAMES[f.kind], f.time or 0.0
        when = "at once" if seconds < 1 else f"in about {seconds:.0f} seconds"
        if f.trip_s is not None:
            return f"This would trip the boiler on {name} {when}."
        return f"This would bring the boiler very close to a {name} trip {when}."

    @staticmethod
    def _answer(decision: Decision, f: Forecast, reason: str) -> Prediction:
        return Prediction(decision, reason, f.time, f.kind, f.path)

    def simulate(self, s: PlantState, demand: float, until_s: float | None = None) -> Forecast:
        """Run the boiler and its controller forward, 0.1 seconds at a time.

        This is Faultline's own version of both. tests/unit/test_physics.py checks
        that its controller still matches the real PLC program.
        """
        n = self.n
        low, top = n.low_water, n.high_pressure
        near_low, near_high = low + self.level_margin, n.high_water - self.level_margin
        near_top = top - self.pressure_margin
        valve_step, burner_step = min(1.0, DT / n.valve_lag_s), min(1.0, DT / n.burner_lag_s)
        steam_step = min(1.0, DT / n.steam_valve_lag_s)
        level_dt, pressure_dt = n.level_rate * DT, n.pressure_rate * DT
        manual = s.feed_mode == 1

        level, pressure, valve, burner = s.level, s.pressure, s.feed_flow, s.burner_cmd
        steam_valve = min(1.0, s.steam_flow / demand)
        tripped = s.tripped or not s.burner_enable
        close_s: float | None = None
        kind = ""
        worst = inside = CLEAR
        path = [[0, round(level * 100), round(pressure * 100)]]
        steps = round((until_s or self.horizon_s) / DT)
        for i in range(1, steps + 1):
            steam = demand * steam_valve
            if not tripped and (level < low or pressure > top):  # the PLC trips before the burner is even lit
                inside = self._inside(level, pressure, True)
                return Forecast(i * DT, close_s or i * DT, LIMITS[inside.index(max(inside))], path, inside, inside)
            fire = 0.0 if tripped else min(100.0, max(0.0, steam + n.pressure_gain * (s.pressure_sp - pressure)))
            if manual:
                feed = min(100.0, max(0.0, s.feed_manual))
            else:
                feed = min(100.0, max(0.0, (0.0 if tripped else steam) + n.level_gain * (s.level_sp - level)))
            valve += (feed - valve) * valve_step
            burner += (fire - burner) * burner_step
            firing = burner > 1.0
            steam_valve += ((1.0 if firing else 0.0) - steam_valve) * steam_step
            level += level_dt * (valve - steam)
            pressure = max(0.0, pressure + pressure_dt * (burner - steam))

            if i % 50 == 0 and i <= 1200:
                path.append([i // 10, round(level * 100), round(pressure * 100)])
            inside = CLEAR
            if level > near_high or (firing and (level < near_low or pressure > near_top)):
                inside = self._inside(level, pressure, firing)
                worst = tuple(map(max, worst, inside))
                deepest = max(inside)
                limit = LIMITS[inside.index(deepest)]
                if deepest > 1:
                    path.append([round(i * DT), round(level * 100), round(pressure * 100)])
                    return Forecast(i * DT, close_s or i * DT, limit, path, worst, inside)
                if close_s is None:
                    close_s, kind = i * DT, limit
        return Forecast(None, close_s, kind, path, worst, inside)

    def _inside(self, level: float, pressure: float, firing: bool) -> Depths:
        """How far inside each safety margin this is, in the order of LIMITS."""
        n = self.n
        high = max(0.0, 1 + (level - n.high_water) / self.level_margin)
        if not firing:  # then neither low water nor high pressure is a trip
            return high, 0.0, 0.0
        return (high, max(0.0, 1 + (n.low_water - level) / self.level_margin),
                max(0.0, 1 + (pressure - n.high_pressure) / self.pressure_margin))
