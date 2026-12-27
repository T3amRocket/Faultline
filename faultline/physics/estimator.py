"""Layer 3: can these readings be true?

Faultline keeps its own idea of the water level, worked out from the flow meters:

    estimate += level_rate x (feed - steam) x dt      what physics says
    estimate += gain x (sensor - estimate) x dt       a slow pull towards the sensor

If the sensor and the estimate stay far apart, somebody is lying.

The pull is needed because small errors add up over hours. It is also a weakness:
a patient attacker can drag the estimate along. So there are two estimators. The
fast one follows quickly and catches sudden lies. The slow one barely follows and
catches patient ones.

Our boiler numbers can be a little wrong too. If the level really moves by 40 %,
a 10 % error in our numbers explains a gap of 4 %. So the allowed gap grows with
how far the flow meters say the level has moved.

Sometimes no readings arrive for a while, for example while the PLC restarts. See skip().
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class LevelEstimator:
    name: str
    gain: float
    threshold: float
    hold_s: float
    level_rate: float
    model_error: float = 0.0        # how wrong our boiler numbers may be, 0.1 = 10 %
    value: float | None = None
    moved: float = 0.0              # recent real movement, according to the flow meters
    gap: float = 0.0
    over_s: float = 0.0

    def reset(self, level: float | None = None) -> None:
        self.value, self.gap, self.over_s, self.moved = level, 0.0, 0.0, 0.0

    @property
    def allowed(self) -> float:
        return self.threshold + self.model_error * abs(self.moved)

    def skip(self, sensor: float, feed: tuple[float, float], steam: tuple[float, float], seconds: float,
             trust_sensor: bool = True) -> None:
        """Bridge a time without readings. `feed` and `steam` are the last value before it and the first after it.

        Nobody knows when the flows changed in between, so there is a lowest and a highest level that is
        possible now. A sensor inside that range is believed. Outside it, the estimate goes only as far as
        the range does, so cutting the connection for a moment does not hide a lie.
        """
        if self.value is None:
            return
        least = self.level_rate * (min(feed) - max(steam)) * seconds
        most = self.level_rate * (max(feed) - min(steam)) * seconds
        change = (least + most) / 2
        if trust_sensor:
            change = max(least, min(most, sensor - self.value))
        self.value = max(0.0, min(100.0, self.value + change))
        self.moved += change

    def update(self, sensor: float, feed: float, steam: float, dt: float, trust_sensor: bool = True) -> bool:
        """Take in one reading. Returns True when the gap has been too big for too long.

        With trust_sensor=False the pull is switched off. Once a sensor is known to
        lie, it must not have any influence on the estimate that replaces it.
        """
        if self.value is None:
            self.value = sensor
        change = self.level_rate * (feed - steam) * dt
        self.value += change
        self.moved += change
        if trust_sensor:
            self.moved -= self.gain * self.moved * dt  # the pull corrects old errors as well
            self.value += self.gain * (sensor - self.value) * dt
        self.value = max(0.0, min(100.0, self.value))
        self.gap = sensor - self.value
        self.over_s = self.over_s + dt if abs(self.gap) > self.allowed else 0.0
        return self.over_s >= self.hold_s
