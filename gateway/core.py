"""The field gateway: collects sensor readings and passes them to the PLC.

It is also where an attacker tampers with them. Everything downstream (PLC,
operator screen and Faultline) then receives the same false numbers. That is the
hard and realistic case.
"""

from __future__ import annotations

from collections import deque
from dataclasses import astuple
from typing import Literal

from plant.model import Reading

Mode = Literal["normal", "bias", "replay"]
SAMPLE_S = 0.1
HISTORY = 100  # the last 10 seconds


class Gateway:
    def __init__(self) -> None:
        self.history: deque[Reading] = deque(maxlen=HISTORY)
        self.set_mode("normal")

    def set_mode(self, mode: Mode, rate: float = 0.0) -> None:
        """bias: the level drifts away by `rate` % per second. replay: loop the last 10 seconds."""
        self.mode, self.rate, self.offset, self.position = mode, rate, 0.0, 0
        self.loop = list(self.history) if mode == "replay" else []
        if mode == "replay" and not self.loop:
            raise ValueError("nothing has been recorded yet")

    def pass_on(self, real: Reading) -> Reading:
        """Turn the real reading into the one everybody else gets to see."""
        if self.mode == "replay":
            shown = self.loop[self.position % len(self.loop)]
            self.position += 1
            return shown
        self.history.append(real)
        if self.mode == "bias":
            self.offset += self.rate * SAMPLE_S
            level, *rest = astuple(real)
            return Reading(max(0.0, min(100.0, level + self.offset)), *rest)
        return real
