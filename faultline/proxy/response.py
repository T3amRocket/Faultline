"""What to do once the readings can no longer be trusted.

    Normal ── level looks false ──▶ LevelUntrusted ── 2 minutes ──▶ SafeStop
      │                                   │                            ▲
      └────────── replay ──▶ AllUntrusted ◀┘ ───── immediately ────────┘

LevelUntrusted: the PLC runs on Faultline's estimate, and commands are refused.
SafeStop:       the burner is off and the feed valve closed. Nothing is left to steer by.

The way back is always a person who confirms. If Faultline went back by itself,
an attacker could pause, wait, and start again.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

State = Literal["normal", "level_untrusted", "all_untrusted", "safe_stop"]
RETRY_S = 1.0        # how long to wait before writing the burner stop again
COMPLAIN_S = 5.0     # how often to raise an alert when it keeps failing

STATE_NAMES = {"normal": "Normal", "level_untrusted": "Level sensor not trusted",
               "all_untrusted": "No reading is trusted", "safe_stop": "Burner stopped for safety"}


@dataclass
class Response:
    timeout_s: float
    state: State = "normal"
    since: float = 0.0
    on_estimate: bool = False                 # is the PLC steering by our estimate?
    beat: int = 0
    stop_sent: float | None = None
    complained: float | None = None
    history: list[State] = field(default_factory=list)

    def enter(self, state: State, now: float) -> None:
        self.state, self.since = state, now
        self.history.append(state)
        if state == "safe_stop":
            self.stop_sent = self.complained = None

    @property
    def trusted(self) -> bool:
        return self.state == "normal"

    def seconds_left(self, now: float) -> float | None:
        return max(0.0, self.timeout_s - (now - self.since)) if self.state == "level_untrusted" else None

    def clear(self) -> None:
        self.state, self.since, self.on_estimate = "normal", 0.0, False
        self.stop_sent = self.complained = None
        self.history.clear()
