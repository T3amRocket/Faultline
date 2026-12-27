"""Layer 3, part two: is somebody playing us a recording?

Real readings are noisy, so the same four values rarely appear together twice. In a
recording they appear again and again, and always after the same delay: a ten second
recording repeats every value ten seconds later.

The delay matters. While the burner is off almost nothing flows, the noise gets very
small, and true readings do repeat by chance. But then the delays are random. So a
repeat only counts if another recent repeat had the same delay.

We do not look for one unbroken copy, because Faultline and the gateway do not
sample at exactly the same moments.
"""

from __future__ import annotations

from collections import deque

Combination = tuple[int, int, int, int]
SAME_DELAY_S = 0.25  # one sample more or less, because the clocks are not in step


class ReplayDetector:
    def __init__(self, memory_s: float, window_s: float, share: float, frozen_s: float):
        self.memory_s, self.window_s, self.share_limit, self.frozen_s = memory_s, window_s, share, frozen_s
        self.reset()

    def reset(self) -> None:
        self.seen: dict[Combination, float] = {}  # combination -> when we last saw it, oldest first
        self.recent: deque[tuple[float, float | None]] = deque()  # (time, how long ago we saw the same)
        self.last: Combination | None = None
        self.last_change = 0.0
        self.share = 0.0
        self.delay_s = 0.0  # how long the recording is, if there is one

    def add(self, combination: Combination, now: float) -> str | None:
        """Take in one reading. Returns "replay", "frozen" or None."""
        if combination == self.last:
            # The same reading twice in a row is one reading polled twice. But if it
            # never changes at all, the sensors are dead or held still on purpose.
            return "frozen" if now - self.last_change >= self.frozen_s else self._verdict()
        self.last, self.last_change = combination, now

        before = self.seen.pop(combination, None)
        self.seen[combination] = now  # a dict keeps its order, so the oldest one stays in front
        while now - next(iter(self.seen.values())) > self.memory_s:
            del self.seen[next(iter(self.seen))]
        self.recent.append((now, None if before is None else now - before))
        while now - self.recent[0][0] > self.window_s:
            self.recent.popleft()
        return self._verdict()

    def _verdict(self) -> str | None:
        full = len(self.recent) > 1 and self.recent[-1][0] - self.recent[0][0] >= self.window_s * 0.8
        delays = sorted(d for _, d in self.recent if d is not None)
        copies = [d for i, d in enumerate(delays) if (i > 0 and d - delays[i - 1] <= SAME_DELAY_S)
                  or (i + 1 < len(delays) and delays[i + 1] - d <= SAME_DELAY_S)]
        self.share = len(copies) / len(self.recent) if self.recent else 0.0
        self.delay_s = copies[len(copies) // 2] if copies else 0.0
        return "replay" if full and self.share >= self.share_limit else None
