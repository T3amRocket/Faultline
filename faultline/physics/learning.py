"""Layer 2: does this look unusual?

An Isolation Forest learns from normal running only. It cannot explain why
something looks odd, so it only raises a warning. It never blocks and never
changes how the plant runs.

It learns from config/normal_windows.csv at every start. Plain numbers are safer
to load than a saved model, because loading a pickled model can run code.
"""

from __future__ import annotations

import csv
from collections import deque
from collections.abc import Sequence
from pathlib import Path
from typing import Any

WINDOW = 50          # 10 seconds at five readings per second
SETTLE = 300         # after a burner stop, wait a minute before judging again
ODD_SHARE = 0.001    # picked by a fixed rule from normal running only: python -m experiments.measure learning
FEATURES = ("level_mean", "level_spread", "level_slope", "pressure_mean", "pressure_spread", "pressure_slope",
            "steam_spread", "feed_spread", "feed_minus_steam", "valve_minus_feed", "burner_minus_steam")
Sample = tuple[float, float, float, float, float, float]  # level, pressure, steam, feed, valve cmd, burner cmd


def features(window: Sequence[Sample]) -> list[float]:
    """Average, spread and slope of the readings, and how water, steam and heat relate."""
    n = len(window)
    level, pressure, steam, feed, valve, burner = (list(c) for c in zip(*window, strict=True))
    middle = (n - 1) / 2
    weight = sum((i - middle) ** 2 for i in range(n))

    def mean(v: list[float]) -> float:
        return sum(v) / n

    def spread(v: list[float]) -> float:
        m = mean(v)
        return float((sum((x - m) ** 2 for x in v) / n) ** 0.5)

    def slope(v: list[float]) -> float:
        return sum((i - middle) * x for i, x in enumerate(v)) / weight

    return [mean(level), spread(level), slope(level), mean(pressure), spread(pressure), slope(pressure),
            spread(steam), spread(feed), mean(feed) - mean(steam), mean(valve) - mean(feed), mean(burner) - mean(steam)]


class Window:
    """The last 10 seconds of steady running.

    Starting and stopping the burner is rare and looks strange, but it is not an
    attack. So nothing is judged while the burner is off, or just after a start.
    """

    def __init__(self) -> None:
        self.samples: deque[Sample] = deque(maxlen=WINDOW)
        self.wait = 0

    def add(self, sample: Sample) -> None:
        if sample[5] <= 1.0:
            self.samples.clear()
            self.wait = SETTLE
        elif self.wait:
            self.wait -= 1
        else:
            self.samples.append(sample)

    @property
    def ready(self) -> bool:
        return len(self.samples) == WINDOW


def load_normal(path: Path) -> list[list[float]]:
    with path.open(newline="", encoding="utf-8") as f:
        rows = csv.reader(f)
        if tuple(next(rows)) != FEATURES:
            raise ValueError("normal_windows.csv does not match the features in learning.py")
        return [[float(x) for x in row] for row in rows]


class Learner:
    """Call add() with every reading, and check() about once a second."""

    def __init__(self, normal: list[list[float]], consecutive: int, seed: int = 7):
        from sklearn.ensemble import IsolationForest  # slow to import, so only when needed

        self.consecutive = consecutive
        self.model: Any = IsolationForest(n_estimators=100, random_state=seed).fit(normal)
        scores = sorted(float(s) for s in self.model.score_samples(normal))
        self.limit = scores[round(ODD_SHARE * len(scores))]
        self.window = Window()
        self.odd = 0
        self.score = 0.0

    def add(self, sample: Sample) -> None:
        self.window.add(sample)

    def reset(self) -> None:
        self.window = Window()
        self.odd = 0

    def check(self) -> bool:
        """True when the last few windows all looked unusual."""
        if not self.window.ready:
            self.odd = 0
            return False
        return self.judge(float(self.model.score_samples([features(list(self.window.samples))])[0]))

    def judge(self, score: float) -> bool:
        self.score = score
        self.odd = self.odd + 1 if score < self.limit else 0
        return self.odd >= self.consecutive
