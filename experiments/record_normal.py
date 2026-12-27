"""Record normal running for layer 2: python -m experiments.record_normal

A run that ends in a trip is not normal, so it stops the recording.
"""

from __future__ import annotations

import csv
import random
from concurrent.futures import ProcessPoolExecutor

from common.site import CONFIG
from experiments.bench import POLL_EVERY, Bench, normal_shift, view_of
from faultline.physics.learning import FEATURES, Window, features

RUNS, MINUTES = 12, 40


def one_run(seed: int) -> list[list[float]]:
    bench, window = Bench(seed, "protect"), Window()
    rows: list[list[float]] = []
    for tick in normal_shift(bench, random.Random(seed), MINUTES):
        if tick % POLL_EVERY == 0:
            window.add(sample(bench))
        if tick % 50 == 0 and window.ready and bench.elapsed > 30:
            rows.append([round(x, 4) for x in features(list(window.samples))])
    if bench.boiler.trip or bench.engine.response.history:
        raise SystemExit(f"run {seed} was not normal: {bench.boiler.trip or bench.engine.response.history}")
    return rows


def sample(bench: Bench) -> tuple[float, float, float, float, float, float]:
    v = view_of(bench.plc)
    return v.level, v.pressure, v.steam_flow, v.feed_flow, v.feed_valve_cmd, v.burner_cmd


def main() -> None:
    with ProcessPoolExecutor(max_workers=6) as pool:  # other seeds than the measurements use
        runs = list(pool.map(one_run, range(1000, 1000 + RUNS)))
    rows = [row for run in runs for row in run]
    with (CONFIG / "normal_windows.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(FEATURES)
        writer.writerows(rows)
    print(f"wrote {len(rows)} windows from {RUNS} runs without a trip")


if __name__ == "__main__":
    main()
