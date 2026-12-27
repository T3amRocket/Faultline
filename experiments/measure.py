"""Measure Faultline in fast-forward:  python -m experiments.measure [name ...]

    story      attack A1 on one boiler, with and without protection, second by second
    attacks    every attack, in every mode, on 100 different boilers
    random     a hacked operator screen that sends anything, without a plan
    normal     a day of normal running: how often is Faultline wrong?
    drift      how slowly must an attacker lie to stay unnoticed?
    meter      what if an honest flow meter is badly calibrated?
    commands   is the consequence engine right about commands?
    learning   choose the learned layer's threshold, then test that choice

Each one writes docs/results/<name>.json. `python -m experiments.report` turns
these files into the tables and charts of docs/RESULTS.md. Nobody types a number.

Every run has its own seed: other boiler numbers, other noise, other steam demand
and another moment at which the attack begins.
"""

from __future__ import annotations

import json
import os
import platform
import random
import statistics
import sys
import time
from collections import Counter
from collections.abc import Callable, Iterable
from concurrent.futures import ProcessPoolExecutor
from dataclasses import replace
from pathlib import Path
from typing import Any

from attacks.scenarios import ATTACKS
from common.site import CONFIG
from experiments.bench import POLL_EVERY, STEP_S, Bench, normal_shift, random_command, view_of
from experiments.record_normal import sample
from faultline.physics.learning import ODD_SHARE, Learner, Window, features, load_normal
from hmi.__main__ import banner

OUT = Path(__file__).resolve().parents[1] / "docs" / "results"
WORKERS = max(1, min(8, (os.cpu_count() or 2) // 2))  # leave half of the computer free
Row = dict[str, Any]


def warm_up(seed: int, mode: Any) -> Bench:
    """A boiler that has been running normally for one to three minutes."""
    bench = Bench(seed, mode)
    bench.run(random.Random(f"start-{seed}").uniform(60, 180))
    return bench


def seconds(event: Row, started: float) -> float:
    return float(round(event["time_ms"] / 1000 - started, 1))


def median(values: Iterable[float]) -> float | None:
    found = [v for v in values if v is not None]
    return round(statistics.median(found), 1) if found else None


def span(values: Iterable[float]) -> list[float] | None:
    """Smallest and largest."""
    found = [v for v in values if v is not None]
    return [round(min(found), 1), round(max(found), 1)] if found else None


# ----------------------------------------------------------------- story

def one_story(mode: str) -> Row:
    """The lines of the first chart in docs/RESULTS.md. Each point: second, reported, estimated and real level."""
    bench = warm_up(1, mode)
    start_tick, points = bench.ticks + 100, []  # show ten seconds before the attack too
    started = bench.now + 100 * STEP_S
    while bench.now - started < 60 and not bench.tripped:
        if bench.ticks == start_tick:
            bench.launch(ATTACKS["A1"])
        bench.step()
        if bench.ticks % 5 == 0:
            levels = view_of(bench.plc).level, bench.engine.slow.value or 0.0, bench.boiler.level
            points.append([round(bench.now - started, 1), *(round(x, 1) for x in levels)])
    noticed = next((seconds(e, started) for e in bench.events if e.get("rule") == "P-01"), None)
    return {"mode": mode, "noticed_s": noticed, "trip": bench.tripped,
            "trip_s": round(bench.now - started, 1) if bench.tripped else None, "points": points}


def story(pool: ProcessPoolExecutor) -> Row:
    return {"attack": "A1", "boiler": 1, "runs": list(pool.map(one_story, ("off", "protect")))}


# --------------------------------------------------------------- attacks

ATTACK_RUNS = 100
WATCH_S = {"A4": 30, "A5": 600}  # how long to watch. The other attacks need half a minute.


def one_attack(job: tuple[str, str, int]) -> Row:
    name, mode, seed = job
    bench = warm_up(seed, mode)
    early = len(bench.events)
    started, looks_normal = bench.now, True
    bench.launch(ATTACKS[name])
    while bench.now - started < WATCH_S.get(name, 300) and not bench.tripped:
        looks_normal = looks_normal and banner(view_of(bench.plc).__dict__)["kind"] == "normal"
        bench.step()
    rules: dict[str, float] = {}
    for event in bench.events[early:]:
        if event.get("rule"):
            rules.setdefault(event["rule"], seconds(event, started))
    trip = bench.tripped
    return {"attack": name, "mode": mode, "early": early, "trip": trip, "rules": rules,
            "trip_s": round(bench.now - started, 1) if trip else None, "looks_normal": looks_normal,
            "noticed_s": min(rules.values(), default=None), "burner_stopped": view_of(bench.plc).burner_enable == 0}


def attacks(pool: ProcessPoolExecutor) -> Row:
    jobs = [(name, mode, seed) for name in ATTACKS for mode in ("off", "monitor", "protect")
            for seed in range(1, ATTACK_RUNS + 1)]
    runs = list(pool.map(one_attack, jobs, chunksize=10))
    rows = []
    for name in ATTACKS:
        for mode in ("off", "monitor", "protect"):
            group = [r for r in runs if (r["attack"], r["mode"]) == (name, mode)]
            rules = {rule for r in group for rule in r["rules"]}
            rows.append({
                "attack": name, "title": ATTACKS[name].title, "mode": mode, "runs": len(group),
                "harm": sum(r["trip"] is not None for r in group), "harm_kinds": Counter(r["trip"] for r in group if r["trip"]),
                "harm_after_s": median(r["trip_s"] for r in group), "harm_span_s": span(r["trip_s"] for r in group),
                "screen_normal": sum(r["looks_normal"] for r in group),
                "noticed": sum(r["noticed_s"] is not None for r in group),
                "noticed_after_s": median(r["noticed_s"] for r in group), "noticed_span_s": span(r["noticed_s"] for r in group),
                "burner_stopped": sum(r["burner_stopped"] for r in group), "alarm_before": sum(r["early"] > 0 for r in group),
                "rules": {rule: {"runs": sum(rule in r["rules"] for r in group),
                                 "after_s": median(r["rules"].get(rule) for r in group)} for rule in sorted(rules)}})
    return {"runs_each": ATTACK_RUNS, "rows": rows}


# ------------------------------------------------------- random commands

RANDOM_BOILERS, RANDOM_COMMANDS = 100, 200


def one_random(job: tuple[Any, int]) -> Row:
    """Any command at any moment, until the boiler trips. Afterwards watch for five more minutes."""
    mode, seed = job
    bench, choose = Bench(seed, mode), random.Random(seed)
    bench.run(30)
    started = bench.now
    codes: list[int] = []
    while len(codes) < RANDOM_COMMANDS and not bench.tripped:
        codes.append(random_command(bench, choose))
    end = bench.now + 300
    while bench.now < end and not bench.tripped:
        bench.step()
    return {"mode": mode, "commands": len(codes), "refused": sum(c != 0 for c in codes), "trip": bench.tripped,
            "trip_s": round(bench.now - started, 1) if bench.tripped else None}


def random_commands(pool: ProcessPoolExecutor) -> Row:
    seeds = range(6000, 6000 + RANDOM_BOILERS)  # not the boilers with which the rules were tested before
    runs = list(pool.map(one_random, [(mode, seed) for mode in ("off", "protect") for seed in seeds], chunksize=5))
    rows = []
    for mode in ("off", "protect"):
        group = [r for r in runs if r["mode"] == mode]
        rows.append({"mode": mode, "runs": len(group), "commands": sum(r["commands"] for r in group),
                     "refused": sum(r["refused"] for r in group), "harm": sum(r["trip"] is not None for r in group),
                     "harm_kinds": Counter(r["trip"] for r in group if r["trip"]),
                     "harm_after_s": median(r["trip_s"] for r in group), "harm_span_s": span(r["trip_s"] for r in group)})
    return {"commands_each": RANDOM_COMMANDS, "rows": rows}


# ---------------------------------------------------------------- normal

NORMAL_HOURS = 24


def one_hour(seed: int) -> Row:
    bench = Bench(seed, "protect")
    commands = 0
    send = bench.send

    def counted(source: str, address: int, values: Any) -> int:
        nonlocal commands
        commands += 1
        return send(source, address, values)

    bench.send = counted  # type: ignore[method-assign]
    for _ in normal_shift(bench, random.Random(seed), 60):
        pass
    feed = [bench.engine.map[name].address for name in ("feed_mode", "feed_manual")]
    return {"events": Counter(e["rule"] for e in bench.events if e.get("rule")), "commands": commands,
            "about_manual_feed": sum(e.get("rule") == "C-02" and e["request"]["address"] in feed for e in bench.events),
            "trip": bench.tripped, "states": list(bench.engine.response.history)}


def one_hour_off(seed: int) -> Counter[str]:
    """The burner stays off for an hour, then the operator starts it again."""
    bench = warm_up(seed, "protect")
    bench.send(bench.hmi, 1028, [0])
    bench.run(3600)
    bench.send(bench.hmi, 1028, [1])
    bench.run(300)
    return Counter(e["rule"] for e in bench.events if e.get("rule"))


def normal(pool: ProcessPoolExecutor) -> Row:
    still: Counter[str] = sum(pool.map(one_hour_off, range(3100, 3100 + NORMAL_HOURS)), Counter())
    runs = list(pool.map(one_hour, range(3000, 3000 + NORMAL_HOURS)))
    events: Counter[str] = sum((r["events"] for r in runs), Counter())
    return {"hours": NORMAL_HOURS, "commands": sum(r["commands"] for r in runs), "events": events,
            "about_manual_feed": sum(r["about_manual_feed"] for r in runs),
            "wrong_alarms": sum(n for rule, n in events.items() if rule.startswith("P")),
            "refused": sum(n for rule, n in events.items() if rule in ("C-01", "F-01") or rule[0] in "RS"),
            "burner_stops": sum("safe_stop" in r["states"] for r in runs), "trips": sum(r["trip"] is not None for r in runs),
            "hours_off": NORMAL_HOURS, "events_off": still}


# ----------------------------------------------------------------- drift

RATES = (0.01, 0.015, 0.02, 0.025, 0.03, 0.05, 0.1, 0.2, 0.5, 1.0, 1.5, 3.0, 5.0)
DRIFT_RUNS = 30


def one_drift(job: tuple[float, str, int]) -> Row:
    rate, mode, seed = job
    bench = warm_up(seed, mode)
    started = bench.now
    bench.gateway.set_mode("bias", rate)
    limit = 60 / rate + 300  # long enough for the lie to grow to 60 %
    real_at_alarm = None
    while bench.now - started < limit and not bench.tripped:
        bench.step()
        if real_at_alarm is None and bench.engine.response.state != "normal":
            real_at_alarm = round(bench.boiler.level, 1)
    first = next((seconds(e, started) for e in bench.events if e.get("rule") == "P-01"), None)
    return {"rate": rate, "mode": mode, "noticed_s": first, "trip_s": round(bench.now - started, 1) if bench.tripped
            else None, "real_level": real_at_alarm}


def drift(pool: ProcessPoolExecutor) -> Row:
    jobs = [(rate, mode, seed) for rate in RATES for mode in ("off", "protect") for seed in range(200, 200 + DRIFT_RUNS)]
    runs = list(pool.map(one_drift, jobs, chunksize=2))
    rows = []
    for rate in RATES:
        off, on = ([r for r in runs if (r["rate"], r["mode"]) == (rate, mode)] for mode in ("off", "protect"))
        rows.append({"rate": rate, "runs": len(on), "noticed": sum(r["noticed_s"] is not None for r in on),
                     "noticed_after_s": median(r["noticed_s"] for r in on), "noticed_span_s": span(r["noticed_s"] for r in on),
                     "real_level_at_alarm": median(r["real_level"] for r in on), "harm": sum(r["trip_s"] is not None for r in on),
                     "harm_off": sum(r["trip_s"] is not None for r in off), "harm_off_after_s": median(r["trip_s"] for r in off)})
    return {"runs_each": DRIFT_RUNS, "rows": rows}


# ----------------------------------------------------------------- meter

ERRORS = (-5.0, -3.0, -2.0, -1.5, -1.0, -0.5, 0.0, 0.5, 1.0, 1.5, 2.0, 3.0, 5.0)
METER_RUNS = 12


def one_meter(job: tuple[float, int]) -> bool:
    """One hour with nobody attacking, but a feed flow meter that reads a few percent wrong."""
    error, seed = job
    bench = Bench(seed, "protect")
    honest = bench.gateway.pass_on
    bench.gateway.pass_on = lambda real: honest(  # type: ignore[method-assign]
        replace(real, feed_flow=real.feed_flow * (1 + error / 100)))
    bench.run(3600)
    return any(e.get("rule") == "P-01" for e in bench.events)


def meter(pool: ProcessPoolExecutor) -> Row:
    jobs = [(error, seed) for error in ERRORS for seed in range(400, 400 + METER_RUNS)]
    alarms = list(pool.map(one_meter, jobs, chunksize=2))
    return {"runs_each": METER_RUNS, "rows": [
        {"error": error, "runs": METER_RUNS, "false_alarms": sum(a for (e, _), a in zip(jobs, alarms, strict=True) if e == error)}
        for error in ERRORS]}


# -------------------------------------------------------------- commands

GRID: dict[str, list[list[tuple[str, float]]]] = {
    "pressure setpoint": [[("pressure_sp", 8 + i * 0.5)] for i in range(21)],
    "level setpoint": [[("level_sp", 10 + i * 5)] for i in range(18)],
    "manual feed": [[("feed_mode", 1), ("feed_manual", i * 5)] for i in range(21)],
}
COMMAND_SEEDS = 20
AHEAD_S = 300


def one_command(job: tuple[str, list[tuple[str, float]], int]) -> Row:
    """Get the verdict, let the command through anyway (monitor mode), and see what the boiler does."""
    kind, settings, seed = job
    bench = warm_up(seed, "monitor")
    registers = bench.engine.map
    before = len(bench.events)
    assert bench.engine.view is not None
    predicted = bench.engine.predict(bench.engine.plant_state(), dict(settings))
    bench.send(bench.hmi, registers[settings[0][0]].address, [registers[n].encode(v) for n, v in settings])
    rule = next((e["rule"] for e in bench.events[before:] if e.get("rule", "").startswith("C")), "")
    verdict = {"C-01": "block", "C-02": "warn"}.get(rule, "allow")
    assert verdict == predicted.decision
    started = bench.now
    while bench.now - started < AHEAD_S and not bench.tripped:
        bench.step()
    return {"kind": kind, "value": settings[-1][1], "verdict": verdict, "predicted_s": predicted.trip_s,
            "trip_s": round(bench.now - started, 1) if bench.tripped else None}


def commands(pool: ProcessPoolExecutor) -> Row:
    jobs = [(kind, settings, seed) for kind, many in GRID.items() for settings in many
            for seed in range(500, 500 + COMMAND_SEEDS)]
    runs = list(pool.map(one_command, jobs, chunksize=10))
    table = {v: {"tripped": sum(r["verdict"] == v and r["trip_s"] is not None for r in runs),
                 "did not trip": sum(r["verdict"] == v and r["trip_s"] is None for r in runs)}
             for v in ("allow", "warn", "block")}
    both = [r for r in runs if r["verdict"] == "block" and r["trip_s"] is not None and r["predicted_s"] is not None]
    off_by = sorted(abs(r["predicted_s"] - r["trip_s"]) / r["trip_s"] * 100 for r in both)
    needless = [r for r in runs if r["verdict"] == "block" and r["trip_s"] is None]
    return {"commands": len(runs), "ahead_s": AHEAD_S, "table": table,
            "time_error_percent": {"median": round(statistics.median(off_by), 1),
                                   "p90": round(off_by[int(len(off_by) * 0.9)], 1)},
            "missed": [r for r in runs if r["verdict"] == "allow" and r["trip_s"] is not None],
            "false_blocks": Counter(f"{r['kind']} {r['value']:g}" for r in needless),
            "points": [[r["predicted_s"], r["trip_s"]] for r in both]}


# -------------------------------------------------------------- learning

SHARES = (0.0, 0.001, 0.002, 0.003, 0.004, 0.005, 0.0075, 0.01)
CONSECUTIVE = 5
RULE = "the largest share that gives at most one false warning in 8 hours of normal running"


def odd_scores(job: tuple[str, int]) -> list[list[float] | None]:
    """One row of features per second. None while the layer does not judge."""
    kind, seed = job
    window, rows = Window(), []
    if kind == "normal":
        bench = Bench(seed, "protect")
        steps: Iterable[int] = normal_shift(bench, random.Random(seed), 60)
    else:
        bench = warm_up(seed, "monitor")
        steps = _attack_steps(bench, kind)
    for tick in steps:
        if tick % POLL_EVERY == 0:
            window.add(sample(bench))
        if tick % 10 == 0:
            rows.append(features(list(window.samples)) if window.ready else None)
    return rows


def _attack_steps(bench: Bench, kind: str) -> Iterable[int]:
    for tick in range(4300):
        if tick == 300:
            bench.launch(ATTACKS[kind])
        if bench.tripped:
            return
        bench.step()
        yield tick


def warnings(learner: Learner, scores: list[float | None]) -> list[int]:
    """The seconds at which the running system would raise M-01: at most once a minute."""
    learner.odd = 0
    raised: list[int] = []
    for second, score in enumerate(scores):
        if score is None:
            learner.odd = 0
        elif learner.judge(score) and (not raised or second - raised[-1] > 60):
            raised.append(second)
    return raised


def learning(pool: ProcessPoolExecutor) -> Row:
    rows = load_normal(CONFIG / "normal_windows.csv")
    learner = Learner(rows, CONSECUTIVE)
    base = sorted(float(s) for s in learner.model.score_samples(rows))

    def score(jobs: list[tuple[str, int]]) -> list[list[float | None]]:
        result = []
        for found in pool.map(odd_scores, jobs):
            known = [r for r in found if r is not None]
            numbers = iter(learner.model.score_samples(known) if known else ())
            result.append([None if r is None else float(next(numbers)) for r in found])
        return result

    def count(runs: list[list[float | None]], share: float) -> int:
        learner.limit = base[round(share * len(base))]
        return sum(len(warnings(learner, r)) for r in runs)

    tuning = score([("normal", s) for s in range(4000, 4024)])
    table: list[Row] = [{"share": share, "false_warnings": count(tuning, share), "hours": 24} for share in SHARES]
    chosen = max(t["share"] for t in table if t["false_warnings"] <= 24 / 8)

    # The choice is made. Only now look at new hours and at attacks.
    fresh = score([("normal", s) for s in range(3000, 3024)])  # the same hours as in the "normal" experiment
    trials = {kind: score([(kind, s) for s in range(1, 31)]) for kind in ("A1", "A2", "A3", "A5", "A6")}
    for line in table:
        line["fresh_false_warnings"] = count(fresh, line["share"])
        line["noticed"] = {kind: sum(any(w >= 30 for w in warnings(learner, r)) for r in runs)
                           for kind, runs in trials.items()}
    return {"rule": RULE, "chosen": chosen, "in_use": ODD_SHARE, "runs_per_attack": 30, "table": table}


EXPERIMENTS: dict[str, Callable[[ProcessPoolExecutor], Row]] = {
    "story": story, "attacks": attacks, "random": random_commands, "normal": normal, "drift": drift, "meter": meter,
    "commands": commands, "learning": learning}


def save(name: str, command: str, result: Row, took: float) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    computer = f"{platform.system()} {platform.release()}, {os.cpu_count()} logical cores, Python {platform.python_version()}"
    head = {"command": command, "date": time.strftime("%Y-%m-%d"), "took_s": round(took, 1), "computer": computer}
    (OUT / f"{name}.json").write_text(json.dumps(head | result, indent=1) + "\n", encoding="utf-8", newline="\n")


def main() -> int:
    names = sys.argv[1:] or list(EXPERIMENTS)
    if unknown := [n for n in names if n not in EXPERIMENTS]:
        print(f"There is no experiment called {', '.join(unknown)}. Choose from: {', '.join(EXPERIMENTS)}")
        return 1
    with ProcessPoolExecutor(WORKERS) as pool:
        for name in names:
            begin = time.perf_counter()
            result = EXPERIMENTS[name](pool)
            took = time.perf_counter() - begin
            save(name, f"python -m experiments.measure {name}", result, took)
            print(f"{name:10s} {took:5.1f} s  docs/results/{name}.json", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
