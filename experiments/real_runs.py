"""The same attacks on the running system: real processes, real Modbus, real time.

    python -m experiments.real_runs attacks    every attack, about 20 minutes
    python -m experiments.real_runs speed      what the proxy costs, about a minute

The fast-forward runs in experiments/measure.py leave out the network. These runs show
whether that changes the outcome. Several complete copies run at the same time, each
with its own addresses, ports and data folder.
"""

from __future__ import annotations

import asyncio
import json
import sys
import time
from collections import Counter
from collections.abc import Awaitable, Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from attacks.scenarios import ATTACKS
from common.chain import ChainWriter
from common.keys import private_key
from common.modbus import Client, ModbusError
from common.site import CONFIG
from experiments.measure import median, save, span
from tests.stack import Stack

Row = dict[str, Any]
COPIES_AT_ONCE = 8
FIRST_NUMBER = 20  # tests use the copies below this

# --------------------------------------------------------------- attacks

# (attack, mode, runs in this copy, seconds to watch). With protection on we watch longer than
# the attack needs to do harm. A5 needs six minutes without protection, so it gets fewer runs.
JOBS = [(name, "off", 5, 60) for name in ("A1", "A2", "A3", "A6")] * 2 + [("A4", "off", 10, 8)] \
    + [(name, "protect", 5, 45) for name in ("A1", "A2", "A3", "A6")] * 2 + [("A4", "protect", 10, 8)] \
    + [(name, "monitor", 3, 60) for name in ("A1", "A2", "A3", "A6")] + [("A4", "monitor", 3, 8)] \
    + [("A5", "off", 1, 420)] * 5 + [("A5", "protect", 5, 80)] * 2


def play(numbered: tuple[int, tuple[str, str, int, float]]) -> list[Row]:
    """One copy of the system, one attack, several times in a row."""
    number, (name, mode, runs, watch_s) = numbered
    stack, results = Stack(FIRST_NUMBER + number, mode=mode, seed=number), []
    with stack, stack.lab() as lab, stack.proxy() as proxy:
        watch = stack.watch()

        def harmed() -> bool:
            """The boiler's own safety device acted, or the PLC's trip just before it."""
            return bool(watch.trip) or (watch.screen.get("values") or {}).get("status") == 1

        for _ in range(runs):
            time.sleep(12)  # the gateway needs ten seconds of readings before it can replay them
            watch.forget()
            seen, started = len(stack.events()), time.time()
            lab.post(f"/range/start/{name}").raise_for_status()
            stack.wait_for(harmed, watch_s, 0.05)
            trip_s = round(time.time() - started, 1) if harmed() else None
            rules: dict[str, float] = {}
            for event in stack.events()[seen:]:
                if event.get("rule"):
                    rules.setdefault(event["rule"], round(max(0.0, event["time_ms"] / 1000 - started), 2))
            results.append({"attack": name, "mode": mode, "trip_s": trip_s, "rules": rules,
                            "looks_normal": watch.banners in ([], ["normal"]), "noticed_s": min(rules.values(), default=None)})
            lab.post("/range/reset").raise_for_status()
            proxy.post("/reset", json={"user": "experiment"}).raise_for_status()
        watch.stop()
        intact = all(stack.verify(s).ok for s in ("proxy", "hmi"))
    stack.delete()
    print(f"  {name} {mode:8s} {[r['trip_s'] or r['rules'] for r in results]}{'' if intact else ' EVIDENCE BROKEN'}", flush=True)
    return [r | {"evidence_ok": intact} for r in results]


def attacks() -> Row:
    with ThreadPoolExecutor(COPIES_AT_ONCE) as pool:
        runs = [r for results in pool.map(play, enumerate(JOBS)) for r in results]
    rows = []
    for name in ATTACKS:
        for mode in ("off", "monitor", "protect"):
            group = [r for r in runs if (r["attack"], r["mode"]) == (name, mode)]
            if group:
                rules = {rule: {"runs": n, "after_s": median(r["rules"].get(rule) for r in group),
                                "span_s": span(r["rules"].get(rule) for r in group)}
                         for rule, n in sorted(Counter(rule for r in group for rule in r["rules"]).items())}
                rows.append({"attack": name, "title": ATTACKS[name].title, "mode": mode, "runs": len(group),
                             "harm": sum(r["trip_s"] is not None for r in group),
                             "harm_after_s": median(r["trip_s"] for r in group), "harm_span_s": span(r["trip_s"] for r in group),
                             "screen_normal": sum(r["looks_normal"] for r in group),
                             "noticed": sum(r["noticed_s"] is not None for r in group),
                             "noticed_after_s": median(r["noticed_s"] for r in group),
                             "noticed_span_s": span(r["noticed_s"] for r in group), "rules": rules})
    return {"runs": len(runs), "evidence_intact": sum(r["evidence_ok"] for r in runs), "rows": rows}


# ----------------------------------------------------------------- speed

async def timed(count: int, *calls: Callable[[], Awaitable[Any]], pause_s: float = 0) -> list[Row]:
    """Take turns between the calls, so that a busy moment hits all of them alike. Times in milliseconds."""
    times: list[list[float]] = [[] for _ in calls]
    for _ in range(count):
        for call, mine in zip(calls, times, strict=True):
            begin = time.perf_counter()
            try:
                await call()
            except ModbusError:
                pass  # a refusal is an answer too
            mine.append((time.perf_counter() - begin) * 1000)
            await asyncio.sleep(pause_s)
    return [{"count": count, "median_ms": round(t[len(t) // 2], 2), "p95_ms": round(t[int(len(t) * 0.95)], 2),
             "p99_ms": round(t[int(len(t) * 0.99)], 2), "max_ms": round(t[-1], 2)} for t in map(sorted, times)]


async def flood(stack: Stack, stop: asyncio.Event) -> int:
    """The attacker's laptop: every connection it can get, each reading as fast as it can."""
    async def one(link: Client) -> int:
        sent = 0
        while not stop.is_set():
            try:
                await link.read(0, 8)
                sent += 1
            except ModbusError:
                await asyncio.sleep(0.01)
        await link.close()
        return sent
    return sum(await asyncio.gather(*(one(stack.modbus("attack_lab")) for _ in range(20))))


async def measure_speed(stack: Stack) -> Row:
    direct, through = stack.modbus("faultline", "control", "plc"), stack.modbus("hmi")
    await asyncio.sleep(3)
    rows: dict[str, Row] = {}
    rows["read, straight to the PLC"], rows["read, through Faultline"] = await timed(
        3000, lambda: direct.read(0, 8), lambda: through.read(0, 8))
    turn = iter(range(10_000))
    rows["harmless write, straight to the PLC"], rows["harmless write, through Faultline"] = await timed(
        500, lambda: direct.write(1024, [1000 + next(turn) % 5]), lambda: through.write(1024, [1000 + next(turn) % 5]))
    # Faultline makes a sender wait who is refused again and again. With these pauses that does not show here.
    rows["dangerous write, refused"], = await timed(50, lambda: through.write(1024, [1600]), pause_s=0.5)

    # Most of that time is the disk: a refusal is sealed in the evidence before the answer goes out.
    writer = ChainWriter(stack.data / "one-record", "proxy", private_key(stack.data, "proxy"))

    async def seal() -> None:
        writer.append({"title": "How long does this take?"})
    rows["only sealing one record"], = await timed(50, seal, pause_s=0.5)

    stop = asyncio.Event()
    noise = asyncio.ensure_future(flood(stack, stop))
    begin = time.perf_counter()
    await asyncio.sleep(1)
    rows["read during a flood"], rows["burner stop during a flood"] = await timed(
        500, lambda: through.read(0, 8), lambda: through.write(1028, [0]))
    stop.set()
    sent = await noise
    took = time.perf_counter() - begin
    await direct.close()
    await through.close()
    return {"rows": rows, "flood_per_second": round(sent / took)}


def speed() -> Row:
    stack = Stack(FIRST_NUMBER + 40)
    # Faultline allows ten commands in ten seconds. For this test only, lift that limit.
    policy = (CONFIG / "policy.yaml").read_text(encoding="utf-8").replace("max_writes: 10}", "max_writes: 1000}")
    saved = {"text": policy, "number": 1, "user": "experiment", "approved_by": "experiment"}
    (stack.data / "policy" / "active.json").write_text(json.dumps(saved), encoding="utf-8")
    with stack:
        result = asyncio.run(measure_speed(stack))
        with stack.proxy() as proxy:
            assert "max_writes: 1000}" in proxy.get("/policy").json()["text"]
    stack.delete()
    return result


def main() -> int:
    kinds = {"attacks": attacks, "speed": speed}
    names = sys.argv[1:] or list(kinds)
    if unknown := [n for n in names if n not in kinds]:
        print(f"There is no experiment called {', '.join(unknown)}. Choose from: {', '.join(kinds)}")
        return 1
    for name in names:
        begin = time.perf_counter()
        result = kinds[name]()
        took = time.perf_counter() - begin
        save(f"real_{name}", f"python -m experiments.real_runs {name}", result, took)
        print(f"{name:10s} {took:5.1f} s  docs/results/real_{name}.json", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
