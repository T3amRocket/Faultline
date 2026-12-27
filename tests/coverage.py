"""How much of the code do the tests run?  python -m tests.coverage   (about three minutes)

Runs all tests and writes docs/results/coverage.json, with the lines that never ran. A
program that a test kills on purpose cannot save its lines, so the real numbers are a
little higher.

A line that runs is not a line that is checked. This only shows what was never tried.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from collections import defaultdict
from pathlib import Path

from experiments.measure import save
from tests import run
from tests.run import ROOT

PARTS = {"Proxy: rules, decisions, response": ["faultline/proxy/*.py"], "Physics and forecast": ["faultline/physics/*.py"],
         "Shared: Modbus, evidence chain, keys": ["common/*.py"], "Forensics": ["forensics/*.py"],
         "API": ["api/*.py", "api/routes/*.py"], "Operator screen": ["hmi/*.py"],
         "Boiler, gateway, PLC": ["plant/*.py", "gateway/*.py", "plc/*.py"], "Attacks": ["attacks/*.py"],
         "Start program and command line": ["faultline/*.py"]}
Lines = set[tuple[str, int]]


def can_run(file: Path) -> Lines:
    """Every line that Python could run, taken from the compiled file."""
    todo, found = [compile(file.read_text(encoding="utf-8"), str(file), "exec")], set()
    while todo:
        code = todo.pop()
        found |= {(str(file), number) for *_, number in code.co_lines() if number}
        # Type hints are compiled too, but they only run if somebody asks for them.
        todo += [c for c in code.co_consts if isinstance(c, type(code)) and c.co_name != "__annotate__"]
    return found


def lines_run_by(kind: str) -> Lines | None:
    """Run one kind of tests. None if a test failed."""
    with tempfile.TemporaryDirectory() as folder:
        os.environ |= {"FAULTLINE_LINES": folder, "PYTHONPATH": str(ROOT / "tests" / "lines")}
        # test_results compares the pages with the numbers written here, so it can only pass afterwards
        if run.main([kind], without="test_results"):
            return None
        return {(file, number) for saved in Path(folder).glob("*.json")
                for file, numbers in json.loads(saved.read_text(encoding="utf-8")).items() for number in numbers}


def main() -> int:
    begin, unit, e2e = time.perf_counter(), lines_run_by("unit"), lines_run_by("e2e")
    if unit is None or e2e is None:
        return 1
    rows = []
    never: defaultdict[str, list[int]] = defaultdict(list)
    for name, patterns in PARTS.items():
        possible = set().union(*(can_run(file) for pattern in patterns for file in ROOT.glob(pattern)))
        rows.append({"part": name, "lines": len(possible), "unit": len(possible & unit), "all": len(possible & (unit | e2e))})
        print("{part:<40} {lines:>5} lines, run by the unit tests: {unit:>5}, by all tests: {all:>5}".format(**rows[-1]))
        for file, number in sorted(possible - unit - e2e):
            never[Path(file).relative_to(ROOT).as_posix()].append(number)
    result = {"rows": rows, "never_run": {file: ", ".join(map(str, numbers)) for file, numbers in never.items()}}
    save("coverage", "python -m tests.coverage", result, time.perf_counter() - begin)
    return 0


if __name__ == "__main__":
    sys.exit(main())
