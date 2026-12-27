"""Notes which lines of our code run. Used only by tests/coverage.py.

Python runs a file with this name at every start, if its folder is on PYTHONPATH.
So the programs that the end-to-end tests start are counted as well.

Python itself reports the lines (sys.monitoring, new in 3.12). Each line is reported
once and then no longer watched, so the tests are hardly slower.
"""

import atexit
import json
import os
import sys
from types import CodeType
from typing import Any

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def watch(folder: str) -> None:
    monitor, seen = sys.monitoring, {}  # type: ignore[var-annotated]

    def line(code: CodeType, number: int) -> Any:
        if code.co_filename.startswith(ROOT):
            seen.setdefault(code.co_filename, set()).add(number)
        return monitor.DISABLE

    def save() -> None:
        monitor.set_events(monitor.COVERAGE_ID, 0)
        with open(os.path.join(folder, f"{os.getpid()}.json"), "w", encoding="utf-8") as f:
            json.dump({file: sorted(lines) for file, lines in seen.items()}, f)

    monitor.use_tool_id(monitor.COVERAGE_ID, "faultline")
    monitor.register_callback(monitor.COVERAGE_ID, monitor.events.LINE, line)
    monitor.set_events(monitor.COVERAGE_ID, monitor.events.LINE)
    atexit.register(save)


if place := os.environ.get("FAULTLINE_LINES"):
    watch(place)
