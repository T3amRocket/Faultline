"""Runs the tests, several at the same time: python -m tests.run [unit|e2e] [name ...]

Each unit test file runs in its own process, and so does each class of the
end-to-end tests. Those start complete copies of the system on their own
addresses, so they do not disturb each other.

Whatever a test writes goes into a folder of its own. It is removed afterwards,
but kept if the test failed, because the logs are in it.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AT_ONCE = {"unit": 6, "e2e": 4}  # one end-to-end class starts at least six processes
LIMIT_S = 240


def parts(kind: str, file: Path) -> list[str]:
    """What to run in one process: a whole file, or one class of it."""
    module = ".".join(file.relative_to(ROOT).with_suffix("").parts)
    if kind == "unit":
        return [module]
    text = file.read_text(encoding="utf-8")
    classes = [c for c in re.findall(r"^class (\w+)\(", text, re.M) if f"del {c} " not in text]
    return [f"{module}.{c}" for c in classes]


def run(name: str) -> tuple[str, bool, float, str]:
    started, folder = time.monotonic(), tempfile.mkdtemp(prefix="faultline-run-")
    try:
        p = subprocess.run([sys.executable, "-W", "error::ResourceWarning", "-m", "unittest", "-v", name], cwd=ROOT,
                           env={**os.environ, "PYTHONUTF8": "1", "TMP": folder, "TEMP": folder, "TMPDIR": folder},
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=LIMIT_S)
        ok, output = p.returncode == 0, p.stdout + p.stderr
    except subprocess.TimeoutExpired as e:
        late = e.stderr or ""  # Python hands this over as bytes on some systems, whatever was asked for
        late = late.decode("utf-8", "replace") if isinstance(late, bytes) else late
        ok, output = False, f"stopped after {LIMIT_S} s\n{late}"
    seconds = time.monotonic() - started
    if not ok:
        return name, ok, seconds, f"{output}\nIts files and logs are in {folder}\n"
    for _ in range(30):  # Windows refuses for a moment while a program that has just ended still holds a file
        shutil.rmtree(folder, ignore_errors=True)
        if not os.path.exists(folder):
            break
        time.sleep(0.1)
    return name, ok, seconds, output


def main(wanted: list[str], without: str = "") -> int:
    sys.stdout.reconfigure(errors="replace")  # type: ignore[union-attr]  # an old console may not know every character
    kinds = [a for a in wanted if a in AT_ONCE] or list(AT_ONCE)
    words = [a.lower() for a in wanted if a not in AT_ONCE]
    total, failed = 0, 0
    for kind in kinds:
        names = [n for f in sorted((ROOT / "tests" / kind).glob("test_*.py")) for n in parts(kind, f)
                 if (not words or any(w in n.lower() for w in words)) and not (without and without in n)]
        with ThreadPoolExecutor(AT_ONCE[kind]) as pool:
            for name, ok, seconds, output in pool.map(run, names):
                count = sum(line.endswith((" ... ok", " ... FAIL", " ... ERROR")) or line == "ok"
                            for line in output.splitlines())
                total, failed = total + count, failed + (not ok)
                print(f"{'ok    ' if ok else 'FAILED'} {name:<50} {count:>3} tests  {seconds:5.1f} s", flush=True)
                if not ok:
                    print(output)
    if not total and not failed:
        print("No test has such a name.")
        return 1
    print(f"\n{total} tests, {'all passed' if not failed else f'{failed} file(s) failed'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
