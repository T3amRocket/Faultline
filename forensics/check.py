"""The full check behind `faultline verify` and the Forensics screen."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from common.chain import digest, read_records, verify
from common.keys import STREAMS, fingerprint, public_key

NOT_COPIED = ("body", "incident_id")  # every other column of the events table repeats a field of the record


def sha256_of(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def capture_state(folder: Path, name: str, sha256: str) -> str:
    """Compare a capture with the hash that was sealed when it was saved."""
    path = folder / "captures" / Path(name).name
    if not path.exists():
        return "missing"
    return "intact" if sha256_of(path) == sha256 else "changed"


def check_all(data: Path) -> dict[str, Any]:
    """Check every chain, every capture, and the copy of the records in the database.

    The order matters while Faultline runs. The files are written first and the database second,
    so whatever is read from the database first must be in the files afterwards.
    """
    evidence, chains, captures = data / "evidence", [], []
    saved = {p.name for p in (evidence / "captures").glob("*.pcap")}
    with open_copy(data / "faultline.db") as db:
        db.execute("BEGIN")  # everything below sees the database as it is now
        heads = {r["stream"]: (r["seq"], r["hash"]) for r in db.execute("SELECT * FROM chains")}
        for stream in STREAMS:
            key = public_key(data, stream)
            report = verify(evidence / stream, stream, key, heads.get(stream))
            chains.append(report.as_dict() | {"key": fingerprint(key)})
        for _, e in read_records(evidence / "proxy"):
            if e and e.get("type") == "capture":
                d = e["data"]
                captures.append({"file": d["file"], "sha256": d["sha256"], "record": e["seq"],
                                 "state": capture_state(evidence, d["file"], d["sha256"])})
        for name in sorted(saved - {c["file"] for c in captures}):
            captures.append({"file": name, "sha256": "", "record": None, "state": "not in any record"})
        copy = compare_copy(evidence, db)
    ok = all(c["ok"] for c in chains) and all(c["state"] == "intact" for c in captures) and copy["ok"]
    return {"ok": ok, "chains": chains, "captures": captures, "copy": copy}


def open_copy(path: Path) -> closing[sqlite3.Connection]:
    """The database, only for reading. Evidence without a database is complete too, so then it is an empty one."""
    if path.exists():
        db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    else:
        db = sqlite3.connect(":memory:")
        db.executescript("CREATE TABLE chains (stream, seq, hash); CREATE TABLE events (stream, seq, body)")
    db.row_factory = sqlite3.Row
    return closing(db)


def compare_copy(evidence: Path, db: sqlite3.Connection) -> dict[str, Any]:
    """The screens and reports show the copy in the database. It must say the same as the sealed files."""
    sealed = {(s, n): e["hash"] for s in STREAMS for n, e in read_records(evidence / s) if e and "hash" in e}
    count = 0
    for count, found in enumerate(db.execute("SELECT * FROM events ORDER BY stream, seq"), 1):
        row = dict(found)
        name = f"{row['stream']} record {row['seq']}"
        try:
            record = json.loads(row["body"])
            same = sealed.get((row["stream"], row["seq"])) == record["hash"] == digest(record)
        except (ValueError, TypeError, KeyError):
            same = False
        if (row["stream"], row["seq"]) not in sealed:
            problem = f"{name} is not in the evidence files any more"
        elif not same or any(row[c] != record.get(c, "") for c in row if c not in NOT_COPIED):
            problem = f"{name} was changed in the database. The evidence file still has the original"
        else:
            continue
        return {"ok": False, "records": count, "problem": problem}
    return {"ok": True, "records": count, "problem": ""}
