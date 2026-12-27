"""From evidence files to incidents.

The proxy, the operator screen and the API each write an evidence chain. This
module follows those files, checks every link on the way, copies the records into
the database, and groups alerts that belong together into incidents.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from api.db import Database, Row
from common.chain import START, digest, first_number, parse_line, segments
from common.events import Event, iso
from common.keys import STREAMS

GROUP_MS = 120_000           # alerts this close together belong to one incident
LONGEST_MS = 30 * 60_000     # after this, a new alert opens a new incident
SEVERITY = {"info": 0, "warning": 1, "critical": 2}
EXPLAINS = {"physics": 3, "consequence": 2, "rules": 1}  # which layer gives the best title


class Tail:
    """Follows one chain as it grows, and notices when records disappear behind its back."""

    def __init__(self, folder: Path, seq: int, last_hash: str):
        self.folder, self.seq, self.hash = folder, seq, last_hash
        self._path: Path | None = None  # where to go on reading; unknown until the first look
        self._offset = 0

    def _skip_known(self, files: list[Path]) -> bool:
        """After a start of the API: go to the end of what was read before. False if that is not there any more."""
        if not self.seq:
            return True
        here = [p for p in files if first_number(p) <= self.seq]
        if not here:
            return False
        with here[-1].open("rb") as f:
            found = all(f.readline() for _ in range(self.seq + 1 - first_number(here[-1])))
            self._path, self._offset = here[-1], f.tell()
        return found

    def _find(self) -> str | None:
        """Point at the next unread line. Returns None if there is none, or else a problem, usually an empty one."""
        files = segments(self.folder)
        if self._path:
            intact = self._path in files and self._path.stat().st_size >= self._offset
        else:
            intact = self._skip_known(files)
        if not intact:
            problem = f"records before {self.seq + 1} were removed"
            # Read what is there now from the start. The inbox skips the records it already has.
            self.seq, self.hash, self._path, self._offset = 0, START, None, 0
            return problem
        if self._path and self._path.stat().st_size > self._offset:
            return ""
        later = [p for p in files if not self._path or p > self._path]
        if not later:
            return None
        self._path, self._offset, expected = later[0], 0, self.seq + 1
        self.seq = first_number(later[0]) - 1
        return f"records {expected} to {self.seq} are missing" if self.seq >= expected else ""

    def read(self, limit: int = 500) -> Iterator[tuple[Row | None, str]]:
        """Yield (record, problem). The problem is empty when the record fits the chain."""
        count = 0
        while (problem := self._find()) is not None:
            if problem:
                yield None, problem
            if not self._path:
                continue
            with self._path.open("rb") as f:
                f.seek(self._offset)
                for line in f:
                    if not line.endswith(b"\n") and self._path == segments(self.folder)[-1]:
                        return  # still being written
                    self._offset += len(line)
                    yield self._check(line)
                    count += 1
                    if count >= limit:
                        return

    def _check(self, line: bytes) -> tuple[Row | None, str]:
        expected, record = self.seq + 1, parse_line(line)
        try:
            Event.model_validate(record)
        except ValidationError:
            record = None
        if record is None or record.get("stream") != self.folder.name:
            self.seq = expected
            return None, f"record {expected} cannot be read" if record is None else f"record {expected} belongs elsewhere"
        problem = ""
        if record.get("seq") != expected or record.get("prev") != self.hash:
            problem = f"record {expected} does not continue from the one before"
        elif record.get("hash") != digest(record):
            problem = f"record {expected} was changed"
        self.seq, self.hash = int(record.get("seq", expected)), str(record.get("hash", ""))
        return {**record, "seq": self.seq, "hash": self.hash}, problem


@dataclass
class Filed:
    """A record that was stored, and what it did to an incident."""

    record: Row
    incident_id: int | None = None
    opened: bool = False
    worse: bool = False


def role_of(e: Row) -> str:
    """May this record open an incident, only join one, or neither?"""
    if e["severity"] == "critical" or (e["type"] == "alert" and e["severity"] == "warning"):
        return "open"
    if e["type"] in ("response", "capture") or e["severity"] == "warning" or e["stream"] == "hmi":
        return "join"
    return ""


class Inbox:
    def __init__(self, db: Database, evidence: Path):
        self.db, self.evidence = db, evidence
        self.tails: dict[str, Tail] = {}
        for stream in STREAMS:
            db.run("INSERT OR IGNORE INTO chains (stream, seq, hash) VALUES (?, 0, ?)", stream, START)
            row = db.one("SELECT seq, hash FROM chains WHERE stream = ?", stream)
            assert row
            self.tails[stream] = Tail(evidence / stream, row["seq"], row["hash"])
        self.reset_ms: int = db.value("SELECT max(time_ms) FROM events WHERE stream = 'proxy' AND type = 'system' "
                                      "AND body ->> '$.data.kind' = 'reset'") or 0

    def read(self, stream: str) -> tuple[list[Filed], str]:
        """Take in new records. Also returns the first new problem in the chain, if any."""
        tail, filed, first_problem = self.tails[stream], [], ""
        before = (tail.seq, tail.hash)
        with self.db.transaction():
            for record, problem in tail.read():
                if problem and self.db.run(
                        "UPDATE chains SET broken_at = ?, problem = ? WHERE stream = ? AND broken_at IS NULL",
                        tail.seq, problem, stream):
                    first_problem = problem
                if record and (item := self._file(record)):
                    filed.append(item)
            if (tail.seq, tail.hash) != before:
                self.db.run("UPDATE chains SET seq = ?, hash = ? WHERE stream = ?", tail.seq, tail.hash, stream)
        return filed, first_problem

    def _file(self, e: Row) -> Filed | None:
        """Store one record. Returns None if it was already here."""
        if old := self.db.one("SELECT body ->> 'hash' AS hash FROM events WHERE stream = ? AND seq = ?", e["stream"], e["seq"]):
            if old["hash"] == e["hash"]:
                return None
            # The chain was cut or replaced, and its numbers start again. That was reported. What we
            # know about the old records stays under another name, and the new ones still count.
            self.db.run("UPDATE events SET stream = ? WHERE stream = ? AND seq >= ?",
                        f"{e['stream']} before {iso(e['time_ms'])}", e["stream"], e["seq"])
        filed = Filed(e)
        kind = e.get("data", {}).get("kind", "")
        if kind == "reset":  # a fresh plant: whatever comes next is a new story
            self.reset_ms = e["time_ms"]
        filed.incident_id = self._incident_for(e, filed)
        self.db.run(
            "INSERT INTO events (stream, seq, time_ms, type, severity, action, rule, technique, user, title, "
            "incident_id, body) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            e["stream"], e["seq"], e["time_ms"], e["type"], e["severity"], e["action"], e.get("rule", ""),
            e.get("technique", ""), e.get("user", ""), e["title"], filed.incident_id,
            json.dumps(e, ensure_ascii=False))
        if filed.incident_id and kind != "custody":  # looking at evidence is not news
            self._update(filed, e)
        return filed

    def _incident_for(self, e: Row, filed: Filed) -> int | None:
        if number := e.get("data", {}).get("incident"):  # people's notes say where they belong
            return int(number) if self.db.one("SELECT id FROM incidents WHERE id = ?", number) else None
        role, now = role_of(e), e["time_ms"]
        if not role:
            return None
        # Faultline's own response can come minutes after the alert that caused it.
        window = LONGEST_MS if e["type"] == "response" else GROUP_MS
        near = self.db.one("SELECT id, status FROM incidents WHERE active_ms >= ? AND opened_ms >= ? "
                           "ORDER BY active_ms DESC LIMIT 1", max(now - window, self.reset_ms), now - LONGEST_MS)
        if near and (role == "join" or near["status"] != "closed"):
            return int(near["id"])
        if role == "join":
            return None
        filed.opened = True
        return self.db.run("INSERT INTO incidents (title, severity, rank, asset, opened_ms, active_ms, last_ms) "
                           "VALUES (?, ?, ?, ?, ?, ?, ?)", e["title"], e["severity"], self._rank(e),
                           e.get("device", ""), now, now, now)

    @staticmethod
    def _rank(e: Row) -> int:
        return SEVERITY[e["severity"]] * 10 + EXPLAINS.get(e["layer"], 0)

    def _update(self, filed: Filed, e: Row) -> None:
        old = self.db.one("SELECT * FROM incidents WHERE id = ?", filed.incident_id)
        assert old
        text = f"{e['user']}: {e['message']}" if e.get("user") and e["stream"] == "api" else e["message"]
        if e["type"] == "capture":
            text = old["last_text"]  # a saved file is not news, so the list keeps showing the last real event
        self.db.run("UPDATE incidents SET entries = entries + 1, last_ms = max(last_ms, ?), last_text = ? WHERE id = ?",
                    e["time_ms"], text[:200], old["id"])
        if role_of(e) != "open":
            return
        self.db.run("UPDATE incidents SET active_ms = max(active_ms, ?) WHERE id = ?", e["time_ms"], old["id"])
        filed.worse = SEVERITY[e["severity"]] > SEVERITY[old["severity"]]
        if filed.worse:
            self.db.run("UPDATE incidents SET severity = ? WHERE id = ?", e["severity"], old["id"])
        if self._rank(e) > old["rank"]:  # this event explains the incident better
            self.db.run("UPDATE incidents SET title = ?, rank = ?, asset = ? WHERE id = ?", e["title"], self._rank(e),
                        e.get("device", ""), old["id"])


def fold(records: list[Row]) -> list[Row]:
    """Show repeated alerts as one entry with a counter. Nothing is deleted."""

    def kind(e: Row) -> tuple[Any, ...]:
        request = e.get("request", {})
        command = (request.get("address"), request["values"]) if request.get("values") else None  # another value is news
        return *(e.get(k) for k in ("stream", "rule", "title", "source", "action")), command

    entries: list[Row] = []
    for e in records:
        last = entries[-1] if entries else None
        if last and e.get("rule") and kind(last) == kind(e):
            last["repeat"] += 1
            last["last_ms"] = e["time_ms"]
        else:
            entries.append({**e, "repeat": 1, "last_ms": e["time_ms"]})
    return entries


def incident_row(db: Database, incident_id: int, user_id: int = 0) -> Any:
    return db.one(INCIDENTS + " WHERE i.id = ?", user_id, incident_id)


INCIDENTS = """
SELECT i.*, u.username AS assignee_username, u.name AS assignee_name, max(0, i.entries - coalesce(r.seen, 0)) AS unread
FROM incidents i
LEFT JOIN users u ON u.id = i.assignee
LEFT JOIN reads r ON r.incident_id = i.id AND r.user_id = ?"""
