"""The evidence chain: an append-only log where every record seals the one before.

Each record holds the hash of the previous record, so changing, removing or
reordering anything breaks the chain at that point. Every so often the newest
hash is signed (a checkpoint). Without the signature, someone could edit a
record and simply recalculate every hash after it.

This makes tampering evident. It does not make it impossible: someone who
controls the whole computer also controls the signing key.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import time
from collections import deque
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from common.events import make_event
from common.keys import signed_by

START = "0" * 64
MARKS = "checkpoints.jsonl"
SEGMENT_RECORDS = 20_000      # start a new file after this many records
CHECKPOINT_RECORDS = 50       # sign at least this often...
CHECKPOINT_SECONDS = 60.0     # ...or after this long, whichever comes first
WAITING = 10_000              # so many events wait in memory while the disk cannot be written
REPEAT_S = 60.0               # the same refusal is written down once in this time


def canonical(value: Any) -> bytes:
    """One exact spelling for each record, so the hash is always the same.

    Decimals are refused. Different programs print 0.1 differently, and then the
    hash would change although nobody touched the record.
    """
    _refuse_floats(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _refuse_floats(value: Any) -> None:
    if isinstance(value, float):
        raise TypeError("evidence must hold whole numbers, not decimals")
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError("evidence keys must be text")
            _refuse_floats(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _refuse_floats(v)


def digest(record: dict[str, Any]) -> str:
    return hashlib.sha256(canonical({k: v for k, v in record.items() if k != "hash"})).hexdigest()


def parse_line(line: bytes) -> dict[str, Any] | None:
    """The record in one line, or None if these are not exactly the bytes a ChainWriter writes.

    The bytes matter, not only the content. JSON allows the same name twice, and most programs
    then use the last value. So someone could put a false text in front of a signed record.
    """
    try:
        record = json.loads(line)
        return record if isinstance(record, dict) and canonical(record) + b"\n" == line else None
    except (ValueError, TypeError, RecursionError):
        return None


def last_record(lines: list[bytes]) -> dict[str, Any] | None:
    """The newest record that can be read. A damaged line must not stop Faultline from starting; the check reports it."""
    records = (parse_line(line) for line in reversed(lines))
    return next((r for r in records if r and isinstance(r.get("seq"), int) and isinstance(r.get("hash"), str)), None)


def segments(folder: Path) -> list[Path]:
    """The files of a chain, oldest first. Each is named after its first record, like events-000020001.jsonl."""
    return sorted(folder.glob(f"events-{'[0-9]' * 9}.jsonl"))


def first_number(path: Path) -> int:
    return int(path.stem.removeprefix("events-"))


def whole_lines(path: Path) -> list[bytes]:
    """The lines of a file. A last one without an ending is left out: it is being written right now."""
    data = path.read_bytes() if path.exists() else b""
    return data[:data.rfind(b"\n") + 1].splitlines(keepends=True)


def snapshot(folder: Path) -> dict[str, bytes]:
    """The files of a chain as they fit together, although Faultline may be writing.

    Signatures are read before and after the records. One that was there before must have its record,
    so it is kept in any case: if the record is missing, the copy has to show that. One that came
    later is kept if its record is in the copy, too. Otherwise it is only newer than the copy.
    """
    before = whole_lines(folder / MARKS)
    files = {path.name: whole_lines(path) for path in segments(folder)}
    newest = last_record([line for lines in files.values() for line in lines]) or {"seq": 0}
    later = whole_lines(folder / MARKS)[len(before):]
    files[MARKS] = before + [m for m in later if (last_record([m]) or newest)["seq"] <= newest["seq"]]
    return {name: b"".join(lines) for name, lines in files.items() if lines}


class ChainWriter:
    """Writes one chain. Each service that creates evidence has its own."""

    def __init__(self, folder: Path, stream: str, key: Ed25519PrivateKey):
        self.folder, self.stream, self.key = folder, stream, key
        folder.mkdir(parents=True, exist_ok=True)
        self._marks = folder / MARKS
        self._half: dict[Path, int] = {}  # files whose last write failed, and how long they were before it
        self.seq, self.last_hash = 0, START
        self.recovered = self._resume()
        self._unsigned = self.seq - self._last_signed()  # a restart must not hide unsigned records
        self._signed_at = time.monotonic()

    def _resume(self) -> bool:
        """Continue after the last record. True if a half-written line was set aside."""
        files = segments(self.folder)
        torn = [self._mend(path) for path in (*files[-1:], self._marks) if path.exists()]
        for path in reversed(files):
            lines = path.read_bytes().splitlines(keepends=True)
            if last := last_record(lines):
                self.seq, self.last_hash = last["seq"], last["hash"]
                self._file_records = len(lines)
                self._path = path
                return any(torn)
        self._start_segment()
        return any(torn)

    def _mend(self, path: Path) -> bool:
        """Set a half-written last line aside. That happens when the power fails in the middle of it."""
        data = path.read_bytes()
        cut = data.rfind(b"\n") + 1
        if cut == len(data):
            return False
        with contextlib.suppress(OSError):  # nice to have, but not worth failing for
            (self.folder / f"torn-{time.time_ns()}.txt").write_bytes(data[cut:])
        with path.open("r+b") as f:
            f.truncate(cut)
        return True

    def _last_signed(self) -> int:
        return int((last_record(whole_lines(self._marks)) or {"seq": 0})["seq"])

    def _start_segment(self) -> None:
        self._path = self.folder / f"events-{self.seq + 1:09d}.jsonl"
        self._file_records = 0

    def _write(self, path: Path, line: bytes) -> None:
        """Put a whole line on the disk, or nothing. Half a line would look like tampering."""
        with path.open("ab", buffering=0) as f:
            if path in self._half:  # the last try stopped in the middle
                f.truncate(self._half[path])
            self._half[path] = f.seek(0, os.SEEK_END)
            if f.write(line) != len(line):
                raise OSError("the disk is full")
            os.fsync(f.fileno())  # only now it survives a power cut
        del self._half[path]

    def append(self, body: dict[str, Any]) -> dict[str, Any]:
        """Add one record. After an OSError nothing was added, and the same call can be repeated."""
        if self._file_records >= SEGMENT_RECORDS:
            self._start_segment()
        record = {**body, "stream": self.stream, "seq": self.seq + 1, "prev": self.last_hash}
        record["hash"] = digest(record)
        self._write(self._path, canonical(record) + b"\n")
        self.seq, self.last_hash = record["seq"], record["hash"]
        self._file_records += 1
        self._unsigned += 1
        if self._unsigned >= CHECKPOINT_RECORDS:
            with contextlib.suppress(OSError):  # the record is safe, and the next one tries again
                self.checkpoint()
        return record

    def tick(self) -> None:
        """Call now and then, so quiet periods still get signed."""
        if self._unsigned and time.monotonic() - self._signed_at >= CHECKPOINT_SECONDS:
            self.checkpoint()

    def checkpoint(self) -> None:
        if not self._unsigned:
            return
        body = {"stream": self.stream, "seq": self.seq, "hash": self.last_hash, "time_ms": time.time_ns() // 1_000_000}
        self._write(self._marks, canonical({**body, "signature": self.key.sign(canonical(body)).hex()}) + b"\n")
        self._unsigned, self._signed_at = 0, time.monotonic()


class Journal:
    """Writes events into a chain, and never gets in the way of safety.

    If the disk is full or another program holds the file, events wait in memory. They
    are written as soon as it works again, in the same order and with their real times.
    """

    def __init__(self, chain: ChainWriter, log: logging.Logger):
        self.chain, self.log = chain, log
        self.waiting: deque[dict[str, Any]] = deque()
        self.lost = 0
        self.failed_at: float | None = None
        self._repeats: dict[str, tuple[float, int, dict[str, Any]]] = {}  # since when, how often again, the event

    def add(self, event: dict[str, Any]) -> int:
        """Returns the number that this record has in the chain, or will have."""
        if len(self.waiting) < WAITING:
            self.waiting.append(event)
        else:
            self.lost += 1
        number = self.chain.seq + len(self.waiting)
        self.flush()
        return number

    def add_once(self, key: str, event: dict[str, Any]) -> None:
        """For things that anyone can cause as often as they like, such as a refused request.

        The first one is written at once. Repeats within a minute are only counted, so nobody
        can fill the disk with them, or hide something else among them.
        """
        if key in self._repeats:
            since, again, first = self._repeats[key]
            self._repeats[key] = since, again + 1, first
        else:
            self._repeats[key] = time.monotonic(), 0, event
            self.add(event)

    def _add_repeats(self, older_than_s: float) -> None:
        for key, (since, again, event) in list(self._repeats.items()):
            if time.monotonic() - since >= older_than_s:
                del self._repeats[key]
                if again:
                    fields: dict[str, Any] = {k: v for k, v in event.items() if k not in ("v", "time", "time_ms")}
                    text = f"{event['message']} The same happened {again} more time{'s' * (again > 1)} within a minute."
                    self.add(make_event(**{**fields, "message": text[:2000]}))

    def flush(self) -> None:
        while self.waiting:
            try:
                self.chain.append(self.waiting[0])
            except OSError as e:
                if self.failed_at is None:
                    self.failed_at = time.monotonic()
                    self.log.critical("the evidence cannot be written: %s", e)
                return
            self.waiting.popleft()
            if self.failed_at is not None and not self.waiting:
                seconds, self.failed_at = time.monotonic() - self.failed_at, None
                self.waiting.append(make_event(
                    type="system", layer="system", severity="warning", action="logged", title="Evidence was written late",
                    message=f"The evidence could not be written for {seconds:.0f} seconds. The records of that time "
                    "waited in memory and were written afterwards" + (f", but {self.lost} were lost." if self.lost else ".")))
                self.lost = 0

    def tick(self) -> None:
        """Call now and then. Tries again what is still waiting, and signs after a quiet period."""
        self._add_repeats(REPEAT_S)
        self.flush()
        with contextlib.suppress(OSError):
            self.chain.tick()

    def close(self) -> None:
        """Sign the last records before the program ends."""
        self._add_repeats(0)
        self.flush()
        with contextlib.suppress(OSError):
            self.chain.checkpoint()


@dataclass
class Report:
    """What `faultline verify` found in one chain."""

    stream: str
    ok: bool = True
    records: int = 0
    checkpoints: int = 0
    unsigned: int = 0                     # records after the last signature
    first_broken: int | None = None       # number of the first record that is wrong
    problem: str = ""
    head: str = START
    notes: list[str] = field(default_factory=list)

    def fail(self, seq: int | None, problem: str) -> Report:
        self.ok, self.first_broken, self.problem = False, seq, problem
        return self

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def read_records(folder: Path) -> Iterator[tuple[int, dict[str, Any] | None]]:
    """Yield (position, record). The record is None when the line is not what a ChainWriter writes.

    A last line without an ending is skipped: it is being written right now.
    """
    position = 0
    for path in segments(folder):
        with path.open("rb") as f:
            for line in f:
                if not line.endswith(b"\n"):
                    break
                position += 1
                yield position, parse_line(line)


def verify(folder: Path, stream: str, key: Ed25519PublicKey, known_head: tuple[int, str] | None = None) -> Report:
    """Check a chain from start to end and stop at the first broken record.

    `known_head` is a (number, hash) that someone else remembers, such as the
    database. It catches records cut off after the last signature.
    """
    report = Report(stream)
    previous, hashes = START, {}
    before = len(whole_lines(folder / MARKS))
    for position, record in read_records(folder):
        if record is None:
            return report.fail(position, f"record {position} cannot be read")
        seq = record.get("seq")
        if seq != position:
            return report.fail(position, f"record {position} is missing or out of order (found number {seq})")
        if record.get("stream") != stream:
            return report.fail(position, f"record {position} belongs to another chain")
        actual = digest(record)
        if actual != record.get("hash"):
            return report.fail(position, f"record {position} was changed: its content does not match its hash")
        if record.get("prev") != previous:
            return report.fail(position, f"record {position} does not continue from record {position - 1}")
        previous = hashes[position] = actual
        report.records, report.head = position, actual

    last_signed = 0
    for number, line in enumerate(whole_lines(folder / MARKS), 1):
        mark = parse_line(line) or {}
        try:
            signature = bytes.fromhex(mark.pop("signature"))
            seq, sealed = int(mark["seq"]), str(mark["hash"])
            valid = signed_by(key, signature, canonical(mark)) and mark.get("stream") == stream
        except (ValueError, KeyError, TypeError):
            return report.fail(None, f"checkpoint {number} cannot be read")
        if not valid:
            return report.fail(None, f"checkpoint {number} has a wrong signature")
        if seq > report.records:
            if number > before:
                break  # Faultline is running, and has signed this while we were reading. Its record is newer, too
            return report.fail(report.records + 1,
                               f"records after {report.records} were removed: a signed checkpoint covers {seq}")
        if hashes.get(seq) != sealed:
            return report.fail(seq, f"the chain was rewritten: record {seq} differs from its signed checkpoint")
        last_signed = max(last_signed, seq)
        report.checkpoints += 1
    report.unsigned = report.records - last_signed
    if report.unsigned > CHECKPOINT_RECORDS:
        return report.fail(last_signed + 1, f"signatures are missing: {report.unsigned} records are unsigned, "
                                            f"and there should never be more than {CHECKPOINT_RECORDS}")
    if known_head and known_head[0]:
        seq, sealed = known_head
        if seq > report.records:
            return report.fail(report.records + 1, f"records after {report.records} were removed: "
                                                   f"the database remembers number {seq}")
        if hashes.get(seq) != sealed:
            return report.fail(seq, f"record {seq} differs from what the database remembers")
    ends = [path.read_bytes()[-1:] for path in (*segments(folder)[-1:], folder / MARKS) if path.exists()]
    if any(end not in (b"", b"\n") for end in ends):
        report.notes.append("The last line is not finished. It was skipped.")
    if report.unsigned:
        newest = "record is" if report.unsigned == 1 else f"{report.unsigned} records are"
        report.notes.append(f"The newest {newest} not signed yet.")
    return report
