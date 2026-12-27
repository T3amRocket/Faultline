"""Every way of changing evidence that we could think of must show up."""

import io
import contextlib
import json
import logging
import os
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import Any
from unittest import mock

from common import chain
from common.events import make_event
from common.keys import ensure_keys, private_key, public_key


def half_a_line(file: int) -> None:
    """Stands in for os.fsync on a full disk."""
    os.ftruncate(file, os.fstat(file).st_size - 20)
    raise OSError("no space left")


def lost_disk(file: int) -> None:
    raise OSError("the disk went away")


class FullDisk(io.FileIO):
    """Takes only the first bytes and does not complain."""

    def write(self, data: Any) -> int:
        return super().write(data[:20])


def on_a_full_disk(path: Path, _mode: str, buffering: int) -> FullDisk:
    """Stands in for Path.open."""
    return FullDisk(path, "a")


def busy(work: Callable[[], None]) -> Any:
    """While this is active, `work` runs just before each file is read. Stands in for a Faultline that goes on writing."""
    read = Path.read_bytes

    def read_later(path: Path) -> bytes:
        work()
        return read(path)

    return mock.patch.object(Path, "read_bytes", read_later)


class Evidence(unittest.TestCase):
    def setUp(self) -> None:
        self.data = Path(tempfile.mkdtemp())
        ensure_keys(self.data)
        self.folder = self.data / "chain"
        self.key = private_key(self.data, "proxy")
        self.writer = self.open()
        for i in range(120):
            self.writer.append({"title": f"event {i}", "value": i})

    def open(self) -> chain.ChainWriter:
        return chain.ChainWriter(self.folder, "proxy", self.key)

    def check(self, head: tuple[int, str] | None = None) -> chain.Report:
        return chain.verify(self.folder, "proxy", public_key(self.data, "proxy"), head)

    def lines(self) -> list[bytes]:
        return chain.segments(self.folder)[0].read_bytes().splitlines(keepends=True)

    def store(self, lines: list[bytes]) -> None:
        chain.segments(self.folder)[0].write_bytes(b"".join(lines))

    def rebuilt(self, change: Callable[[dict[str, Any]], None]) -> list[bytes]:
        """What a clever attacker does: change a record, then recalculate every hash after it."""
        previous, out = chain.START, []
        for line in self.lines():
            record = json.loads(line)
            change(record)
            record["prev"] = previous
            record["hash"] = previous = chain.digest(record)
            out.append(chain.canonical(record) + b"\n")
        return out

    def test_untouched(self) -> None:
        report = self.check()
        self.assertTrue(report.ok, report.problem)
        self.assertEqual((report.records, report.checkpoints, report.unsigned), (120, 2, 20))

    def test_changed_record(self) -> None:
        lines = self.lines()
        lines[36] = lines[36].replace(b"event 36", b"event 99")
        self.store(lines)
        self.assertEqual(self.check().first_broken, 37)

    def test_removed_record(self) -> None:
        lines = self.lines()
        del lines[36]
        self.store(lines)
        self.assertEqual(self.check().first_broken, 37)

    def test_swapped_records(self) -> None:
        lines = self.lines()
        lines[10], lines[11] = lines[11], lines[10]
        self.store(lines)
        self.assertEqual(self.check().first_broken, 11)

    def test_unreadable_record(self) -> None:
        lines = self.lines()
        lines[5] = b"{broken\n"
        self.store(lines)
        self.assertEqual(self.check().first_broken, 6)

    def test_rewritten_chain_breaks_the_signature(self) -> None:
        self.store(self.rebuilt(lambda r: r.update(title="nothing happened") if r["seq"] == 37 else None))
        self.assertIn("rewritten", self.check().problem)

    def test_one_record_with_a_new_hash(self) -> None:
        """The hash of record 37 is right again. But record 38 still holds the old one."""
        lines = self.lines()
        record = json.loads(lines[36]) | {"title": "nothing happened"}
        lines[36] = chain.canonical(record | {"hash": chain.digest(record)}) + b"\n"
        self.store(lines)
        self.assertEqual(self.check().problem, "record 38 does not continue from record 37")

    def test_newest_records_rewritten(self) -> None:
        head = (self.writer.seq, self.writer.last_hash)
        self.store(self.rebuilt(lambda r: r.update(title="nothing happened") if r["seq"] == 115 else None))
        self.assertTrue(self.check().ok)  # nobody has signed these yet...
        self.assertEqual(self.check(head).problem, "record 120 differs from what the database remembers")

    def test_a_chain_in_the_place_of_another(self) -> None:
        report = chain.verify(self.folder, "hmi", public_key(self.data, "proxy"))
        self.assertEqual(report.problem, "record 1 belongs to another chain")

    def test_a_damaged_signature(self) -> None:
        marks = self.folder / "checkpoints.jsonl"
        good = marks.read_bytes()
        for bad in (b"{broken\n", b"[]\n", good.replace(b'"signature":"', b'"signature":"xy', 1),
                    good.replace(b'"seq"', b'"no"', 1)):
            with self.subTest(bad[:20]):
                marks.write_bytes(bad + good)
                self.assertEqual(self.check().problem, "checkpoint 1 cannot be read")

    def test_removed_signatures_do_not_help(self) -> None:
        self.store(self.rebuilt(lambda r: r.update(title="nothing happened") if r["seq"] == 37 else None))
        (self.folder / "checkpoints.jsonl").unlink()
        self.assertIn("signatures are missing", self.check().problem)

    def test_a_restart_does_not_reset_the_unsigned_count(self) -> None:
        (self.folder / "checkpoints.jsonl").unlink()
        again = self.open()  # 120 unsigned records, so the very next one must be signed
        again.append({"title": "after the restart"})
        self.assertEqual(self.check().checkpoints, 1)

    def test_records_cut_off_after_a_signature(self) -> None:
        self.store(self.lines()[:90])
        self.assertIn("were removed", self.check().problem)

    def test_unsigned_records_cut_off(self) -> None:
        head = (self.writer.seq, self.writer.last_hash)
        self.store(self.lines()[:110])
        self.assertTrue(self.check().ok)  # the files alone cannot show this...
        self.assertFalse(self.check(head).ok)  # ...but the database remembers

    def test_signature_of_another_key(self) -> None:
        self.assertIn("wrong signature", chain.verify(self.folder, "proxy", public_key(self.data, "api")).problem)

    def test_crash_in_the_middle_of_a_line(self) -> None:
        path = chain.segments(self.folder)[0]
        with path.open("ab") as f:
            f.write(b'{"half a rec')
        self.assertTrue(self.check().ok)  # it is only being written, as far as anyone can tell
        again = self.open()
        self.assertTrue(again.recovered)
        again.append({"title": "after the crash"})
        self.assertEqual(self.check().records, 121)
        self.assertEqual(next(self.folder.glob("torn-*")).read_bytes(), b'{"half a rec')  # kept, not hidden

    def test_a_damaged_last_line_does_not_stop_the_start(self) -> None:
        for path in (chain.segments(self.folder)[0], self.folder / "checkpoints.jsonl"):
            with path.open("ab") as f:
                f.write(b"this line was damaged\n")
        again = self.open()
        self.assertEqual((again.seq, again.last_hash), (120, self.writer.last_hash))
        self.assertEqual(again.append({"title": "next"})["seq"], 121)
        self.assertFalse(self.check().ok, "but the check reports it")

    def test_crash_in_the_middle_of_a_signature(self) -> None:
        marks = self.folder / "checkpoints.jsonl"
        with marks.open("ab") as f:
            f.write(b'{"hash":"12')
        report = self.check()
        self.assertTrue(report.ok, "a power cut is not tampering")
        self.assertIn("The last line is not finished. It was skipped.", report.notes)
        again = self.open()
        self.assertTrue(again.recovered)
        again.checkpoint()
        self.assertEqual((self.check().ok, self.check().checkpoints), (True, 3))

    def write_more(self) -> None:
        for _ in range(60):  # enough for at least one signature
            self.writer.append({"title": "meanwhile"})

    def check_copy(self) -> str:
        copy = Path(tempfile.mkdtemp())
        for name, content in chain.snapshot(self.folder).items():
            (copy / name).write_bytes(content)
        return chain.verify(copy, "proxy", public_key(self.data, "proxy")).problem

    def test_it_can_be_checked_and_copied_while_faultline_writes(self) -> None:
        """Records and signatures are in two files, read one after the other. That must not look like tampering."""
        with busy(self.write_more):
            self.assertEqual(self.check().problem, "")
            self.assertEqual(self.check_copy(), "")
        self.assertGreater(self.writer.seq, 300)

    def test_a_copy_shows_the_same_tampering(self) -> None:
        self.store(self.lines()[:90])
        self.assertIn("were removed", self.check_copy())

    def test_a_second_text_in_the_same_record(self) -> None:
        """JSON allows a name twice, and Python uses the last one. But a person reads the first one first."""
        lines = self.lines()
        lines[36] = lines[36].replace(b"{", b'{"title":"nothing happened",', 1)
        self.assertEqual(json.loads(lines[36])["title"], "event 36")
        self.store(lines)
        self.assertEqual(self.check().first_broken, 37)

    def test_a_failed_write_leaves_nothing_behind(self) -> None:
        faults: dict[str, contextlib.AbstractContextManager[Any]] = {
            "half a line": mock.patch.object(os, "fsync", half_a_line),
            "the disk is gone": mock.patch.object(os, "fsync", lost_disk),
            "no error, but not everything was written": mock.patch.object(Path, "open", on_a_full_disk)}
        for number, (name, fault) in enumerate(faults.items(), 121):
            with self.subTest(name):
                with fault, self.assertRaises(OSError):
                    self.writer.append({"title": f"event {number}"})
                self.writer.append({"title": f"event {number}"})
                self.assertEqual((self.check().ok, self.check().records), (True, number))

    def test_what_has_no_exact_spelling_is_refused(self) -> None:
        for body in ({"level": 50.1}, {"levels": [{"a": 0.5}]}, {"values": {1024: 1600}}):
            with self.subTest(body), self.assertRaises(TypeError):
                self.writer.append(body)
        self.assertTrue(self.check().ok)

    def test_new_file_after_many_records(self) -> None:
        old, chain.SEGMENT_RECORDS = chain.SEGMENT_RECORDS, 100
        try:
            self.writer.append({"title": "x"})
        finally:
            chain.SEGMENT_RECORDS = old
        self.assertEqual(len(chain.segments(self.folder)), 2)
        self.assertEqual(self.check().records, 121)
        self.assertEqual(self.open().seq, 121)

    def test_events_wait_while_the_disk_cannot_be_written(self) -> None:
        log = logging.getLogger("test_chain")
        log.disabled = True  # it reports the fault, which is right but noisy here
        journal = chain.Journal(self.writer, log)
        self.assertEqual(journal.add({"title": "before"}), 121)
        with mock.patch.object(os, "fsync", half_a_line), mock.patch.object(chain, "WAITING", 3):
            numbers = [journal.add({"title": f"during {i}"}) for i in range(4)]
            journal.tick()
            self.assertEqual((numbers[:3], self.check().records), ([122, 123, 124], 121))
        self.assertEqual(journal.add({"title": "after"}), 125)
        titles = [r["title"] for _, r in chain.read_records(self.folder) if r]
        self.assertEqual(titles[120:], ["before", "during 0", "during 1", "during 2", "after", "Evidence was written late"])
        self.assertIn("1 were lost", json.loads(self.lines()[-1])["message"])
        self.assertTrue(self.check().ok)


class Repeats(unittest.TestCase):
    def test_a_flood_of_refusals_leaves_two_records(self) -> None:
        data = Path(tempfile.mkdtemp())
        ensure_keys(data)
        journal = chain.Journal(chain.ChainWriter(data / "x", "api", private_key(data, "api")), logging.getLogger("x"))
        event = make_event(type="action", layer="person", severity="info", action="logged", user="olga", title="Not allowed",
                           message="olga tried something.")
        for _ in range(500):
            journal.add_once("olga", event)
        journal.add_once("emil", event)
        journal.tick()
        self.assertEqual(journal.chain.seq, 2, "the first of each is written at once, the rest is only counted")
        journal.close()
        records = [r for _, r in chain.read_records(data / "x")]
        self.assertEqual([r and r["message"] for r in records[2:]],
                         ["olga tried something. The same happened 499 more times within a minute."])


if __name__ == "__main__":
    unittest.main()
