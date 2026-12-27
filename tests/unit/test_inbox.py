"""How the API follows the evidence files, also when somebody deletes from them."""

import random
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from api.inbox import Tail
from common.chain import START, ChainWriter, segments
from common.events import make_event


class Following(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory())) / "proxy"
        self.enterContext(mock.patch("common.chain.SEGMENT_RECORDS", 5))  # many small files
        self.writer = self.open()
        self.tail = Tail(self.folder, 0, START)

    def open(self) -> ChainWriter:
        return ChainWriter(self.folder, "proxy", Ed25519PrivateKey.generate())

    def write(self, count: int, title: str = "x") -> None:
        for _ in range(count):
            self.writer.append(make_event(type="alert", layer="rules", severity="info", action="logged", title=title,
                                          message="x"))

    def read(self, limit: int = 500) -> tuple[list[int], list[str]]:
        """The numbers of the records that arrived, and the problems."""
        found = list(self.tail.read(limit))
        return [r["seq"] for r, _ in found if r], [p for _, p in found if p]

    def test_every_record_arrives_once(self) -> None:
        chance = random.Random(1)
        seen: list[int] = []
        for _ in range(200):
            self.write(chance.randrange(8))
            numbers, problems = self.read(chance.choice((1, 3, 500)))
            self.assertEqual(problems, [])
            seen += numbers
            if chance.random() < 0.2:  # the API starts again
                self.tail = Tail(self.folder, self.tail.seq, self.tail.hash)
        seen += self.read()[0]
        self.assertEqual(seen, list(range(1, self.writer.seq + 1)))
        self.assertGreater(len(segments(self.folder)), 50)

    def test_a_line_that_is_being_written(self) -> None:
        self.write(2)
        path = segments(self.folder)[0]
        whole = path.read_bytes()
        path.write_bytes(whole[:-10])
        self.assertEqual(self.read(), ([1], []))
        path.write_bytes(whole)
        self.assertEqual(self.read(), ([2], []))

    def test_whatever_is_deleted_new_records_still_arrive(self) -> None:
        """Each case raises an alarm, and nobody can use it to make the screens blind."""
        def cut(path: Path, lines: int) -> None:
            path.write_bytes(b"".join(path.read_bytes().splitlines(keepends=True)[:lines]))

        def first_and_newest(files: list[Path]) -> None:
            files[0].unlink()
            cut(files[-1], 1)

        def everything(files: list[Path]) -> None:
            for path in files:
                path.unlink()

        cases = {"the newest record": lambda files: cut(files[-1], 1),
                 "the newest file": lambda files: files[-1].unlink(),
                 "the first file and the newest record": first_and_newest,
                 "everything": everything}
        for name, delete in cases.items():
            for restarted in (False, True):
                with self.subTest(name, api_restarted=restarted):
                    for path in self.folder.glob("*"):
                        path.unlink()
                    self.writer, self.tail = self.open(), Tail(self.folder, 0, START)
                    self.write(12)
                    self.assertEqual(self.read()[1], [])
                    delete(segments(self.folder))
                    if restarted:
                        self.tail = Tail(self.folder, self.tail.seq, self.tail.hash)
                    self.assertEqual(self.read()[1][:1], ["records before 13 were removed"])
                    self.writer = self.open()
                    self.write(7, "new")
                    self.assertEqual(self.read()[0][-7:], list(range(self.writer.seq - 6, self.writer.seq + 1)))

    def test_a_gap(self) -> None:
        self.write(3)
        self.read()
        line = segments(self.folder)[0].read_bytes().splitlines(keepends=True)[-1]
        (self.folder / "events-000000900.jsonl").write_bytes(line.replace(b'"seq":3', b'"seq":900'))
        numbers, problems = self.read()
        self.assertEqual(numbers, [900])
        self.assertEqual(problems[0], "records 4 to 899 are missing")
        self.writer = self.open()
        self.write(2)
        self.assertEqual(self.read()[0], [901, 902])

    def test_files_with_other_names_do_not_matter(self) -> None:
        for name in ("events-notes.jsonl", "events-1.jsonl", "events-000000001.jsonl.bak"):
            (self.folder / name).write_text("x")
        self.write(7)
        self.assertEqual(self.read(), ([1, 2, 3, 4, 5, 6, 7], []))

    def test_half_a_line_cannot_hold_up_the_rest(self) -> None:
        self.write(5)
        self.read()
        with segments(self.folder)[0].open("ab") as f:
            f.write(b"half a line")
        self.assertEqual(self.read(), ([], []), "it could be a record that is being written")
        self.write(2)
        numbers, problems = self.read()
        self.assertEqual((numbers[-1], problems[0]), (7, "record 6 cannot be read"))


if __name__ == "__main__":
    unittest.main()
