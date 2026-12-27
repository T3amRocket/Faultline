"""The commands for the person who runs Faultline: verify, backup, restore and user."""

import contextlib
import io
import unittest
import zipfile
from unittest import mock

from api import security
from common.chain import segments
from faultline import __main__ as command_line
from forensics.check import check_all
from tests.api_case import ApiTest
from tests.unit.test_chain import busy


class Commands(ApiTest):
    async def asyncSetUp(self) -> None:
        await super().asyncSetUp()
        for i in range(3):
            self.alert(title=f"Alert {i}")
        self.saved = self.data.parent / "saved.zip"

    def spoil(self) -> None:
        path = segments(self.data / "evidence" / "proxy")[0]
        path.write_bytes(path.read_bytes().replace(b"Alert 1", b"Alert 9"))

    async def test_verify(self) -> None:
        code, said = await self.command_line("verify")
        self.assertEqual((code, said.count("BROKEN")), (0, 0), said)
        self.assertIn("Everything adds up.", said)
        self.spoil()
        code, said = await self.command_line("verify")
        self.assertEqual(code, 1)
        self.assertIn("first broken record: 2", said)
        self.assertEqual((await self.command_line("verify", str(self.data.parent / "nothing")))[0], 2)

    async def test_verify_also_checks_what_the_screens_show(self) -> None:
        self.app.db.run("UPDATE events SET title = 'All is well' WHERE title = 'Alert 1'")
        code, said = await self.command_line("verify")
        self.assertEqual(code, 1)
        self.assertIn("BROKEN  the database holds a copy of", said)
        self.assertIn("proxy record 2 was changed in the database", said)

    async def test_backup_and_restore(self) -> None:
        operator = await self.as_("operator")
        self.assertEqual((await self.command_line("backup", str(self.saved)))[0], 0)
        self.alert(title="After the backup")
        self.spoil()
        with self.subTest("a file that is still open"), (self.data / "devices.json").open("w"):
            code, said = await self.command_line("restore", str(self.saved))
            self.assertEqual(code, 1)
            self.assertIn("Nothing was changed", said)
        code, said = await self.command_line("restore", str(self.saved))
        self.assertEqual(code, 0, said)
        self.assertEqual((await self.command_line("verify"))[0], 0)
        with self.subTest("the replaced data is still there, and a sealed record says where it ended"):
            old = next(self.data.parent.glob("data-before-restore-*"))
            self.assertIn(b"After the backup", segments(old / "evidence" / "proxy")[0].read_bytes())
            title, _, message = self.audit()[-1]
            self.assertEqual(title, "Backup restored")
            self.assertIn("saved.zip", message)
            self.assertRegex(message, r"proxy 4 \([0-9a-f]{16}\)")
        with self.subTest("nobody is logged in any more"):
            self.assertEqual((await operator.get("/api/v1/me")).status_code, 401)
        with self.subTest("the restore shows in the web app too"):
            self.app._take("api")
            found = (await self.ask("admin", "GET", "/audit?search=restored")).json()
            self.assertEqual([e["title"] for e in found], ["Backup restored"])

    async def test_what_a_backup_holds(self) -> None:
        (self.data / "devices.json.new").write_text("half")
        inside = self.data / "inside.zip"
        code, said = await self.command_line("backup", str(inside))
        self.assertEqual(code, 0)
        self.assertIn("signing keys", said)
        with zipfile.ZipFile(inside) as z:
            names = set(z.namelist())
        self.assertLessEqual({"faultline.db", "keys/proxy.private.pem", "evidence/proxy/events-000000001.jsonl"}, names)
        self.assertEqual([n for n in names if n.endswith((".new", ".zip", ".part", ".log"))], [])
        self.assertEqual((await self.command_line("backup", str(inside)))[0], 1, "it does not replace another backup")

    async def test_a_backup_while_faultline_writes(self) -> None:
        count = 0

        def a_capture_and_more() -> None:
            nonlocal count
            count += 1
            self.capture(b"packets", 0, 1, f"capture-{count:06d}.pcap")
            self.write_more()

        with busy(a_capture_and_more), contextlib.redirect_stdout(io.StringIO()):
            command_line.backup(mock.Mock(file=str(self.saved)))
        with zipfile.ZipFile(self.saved) as z:
            z.extractall(self.data.parent / "copy")
        result = check_all(self.data.parent / "copy")
        self.assertTrue(result["ok"], [c for c in result["chains"] + result["captures"] if c.get("problem") or c.get("state")])
        self.assertTrue(result["captures"], "it holds those that were finished in time")

    async def test_a_backup_that_fails_leaves_no_file_that_looks_complete(self) -> None:
        with mock.patch.object(zipfile.ZipFile, "writestr", side_effect=OSError("the disk is full")), self.assertRaises(OSError):
            command_line.backup(mock.Mock(file=str(self.saved)))
        self.assertFalse(self.saved.exists())

    async def test_restore_refuses_other_files(self) -> None:
        await self.command_line("backup", str(self.saved))
        good = self.saved.read_bytes()
        with zipfile.ZipFile(self.saved, "w") as z:
            z.writestr("faultline.db", "x")
        middle, folder = len(good) // 2, self.data.parent
        files = {"another ZIP file": self.saved.read_bytes(), "half a backup": good[:middle], "a text": b"hello",
                 "a damaged backup": good[:middle] + bytes(100) + good[middle + 100:]}
        for name, content in files.items():
            (folder / name).write_bytes(content)
        for name in (*files, "a file that is not there"):
            with self.subTest(name):
                code, said = await self.command_line("restore", str(folder / name))
                self.assertEqual((code, said.strip()),
                                 (1, "This is not a Faultline backup, or it is damaged. Nothing was changed."))
        self.assertEqual((await self.command_line("verify"))[0], 0, "the data is untouched")

    def test_not_while_faultline_runs(self) -> None:
        for command in (command_line.restore, command_line.user):
            with (mock.patch.object(command_line, "port_taken", return_value="127.0.0.1:1"),
                  contextlib.redirect_stdout(io.StringIO()) as said):
                self.assertEqual(command(mock.Mock()), 1)
            self.assertIn("Stop Faultline first.", said.getvalue())

    async def test_a_new_account_and_a_forgotten_password(self) -> None:
        for title in ("Account created", "Account reset"):
            words = ("--roles", "analyst") if title == "Account created" else ()
            code, said = await self.command_line("user", "nina", *words)
            self.assertEqual(code, 0, said)
            password = said.splitlines()[0].split()[-1]
            self.assertGreaterEqual(len(password), security.MIN_LENGTH)
            self.assertTrue((await (await self.enter("nina", password)).get("/api/v1/me")).json()["user"]["must_change"])
            self.assertIn(title, [t for t, _, _ in self.audit()])
        code, said = await self.command_line("user", "nona")  # a typing mistake must not create an account
        self.assertEqual((code, said.split(". ")[0]), (1, "This account does not exist"))


if __name__ == "__main__":
    unittest.main()
