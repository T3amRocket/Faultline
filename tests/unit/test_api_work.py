"""The API: incidents, two-person approvals, evidence and notifications."""

import asyncio
import contextlib
import hashlib
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import unittest
import zipfile
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from unittest import mock

import httpx

from api.links import Unreachable
from api.notify import plain_text, syslog_line
from common import passes
from common.chain import ChainWriter, canonical, digest, segments
from common.events import make_event
from common.keys import ensure_keys, private_key, public_key
from faultline.proxy.capture import HEADER
from forensics import verify_package
from tests.api_case import POLICY, ApiTest, Tab
from tests.unit.test_chain import busy


class Incidents(ApiTest):
    async def say(self, role: str, text: str) -> int:
        return (await self.ask(role, "POST", "/incidents/1/messages", {"text": text})).status_code

    async def test_from_alert_to_closed(self) -> None:
        self.alert()
        self.assertEqual(await self.say("operator", "/ack"), 200)
        self.assertEqual(await self.say("analyst", "/ack"), 409)
        self.assertEqual(await self.say("operator", "/note hello"), 403)
        self.assertEqual(await self.say("engineer", "/ack"), 403)
        self.assertEqual(await self.say("analyst", "/assign nobody"), 422)
        self.assertEqual(await self.say("analyst", "/assign operator"), 200)
        self.assertEqual(await self.say("analyst", "Checked the gauge."), 200)
        self.assertEqual(await self.say("analyst", "/close"), 422)
        self.assertEqual(await self.say("analyst", "/close test We tried it"), 200)
        self.assertEqual(await self.say("analyst", "/assign me"), 409)
        self.assertEqual(await self.say("analyst", "/note Afterwards"), 200)
        detail = (await self.ask("analyst", "GET", "/incidents/1")).json()
        self.assertEqual([e["title"] for e in detail["timeline"]],
                         ["Dangerous command", "Acknowledged", "Assigned", "Note", "Closed", "Note"])
        self.assertEqual((detail["incident"]["status"], detail["incident"]["verdict"], detail["incident"]["root_cause"],
                          detail["incident"]["assignee_username"]), ("closed", "test", "We tried it", "operator"))

    async def test_words_that_cannot_be_understood(self) -> None:
        self.alert()
        for text in ("/delete", "/note", "/close real", "/close maybe The sensor", "/assign @nobody"):
            self.assertEqual(await self.say("analyst", text), 422, text)
        self.assertEqual([await self.say("analyst", "/escalate") for _ in range(2)], [200, 409], "once is enough")
        self.assertEqual([title for title, user, _ in self.audit() if user == "analyst"], ["Logged in", "Escalated"])

    async def test_unread_counts_are_personal(self) -> None:
        self.alert()
        self.alert()
        await self.ask("operator", "POST", "/incidents/1/read")
        unread = {r: (await self.ask(r, "GET", "/incidents")).json()["incidents"][0]["unread"] for r in ("operator", "analyst")}
        self.assertEqual(unread, {"operator": 0, "analyst": 2})

    async def test_search_and_filters(self) -> None:
        self.alert(after=-900, title="Network scan", severity="warning", rule="R-08", message="100% of_registers")
        self.alert()
        for query, expected in {"": 2, "search=scan": 1, "search=nothing": 0, "search=0%25 of": 1, "search=of_reg": 1,
                                "search=%25%25": 0, "severity=critical": 1, "status=closed": 0, "mine=true": 0,
                                "search=%27%3B DROP TABLE users": 0, "search=2": 1}.items():
            found = (await self.ask("analyst", "GET", f"/incidents?{query}")).json()["incidents"]
            self.assertEqual(len(found), expected, query)

    async def test_another_dangerous_command_is_another_entry(self) -> None:
        for value in (1600, 1600, 1700):
            self.alert(request={"function": 6, "address": 1024, "values": [value]})
        timeline = (await self.ask("analyst", "GET", "/incidents/1")).json()["timeline"]
        self.assertEqual([(e["request"]["values"], e["repeat"]) for e in timeline], [([1600], 2), ([1700], 1)])

    async def test_a_capture_belongs_to_every_incident_it_covers(self) -> None:
        now = round(time.time() * 1000)
        self.alert()
        await self.say("analyst", "/close test First one")
        self.alert()
        self.capture(b"packets", now - 30_000, now + 30_000)
        self.capture(b"much later", now + 900_000, now + 960_000, "capture-000002.pcap")
        for number in (1, 2):
            found = (await self.ask("analyst", "GET", f"/incidents/{number}/evidence")).json()["captures"]
            self.assertEqual([(c["file"], c["state"]) for c in found], [("capture-000001.pcap", "intact")], number)

    async def test_a_capture_can_be_taken_away(self) -> None:
        self.alert()
        self.capture(b"packets", 0, 2**50)
        reply = await self.ask("analyst", "GET", "/incidents/1/captures/capture-000001.pcap")
        self.assertEqual((reply.status_code, reply.content), (200, b"packets"))
        self.assertEqual(self.audit()[-1], ("Evidence exported", "analyst", "analyst exported capture-000001.pcap."))
        replay = await self.ask("analyst", "GET", "/incidents/1/replay?file=capture-000001.pcap")
        self.assertEqual(replay.status_code, 422, "this one holds no real packets")
        (self.app.evidence / "captures" / "capture-000001.pcap").unlink()
        for path in ("captures/capture-000001.pcap", "replay?file=capture-000001.pcap"):
            self.assertEqual((await self.ask("analyst", "GET", f"/incidents/1/{path}")).status_code, 410, path)

    async def test_a_replay_is_compared_with_what_was_sealed_before_its_capture(self) -> None:
        now = round(time.time() * 1000)
        self.alert(after=-60, rule="R-04")  # before this capture began
        self.alert(rule="R-03")
        self.capture(HEADER, now - 30_000, now + 30_000)
        self.alert(rule="R-02")             # at the same time, but sealed later. So it belongs to the next capture
        answer = (await self.ask("analyst", "GET", "/incidents/1/replay?file=capture-000001.pcap")).json()
        self.assertEqual((answer["expected"], answer["again"]), (["R-03"], []), "no packets, so no alarm")

    async def test_the_export_for_a_siem(self) -> None:
        self.alert(after=-3 * 86_400, title="Three days ago")
        self.alert(title="Today")
        await self.as_("operator")
        for days, titles in ((1, ["Today"]), (7, ["Three days ago", "Today"])):
            reply = await self.ask("analyst", "GET", f"/events.jsonl?days={days}")
            found = [json.loads(line) for line in reply.text.splitlines()]
            self.assertEqual([r["title"] for r in found if r["stream"] == "proxy"], titles)
            self.assertIn("Logged in", [r["title"] for r in found if r["stream"] == "api"])

    async def test_days_begin_at_local_midnight(self) -> None:
        midnight = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
        ago = (datetime.now() - midnight).total_seconds()
        self.alert(after=-ago - 1)
        self.alert(after=-ago)
        days = (await self.ask("analyst", "GET", "/analytics?days=2")).json()["days"]
        self.assertEqual([(d["day"], d["blocked"]) for d in days],
                         [(str((midnight - timedelta(1)).date()), 1), (str(midnight.date()), 1)])
        today = (await self.ask("analyst", "GET", "/analytics?days=1")).json()
        self.assertEqual((today["days"][0]["blocked"], today["rules"][0]["count"]), (1, 1))

    async def test_the_audit_search_finds_what_people_can_read(self) -> None:
        await self.as_("operator")
        for text, found in {"operator logged": True, "hash": False, "kind": False, "%": False}.items():
            rows = (await self.ask("admin", "GET", f"/audit?search={text.replace('%', '%25')}")).json()
            self.assertEqual(bool(rows), found, text)

    async def test_live_events_tell_no_details(self) -> None:
        # Not everyone may read the audit log, but everyone has a live connection.
        operator = await self.as_("operator")
        tab = Tab(self.web, "/api/v1/live", dict(operator.cookies), self.origin)
        self.assertEqual((await tab.messages())[0], "websocket.accept")
        await self.ask("admin", "POST", "/users", {"username": "mia", "name": "Mia", "roles": ["analyst"]})
        events = [m for m in await tab.messages() if isinstance(m, dict) and m["kind"] == "event"]
        self.assertEqual({m["what"] for m in events}, {"login", "account"})
        self.assertNotIn("mia", json.dumps(events))
        await tab.close()

    async def test_a_tab_that_cannot_keep_up_is_closed(self) -> None:
        operator = await self.as_("operator")
        slow = Tab(self.web, "/api/v1/live", dict(operator.cookies), self.origin)
        self.assertEqual((await slow.messages())[0], "websocket.accept")
        for i in range(300):  # faster than anybody could take them
            self.app.hub.send("event", number=i)
        self.assertEqual(await slow.messages(), ["websocket.close"])  # the web app then connects again
        self.assertEqual(self.app.hub.tabs, set())
        await slow.close()

    async def test_custody_does_not_count_as_news(self) -> None:
        self.alert()
        self.assertEqual((await self.ask("analyst", "GET", "/incidents/1/report.pdf")).status_code, 200)
        detail = (await self.ask("analyst", "GET", "/incidents/1")).json()
        self.assertEqual(detail["incident"]["entries"], 1)
        custody = (await self.ask("analyst", "GET", "/incidents/1/evidence")).json()["custody"]
        self.assertEqual([c["text"] for c in custody], ["analyst exported the report."])

    async def test_no_file_outside_the_captures_can_be_read(self) -> None:
        self.alert()
        self.alert(type="capture", severity="info", action="logged", layer="system", rule="",
                   data={"file": "../../faultline.db", "sha256": "0" * 64, "from_ms": 0, "to_ms": 2**50, "packets": 0,
                         "size": 0})
        for name in ("..%2F..%2Ffaultline.db", "%2e%2e/faultline.db", "faultline.db", "C:%5Cwindows%5Cwin.ini"):
            reply = await self.ask("analyst", "GET", f"/incidents/1/captures/{name}")
            self.assertIn(reply.status_code, (404, 410), name)

    async def test_changed_evidence_raises_an_alarm(self) -> None:
        self.alert()
        self.chain.append(make_event(layer="system", severity="info", action="logged", title="original", message="m"))
        path = next((self.app.evidence / "proxy").glob("events-*"))
        path.write_bytes(path.read_bytes().replace(b"original", b"modified"))
        self.app._take("proxy")
        self.assertIn("Evidence was changed", [r["title"] for r in self.app.db.all("SELECT title FROM events")])
        self.assertFalse((await self.ask("analyst", "GET", "/health")).json()["ok"])

    async def test_a_report_about_a_very_long_incident(self) -> None:
        for value in range(250):
            self.alert(request={"function": 6, "address": 1024, "values": [value]})
        reply = await self.ask("analyst", "GET", "/incidents/1/report.pdf")
        self.assertTrue(reply.content.startswith(b"%PDF"))

    async def test_a_note_as_long_as_a_page(self) -> None:
        self.alert()
        await self.say("analyst", "/note " + "a line\n" * 250)
        self.assertTrue((await self.ask("analyst", "GET", "/incidents/1/report.pdf")).content.startswith(b"%PDF"))

    async def test_a_record_of_another_chain_is_refused(self) -> None:
        """Someone adds a record to the proxy's file that claims to come from the operator screen."""
        self.alert()
        path = segments(self.app.evidence / "proxy")[0]
        last = json.loads(path.read_bytes().splitlines()[-1])
        record = {k: v for k, v in last.items() if k != "hash"} | {"stream": "hmi", "seq": 2, "prev": last["hash"]}
        with path.open("ab") as f:
            f.write(canonical(record | {"hash": digest(record)}) + b"\n")
        self.app._take("proxy")
        self.assertIn("record 2 belongs elsewhere", self.audit()[-1][2])

    async def test_alerts_still_count_after_the_evidence_was_deleted(self) -> None:
        self.alert(title="The old one")
        self.alert(title="Another old one")
        await self.say("analyst", "/close test A drill")
        shutil.rmtree(self.app.evidence / "proxy")
        del self.chain  # the proxy starts again, and so do its numbers
        for restarted in (False, True):
            if restarted:  # the API too
                self.app.inbox = type(self.app.inbox)(self.app.db, self.app.evidence)
            self.alert(title="A new one")
        self.assertEqual([t for t, _, _ in self.audit()].count("Evidence was changed"), 1)
        titles = [[e["title"] for e in (await self.ask("analyst", "GET", f"/incidents/{n}")).json()["timeline"]] for n in (1, 2)]
        self.assertEqual(titles[0][:2], ["The old one", "Another old one"], "our copy of the old records is still there")
        self.assertEqual(sorted(titles[1]), ["A new one", "A new one", "Evidence was changed"])
        result = (await self.ask("analyst", "GET", "/forensics/check")).json()
        self.assertIn("is not in the evidence files any more", result["copy"]["problem"])

    async def test_records_cut_from_the_end(self) -> None:
        for i in range(4):
            self.alert(title=f"Alert {i}")
        path = segments(self.app.evidence / "proxy")[0]
        path.write_bytes(b"".join(path.read_bytes().splitlines(keepends=True)[:2]))
        self.app._take("proxy")
        self.app._take("proxy")
        self.assertIn("records before 5 were removed", self.audit()[-1][2])
        count = self.app.db.value("SELECT count(*) FROM events WHERE stream = 'proxy'")
        self.assertEqual((count, (await self.ask("analyst", "GET", "/forensics/check")).json()["ok"]), (4, False))


class Copies(ApiTest):
    """What people see is a copy in the database. The sealed files decide."""

    async def result(self) -> dict[str, Any]:
        return dict((await self.ask("analyst", "GET", "/forensics/check")).json())

    async def test_a_changed_copy_is_found(self) -> None:
        self.alert(message="The gateway sent a false level.")
        self.assertTrue((await self.result())["ok"])
        for change in ("body = replace(body, 'gateway', 'operator')", "title = 'All is well'", "severity = 'info'",
                       "body = 'nonsense'"):
            with self.subTest(change):
                before = self.app.db.one("SELECT * FROM events WHERE stream = 'proxy' AND seq = 1")
                assert before
                self.app.db.run(f"UPDATE events SET {change} WHERE stream = 'proxy'")
                result = await self.result()
                self.assertFalse(result["ok"])
                self.assertTrue(all(c["ok"] for c in result["chains"]), "the files are fine")
                self.assertIn("proxy record 1 was changed in the database", result["copy"]["problem"])
                self.app.db.run("UPDATE events SET title = ?, severity = ?, body = ? WHERE stream = 'proxy'", before["title"],
                                before["severity"], before["body"])

    async def test_a_capture_that_no_record_names(self) -> None:
        self.capture(b"packets", 0, 1)
        self.assertTrue((await self.result())["ok"])
        (self.app.evidence / "captures" / "capture-000009.pcap").write_bytes(b"made up")
        result = await self.result()
        self.assertEqual([(c["file"], c["state"]) for c in result["captures"]],
                         [("capture-000001.pcap", "intact"), ("capture-000009.pcap", "not in any record")])
        self.assertFalse(result["ok"])


class Packages(ApiTest):
    """The person who gets a package has none of our keys and does not trust us either."""

    async def asyncSetUp(self) -> None:
        await super().asyncSetUp()
        now = round(time.time() * 1000)
        for i in range(3):
            self.alert(message=f"The gateway sent a false reading ({i}).", title=f"False level {i}")
        self.capture(b"packets", now - 1000, now + 1000)

    async def unpack(self) -> Path:
        reply = await self.ask("analyst", "GET", "/incidents/1/package.zip")
        self.assertEqual(reply.status_code, 200)
        folder = self.data / f"package {time.time_ns()}"
        with zipfile.ZipFile(io.BytesIO(reply.content)) as z:
            z.extractall(folder)
        return folder

    def check(self, folder: Path) -> str:
        """Empty if everything adds up, or else the problems that verify.py prints."""
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = verify_package.main(folder)
        broken = [line.removeprefix("BROKEN  ") for line in out.getvalue().splitlines() if line.startswith("BROKEN")]
        self.assertEqual(code, 1 if broken else 0)
        self.assertIn("  api    ", out.getvalue(), "it always shows the fingerprints")
        return "; ".join(broken)

    @staticmethod
    def sign_again(folder: Path, key: Any) -> None:
        """What a forger does at the end: list the changed files, and sign the list with another key."""
        manifest = json.loads((folder / "manifest.json").read_bytes())
        ends = manifest["ends"]
        for stream in ends:
            lines = [line for p in segments(folder / "chains" / stream) for line in p.read_bytes().splitlines()]
            last = json.loads(lines[-1]) if lines else {"seq": 0, "hash": "0" * 64}
            ends[stream] = {"seq": last["seq"], "hash": last["hash"]}
        names = {p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file()} - verify_package.UNLISTED
        manifest["files"] = {n: hashlib.sha256((folder / n).read_bytes()).hexdigest() for n in names}
        text = json.dumps(manifest).encode()
        (folder / "manifest.json").write_bytes(text)
        (folder / "manifest.sig").write_text(key.sign(text).hex())

    async def test_an_untouched_one(self) -> None:
        self.assertEqual(self.check(await self.unpack()), "")

    async def test_one_that_is_made_while_faultline_writes(self) -> None:
        with busy(self.write_more):
            folder = await self.unpack()
        self.assertEqual(self.check(folder), "")

    async def test_files_that_were_changed_removed_or_added(self) -> None:
        def add_records(folder: Path) -> None:
            path = segments(folder / "chains" / "proxy")[0]
            last = json.loads(path.read_bytes().splitlines()[-1])
            record = {k: v for k, v in last.items() if k != "hash"} | {"seq": last["seq"] + 1, "prev": last["hash"]}
            path.with_name("events-000000099.jsonl").write_bytes(canonical(record | {"hash": digest(record)}) + b"\n")

        cases: dict[str, tuple[Callable[[Path], Any], str]] = {
            "a capture changed": (lambda f: (f / "captures/capture-000001.pcap").write_bytes(b"other"), "was changed"),
            "a capture added": (lambda f: (f / "captures/capture-000009.pcap").write_bytes(b"x"), "does not belong"),
            "records added": (add_records, "does not belong"),
            "a file removed": (lambda f: (f / "report.pdf").unlink(), "is missing")}
        for name, (change, expected) in cases.items():
            with self.subTest(name):
                folder = await self.unpack()
                change(folder)
                self.assertIn(expected, self.check(folder))

    async def test_every_check_of_a_chain(self) -> None:
        """The forger can sign the package, but has not got the proxy's key. So everything is right except the chain."""
        Lines = list[bytes]

        def twice(lines: Lines) -> Lines:
            return [lines[0].replace(b"{", b'{"title":"All is well",', 1), *lines[1:]]

        def new_hashes(lines: Lines) -> Lines:
            done, previous = [], "0" * 64
            for line in lines:
                record = {k: v for k, v in json.loads(line).items() if k != "hash"} | {"prev": previous, "message": "Fine."}
                previous = digest(record)
                done.append(canonical(record | {"hash": previous}) + b"\n")
            return done

        def other_signature(lines: Lines) -> Lines:
            return [line.replace(b'"signature":"', b'"signature":"00') for line in lines]

        self.chain.checkpoint()
        cases: dict[str, tuple[str, Callable[[Lines], Lines], str]] = {
            "a name that appears twice": ("events", twice, "record 1 is not written the way Faultline writes"),
            "a word changed": ("events", lambda x: [x[0].replace(b"False", b"True"), *x[1:]], "record 1 was changed"),
            "a record removed": ("events", lambda x: x[:1] + x[2:], "record 2 does not continue the chain"),
            "the end cut off": ("events", lambda x: x[:-1], "record 4 differs from its signed checkpoint"),
            "every hash calculated again": ("events", new_hashes, "record 4 differs from its signed checkpoint"),
            "something else than a record": ("events", lambda x: [b"[]\n", *x[1:]], "chain proxy: "),
            "a false signature": ("checkpoints", other_signature, "the signature for record 4 is wrong")}
        for name, (which, change, expected) in cases.items():
            with self.subTest(name):
                folder = await self.unpack()
                path = next((folder / "chains" / "proxy").glob(f"{which}*"))
                path.write_bytes(b"".join(change(path.read_bytes().splitlines(keepends=True))))
                self.sign_again(folder, private_key(self.data, "api"))
                self.assertIn(expected, self.check(folder))
        with self.subTest("no signatures at all"):
            self.write_more()
            folder = await self.unpack()
            (folder / "chains" / "proxy" / "checkpoints.jsonl").unlink()
            self.sign_again(folder, private_key(self.data, "api"))
            self.assertIn("signatures are missing", self.check(folder))

    async def test_a_manifest_that_is_wrong(self) -> None:
        folder, api = await self.unpack(), private_key(self.data, "api")
        original = (folder / "manifest.json").read_text(encoding="utf-8")
        shorter = original.replace('"seq": 4', '"seq": 3')
        for text, key, expected in ((original, private_key(self.data, "hmi"), "manifest.json has a wrong signature"),
                                    (shorter, api, "it ends at record 4, but the signed manifest says 3")):
            (folder / "manifest.json").write_text(text, encoding="utf-8", newline="")
            (folder / "manifest.sig").write_text(key.sign(text.encode()).hex())
            self.assertIn(expected, self.check(folder))

    async def test_nonsense_never_looks_fine(self) -> None:
        def remove(path: Path) -> None:
            path.unlink()

        changes: dict[str, Callable[[Path], object]] = {
            "manifest.sig": remove, "keys/hmi.public.pem": remove, "incident.json": remove,
            "manifest.json": lambda p: p.write_bytes(b"[]")}
        for name, change in changes.items():
            folder = await self.unpack()
            change(folder / name)
            with self.subTest(name), contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(verify_package.main(folder), 1)
                self.assertIn("BROKEN  this is not a complete package", out.getvalue())

    async def test_without_the_library_it_says_so(self) -> None:
        plain_python = [sys.executable, "-I", "-S", "verify.py"]
        said = await asyncio.to_thread(subprocess.run, plain_python, cwd=await self.unpack(), capture_output=True, text=True)
        self.assertEqual((said.returncode, said.stdout), (1, ""))
        self.assertIn("Nothing was checked. Install the library first", said.stderr)

    async def test_a_forger_with_other_keys_is_only_caught_by_the_fingerprints(self) -> None:
        """This is the limit of any signature, so the output has to say it, and must not repeat ours."""
        folder, fake = await self.unpack(), self.data / "fake"
        ensure_keys(fake)
        for stream in ("proxy", "hmi", "api"):
            old = [json.loads(line) for p in segments(folder / "chains" / stream) for line in p.read_bytes().splitlines()]
            shutil.rmtree(folder / "chains" / stream, ignore_errors=True)
            chain = ChainWriter(folder / "chains" / stream, stream, private_key(fake, stream))
            for r in old:
                chain.append({k: v for k, v in r.items() if k not in ("stream", "seq", "prev", "hash")}
                             | {"message": r["message"].replace("gateway", "operator")})
            chain.checkpoint()
            shutil.copy(fake / "keys" / f"{stream}.public.pem", folder / "keys")
        self.sign_again(folder, private_key(fake, "api"))
        self.assertIn("is not what the chain says", self.check(folder), "incident.json still has the original")
        incident = json.loads((folder / "incident.json").read_bytes())
        new = {r["title"]: r for r in map(json.loads, segments(folder / "chains" / "proxy")[0].read_bytes().splitlines())}
        incident["timeline"] = [new[e["title"]] | {"repeat": 1, "last_ms": e["last_ms"]} for e in incident["timeline"]]
        (folder / "incident.json").write_text(json.dumps(incident), encoding="utf-8")
        self.sign_again(folder, private_key(fake, "api"))
        self.assertEqual(self.check(folder), "", "now it adds up...")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            verify_package.main(folder)
        ours = [c["key"] for c in (await self.ask("analyst", "GET", "/forensics/check")).json()["chains"]]
        self.assertFalse(any(key in out.getvalue() for key in ours), "...but the fingerprints are not ours")

    async def test_what_was_already_wrong_when_it_was_made(self) -> None:
        path = self.app.evidence / "captures" / "capture-000001.pcap"
        with self.subTest("a capture was replaced"):
            path.write_bytes(b"other packets")
            found = self.check(await self.unpack())
            self.assertIn("is not the file that was sealed", found)
            self.assertIn("own check already failed", found)
        with self.subTest("a capture was deleted"):
            path.unlink()
            self.assertIn("was already missing when this package was made", self.check(await self.unpack()))
            path.write_bytes(b"packets")
        with self.subTest("the database was changed"):
            self.app.db.run("UPDATE events SET body = replace(body, 'gateway', 'operator') WHERE stream = 'proxy'")
            self.assertIn("is not what the chain says", self.check(await self.unpack()))
            self.app.db.run("UPDATE events SET body = replace(body, 'operator sent', 'gateway sent') WHERE stream = 'proxy'")
            self.assertEqual(self.check(await self.unpack()), "")
        with self.subTest("the newest records were cut off"):
            chain = segments(self.app.evidence / "proxy")[0]
            chain.write_bytes(b"".join(chain.read_bytes().splitlines(keepends=True)[:-1]))
            self.assertIn("own check already failed", self.check(await self.unpack()))

    async def test_it_does_not_need_the_report(self) -> None:
        with mock.patch("api.routes.forensics.build_report", side_effect=RuntimeError("no")):
            self.app.log.disabled = True
            folder = await self.unpack()
        self.assertEqual((self.check(folder), (folder / "report.pdf").exists()), ("", False))


class FourEyes(ApiTest):
    async def test_policy_needs_two_people(self) -> None:
        text = POLICY.replace("pressure_sp: [0, 20]", "pressure_sp: [0, 13]")
        # Even someone with both roles cannot do it alone.
        account = {"username": "zoe", "name": "Zoe", "roles": ["engineer", "admin"]}
        both = (await self.ask("admin", "POST", "/users", account)).json()
        self.app.db.run("UPDATE users SET must_change = 0 WHERE username = 'zoe'")
        zoe = await self.enter("zoe", both["password"])
        body = {"text": text, "comment": "Lower limit"}
        self.assertEqual((await zoe.post("/api/v1/policy", json=body)).json()["number"], 2)
        seen = {"compared_with": 1}
        self.assertEqual((await zoe.post("/api/v1/policy/2/approve", json=seen)).status_code, 403)
        self.assertNotIn("PUT", [c[0] for c in self.app.proxy.calls])  # type: ignore[attr-defined]
        self.assertEqual((await self.ask("admin", "POST", "/policy/2/approve", seen)).status_code, 200)
        self.assertEqual((await self.ask("admin", "POST", "/policy/2/approve", seen)).status_code, 409)
        shown = (await self.ask("operator", "GET", "/policy")).json()
        self.assertEqual((shown["active"]["number"], shown["active"]["proposed_by"], shown["active"]["decided_by"]),
                         (2, "zoe", "admin"))

    async def test_a_policy_the_proxy_refuses_stays_inactive(self) -> None:
        await self.ask("engineer", "POST", "/policy", {"text": POLICY + "\n# new", "comment": "Only a comment"})
        self.app.proxy.answers["/policy"] = (409, {"message": "Not during an incident."})  # type: ignore[attr-defined]
        reply = await self.ask("admin", "POST", "/policy/2/approve", {"compared_with": 1})
        self.assertEqual((reply.status_code, reply.json()["message"]), (409, "Not during an incident."))
        self.assertEqual((await self.ask("admin", "GET", "/policy")).json()["active"]["number"], 1)

    async def test_people_approve_what_they_saw(self) -> None:
        """Two proposals. After the first is active, the second means something else than its page still shows."""
        for limit in (13, 12):
            text = POLICY.replace("pressure_sp: [0, 20]", f"pressure_sp: [0, {limit}]")
            await self.ask("engineer", "POST", "/policy", {"text": text, "comment": "Lower limit"})
        self.assertEqual((await self.ask("admin", "POST", "/policy/2/approve", {"compared_with": 1})).status_code, 200)
        for body in ({"compared_with": 1}, {}):
            self.assertEqual((await self.ask("admin", "POST", "/policy/3/approve", body)).status_code, 409)
        self.assertEqual((await self.ask("admin", "POST", "/policy/3/approve", {"compared_with": 2})).status_code, 200)

    async def test_only_one_decision_counts(self) -> None:
        """Several people press at the same moment, while the proxy takes a little time to answer."""
        await self.ask("engineer", "POST", "/policy", {"text": POLICY + "\n# new", "comment": "Only a comment"})
        await self.ask("operator", "POST", "/overrides", {"seq": self.alert(), "reason": "Pressure test"})
        await self.as_("admin")
        call = self.app.proxy.call

        async def slow_call(*args: Any, **more: Any) -> tuple[int, Any]:
            await asyncio.sleep(0.05)
            return await call(*args, **more)

        self.app.proxy.call = slow_call  # type: ignore[method-assign]
        for role, path, order in (("engineer", "/overrides/1", "/override"), ("admin", "/policy/2", "/policy")):
            with self.subTest(path):
                body = {"compared_with": 1} if role == "admin" else None
                tries = [self.ask(role, "POST", f"{path}/{word}", body) for word in ("approve", "reject", "approve", "approve")]
                codes = [r.status_code for r in await asyncio.gather(*tries)]
                self.assertEqual(codes, [200, 409, 409, 409])
                calls = self.app.proxy.calls  # type: ignore[attr-defined]
                self.assertEqual(sum(c[0] != "GET" and c[1] == order for c in calls), 1)

    async def test_a_policy_nobody_approved_raises_an_alarm(self) -> None:
        right = self.app._active_policy()["sha256"][:12]  # type: ignore[index]
        for digest_, records in (("0" * 12, 1), (right, 1), ("0" * 12, 2)):
            for _ in range(10):
                self.app._compare_policy(digest_)
            self.assertEqual([t for t, _, _ in self.audit()].count("Faultline uses another policy"), records)

    async def test_versions_that_make_no_sense(self) -> None:
        same = {"text": POLICY.replace("\n", "\r\n"), "comment": "Nothing new"}
        self.assertEqual((await self.ask("engineer", "POST", "/policy", same)).status_code, 409)
        self.assertEqual((await self.ask("engineer", "GET", "/policy/9")).status_code, 404)
        self.assertEqual((await self.ask("admin", "POST", "/policy/9/approve", {"compared_with": 1})).status_code, 409)

    async def test_the_first_start_waits_for_faultline(self) -> None:
        self.app.db.run("DELETE FROM policies")
        self.assertEqual((await self.ask("operator", "GET", "/policy")).status_code, 503)
        answer = await self.app.proxy.call("GET", "/policy")
        with (mock.patch.object(self.app.proxy, "call", mock.AsyncMock(side_effect=[SILENT, answer])),
              mock.patch("api.backend.asyncio.sleep", mock.AsyncMock())):
            await self.app.adopt_policy()
        self.assertEqual((await self.ask("operator", "GET", "/policy")).json()["active"]["number"], 1)

    async def test_an_unsafe_policy_cannot_even_be_proposed(self) -> None:
        body = {"text": POLICY.replace("from: 1029", "from: 1030"), "comment": "Harmless clean-up"}
        reply = await self.ask("engineer", "POST", "/policy", body)
        self.assertEqual(reply.status_code, 422)
        self.assertIn("must stay protected", reply.json()["message"])

    async def test_override(self) -> None:
        seq = self.alert()
        ask = {"seq": seq, "reason": "Pressure test"}
        self.assertEqual((await self.ask("operator", "POST", "/overrides", ask)).status_code, 200)
        self.assertEqual((await self.ask("operator", "POST", "/overrides", ask)).status_code, 409, "asked already")
        self.assertEqual((await self.ask("admin", "POST", "/overrides/1/approve")).status_code, 403)
        self.assertEqual((await self.ask("engineer", "POST", "/overrides/1/approve")).status_code, 200)
        sent = next(c for c in self.app.proxy.calls if c[1] == "/override")[2]  # type: ignore[attr-defined]
        self.assertEqual((sent["writes"], sent["user"], sent["approved_by"]), ({"1024": 1600}, "operator", "engineer"))
        self.assertEqual((await self.ask("engineer", "POST", "/overrides/1/approve")).status_code, 409)

    async def test_nobody_approves_their_own_override(self) -> None:
        both = (await self.ask("admin", "POST", "/users", {"username": "zoe", "name": "Zoe", "roles": ["operator", "engineer"]}
                               )).json()
        self.app.db.run("UPDATE users SET must_change = 0 WHERE username = 'zoe'")
        self.people["zoe"] = await self.enter("zoe", both["password"])
        asked = await self.ask("zoe", "POST", "/overrides", {"seq": self.alert(), "reason": "Pressure test"})
        self.assertEqual(asked.status_code, 200)
        self.assertEqual((await self.ask("zoe", "POST", "/overrides/1/approve")).status_code, 403)
        self.assertNotIn("/override", [c[1] for c in self.app.proxy.calls])  # type: ignore[attr-defined]

    async def test_only_blocked_forecasts_can_be_overridden(self) -> None:
        for fields in ({"rule": "R-03"}, {"action": "would_block"}, {"after": -3600}):
            seq = self.alert(**fields)
            reply = await self.ask("operator", "POST", "/overrides", {"seq": seq, "reason": "Let me through"})
            self.assertIn(reply.status_code, (404, 409), fields)


SILENT = Unreachable("The Faultline proxy does not answer.")


class Silence(ApiTest):
    """Faultline, the attack lab or the disk is gone."""

    async def test_what_did_not_happen_is_not_written_down(self) -> None:
        with mock.patch.object(self.app.proxy, "call", mock.AsyncMock(side_effect=SILENT)):
            reply = await self.ask("operator", "POST", "/confirm")
        self.assertEqual((reply.status_code, reply.json()), (503, {"message": str(SILENT)}))
        self.assertEqual(self.audit()[-1][0], "Logged in")

    async def test_the_pages_hear_about_it(self) -> None:
        state = {"plc_answers": True, "learning": False, "policy": "", "fresh": False, "mode": "protect"}
        good = (200, {"state": state, "traffic": [], "traffic_number": 0})
        for answer in (SILENT, (500, {"message": "It crashed."})):
            with mock.patch.object(self.app.proxy, "call", mock.AsyncMock(side_effect=[good, answer])):
                for expected in (True, False):
                    await self.app.poll_live()
                    self.assertEqual((await self.ask("analyst", "GET", "/health")).json(), {"ok": expected})
                    status = (await self.ask("analyst", "GET", "/status")).json()
                    self.assertEqual((status["proxy"], status["plc"], status["evidence"]), (expected, expected, True))
        self.assertGreater(status["data_bytes"], 10_000)

    async def test_a_logout_with_a_full_disk(self) -> None:
        self.app.log.disabled = True
        operator = await self.as_("operator")
        with mock.patch.object(passes.Ended, "add", side_effect=OSError("no space left")):
            self.assertEqual((await operator.post("/api/v1/logout")).status_code, 200)
        self.assertEqual((await operator.get("/api/v1/me")).status_code, 401)

    async def test_a_damaged_list_of_ended_sessions(self) -> None:
        ended = passes.Ended(self.data)
        ended.path.write_bytes(bytes(100))
        for role in ("operator", "analyst"):
            client = await self.as_(role)
            signed = passes.check(public_key(self.data, "pass"), client.cookies["faultline_pass"])
            self.assertNotIn(signed, ended)
            self.assertEqual((await client.post("/api/v1/logout")).status_code, 200)
            self.assertIn(signed, ended)

    @unittest.skipUnless(os.name == "nt", "only Windows refuses to replace a file that somebody reads")
    async def test_somebody_reads_the_list_of_ended_sessions(self) -> None:
        ended = passes.Ended(self.data)
        ended.add(["first"])
        reader = ended.path.open("rb")
        threading.Timer(0.05, reader.close).start()
        ended.add(["second"])
        with ended.path.open("rb"), self.assertRaises(PermissionError):
            ended.add(["third"])  # after 0.2 s it gives up, because the whole API waits for it
        self.assertEqual(len(json.loads(ended.path.read_bytes())), 2)

    async def test_an_unknown_device_gets_a_name(self) -> None:
        laptop = "127.10.1.99"
        self.app.proxy.answers["/devices"] = (200, {  # type: ignore[attr-defined]
            "devices": {laptop: {"messages": 3}}, "connected": {laptop: 2}, "plc_answers": True})
        for label, expected in (("", "Unknown device"), ("Old laptop", "Old laptop")):
            if label:
                await self.ask("admin", "PUT", f"/assets/{laptop}", {"label": label, "note": "Found under a desk"})
            rows = {r["address"]: r for r in (await self.ask("analyst", "GET", "/assets")).json()["assets"]}
            self.assertEqual((rows[laptop]["label"], rows[laptop]["connected"], rows[laptop]["rights"]), (expected, 2, []))
        nobody = await self.ask("admin", "PUT", "/assets/127.10.1.98", {"label": "A guess"})
        self.assertEqual(nobody.status_code, 404)


class Shell(ApiTest):
    async def test_security_headers(self) -> None:
        reply = await self.browser().get("/api/v1/health")
        policy = reply.headers["content-security-policy"]
        self.assertIn("default-src 'none'", policy)
        self.assertNotIn("unsafe", policy)
        self.assertEqual(reply.headers["x-content-type-options"], "nosniff")

    async def test_large_bodies_are_refused(self) -> None:
        reply = await self.ask("analyst", "POST", "/incidents/1/messages", {"text": "x" * 70_000})
        self.assertEqual(reply.status_code, 413)

    async def test_secrets_are_never_sent_back(self) -> None:
        await self.ask("admin", "PUT", "/settings", {"telegram_token": "123456:" + "a" * 30, "telegram_chat": "1"})
        text = (await self.ask("admin", "GET", "/settings")).text
        self.assertNotIn("a" * 30, text)
        self.assertTrue(json.loads(text)["settings"]["telegram_token_set"])

    async def test_errors_tell_no_details(self) -> None:
        self.app.proxy.call = None  # type: ignore[assignment]  # makes the route crash
        client = await self.as_("admin")
        transport = httpx.ASGITransport(self.web, client=("127.0.0.1", 50000), raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url=self.origin, cookies=client.cookies) as c:
            reply = await c.get("/api/v1/assets")
        self.assertEqual((reply.status_code, reply.json()),
                         (500, {"message": "Something went wrong. The details are in the log."}))

    async def test_notifications(self) -> None:
        sent = []

        async def receive(request: httpx.Request) -> httpx.Response:
            sent.append(request)
            return httpx.Response(200)

        await self.app.notifier.http.aclose()
        self.app.notifier.http = httpx.AsyncClient(transport=httpx.MockTransport(receive))
        await self.ask("admin", "PUT", "/settings", {"webhook_url": "http://hook.test/x", "webhook_secret": "s"})
        self.alert(severity="warning")  # below the chosen severity
        self.alert()
        waiting = self.app.notifier.queues["webhook"]
        self.assertEqual(waiting.qsize(), 1)
        message = waiting.get_nowait()
        await self.app.notifier.send("webhook", message, self.app.notifier.settings.all())
        self.assertTrue(sent[0].headers["x-faultline-signature"].startswith("sha256="))
        self.assertIn("cannot control anything", plain_text(message))

    async def test_telegram(self) -> None:
        token, asked = "123456:" + "a" * 30, []

        def telegram(request: httpx.Request) -> httpx.Response:
            asked.append(request)
            return httpx.Response(200 if len(asked) == 1 else 401)

        await self.app.notifier.http.aclose()
        self.app.notifier.http = httpx.AsyncClient(transport=httpx.MockTransport(telegram))
        self.assertEqual((await self.ask("admin", "POST", "/settings/test/telegram")).status_code, 409, "not filled in yet")
        await self.ask("admin", "PUT", "/settings", {"telegram_token": token, "telegram_chat": "42"})
        for ok, message in ((True, "Delivered"), (False, "Not delivered: HTTP 401")):
            reply = (await self.ask("admin", "POST", "/settings/test/telegram")).json()
            self.assertEqual((reply["ok"], reply["message"]), (ok, message))
        self.assertEqual(str(asked[0].url), f"https://api.telegram.org/bot{token}/sendMessage")
        self.assertEqual(json.loads(asked[0].content),
                         {"chat_id": "42", "text": "Faultline: this is a test message. Notifications work."})
        for path in self.data.rglob("*"):
            if path.is_file():
                self.assertNotIn(token.encode(), path.read_bytes(), path.name)

    async def test_syslog(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as siem:
            siem.bind(("127.0.0.1", 0))
            siem.settimeout(3)
            await self.ask("admin", "PUT", "/settings", {"syslog_host": "127.0.0.1", "syslog_port": str(siem.getsockname()[1])})
            work = asyncio.ensure_future(self.app.notifier.run())
            self.alert()
            lines = [await asyncio.to_thread(siem.recv, 9000) for _ in range(2)]
            work.cancel()
        self.assertEqual([line[:5] for line in lines], [b"<134>", b"<130>"], "the change of the settings, then the alert")
        self.assertEqual(json.loads(lines[1].split(b" - ")[-1])["rule"], "C-01")

    async def test_a_queue_that_is_full(self) -> None:
        self.app.notifier.log.disabled = True
        await self.ask("admin", "PUT", "/settings", {"webhook_url": "http://hook.test/x"})
        self.app.notifier.queues["webhook"] = asyncio.Queue(1)
        for minutes in (0, 60, 120):
            self.alert(after=minutes * 60)
        self.assertEqual(self.app.notifier.queues["webhook"].qsize(), 1)
        self.assertEqual(self.app.db.value("SELECT count(*) FROM incidents"), 3, "the incidents matter more")

    async def test_one_broken_channel_does_not_stop_the_others(self) -> None:
        notifier, delivered = self.app.notifier, []

        async def hangs(*_: Any) -> None:
            await asyncio.sleep(60)

        async def delivers(message: Any, _: Any) -> None:
            delivered.append(message)
            raise MemoryError("anything can go wrong")

        notifier.settings.save({"webhook_url": "http://hook.test/x", "syslog_host": "127.0.0.1"})
        notifier.log.disabled = True
        with (mock.patch.object(notifier, "_webhook", hangs), mock.patch.object(notifier, "_syslog", delivers),
              mock.patch("api.notify.TRIES", (0,))):
            work = asyncio.ensure_future(notifier.run())
            for _ in range(3):
                self.alert()
            for _ in range(200):  # up to ten seconds, on a busy computer
                await asyncio.sleep(0.05)
                if len([m for m in delivered if m["record"]["stream"] == "proxy"]) >= 3:
                    break
            self.assertFalse(work.done())
            work.cancel()
        self.assertEqual(len([m for m in delivered if m["record"]["stream"] == "proxy"]), 3)

    async def test_settings_that_cannot_work_are_refused(self) -> None:
        addresses = ("http://", "http://a:b:c/", "ftp://x.test", "http://x.test:99999/", "http://x.test:0/")
        for change in [{"webhook_url": a} for a in addresses] + [{"syslog_port": p} for p in ("0", "70000")]:
            self.assertEqual((await self.ask("admin", "PUT", "/settings", change)).status_code, 422, change)

    def test_syslog_format(self) -> None:
        line = syslog_line({"severity": "critical", "time": "2026-12-27T06:57:41.000Z", "rule": "C-01"}).decode()
        self.assertTrue(line.startswith("<130>1 2026-12-27T06:57:41.000Z faultline faultline - C-01 - {"), line)


if __name__ == "__main__":
    unittest.main()
