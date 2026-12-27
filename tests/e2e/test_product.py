"""The product as people use it: through the web API, with real services behind it."""

import io
import json
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from typing import Any, ClassVar

from websockets.exceptions import ConnectionClosed, InvalidStatus

from common.site import CONFIG, ROOT
from tests.stack import EVERYTHING, Browser, Stack

POLICY = (CONFIG / "policy.yaml").read_text(encoding="utf-8")


class Product(unittest.TestCase):
    """The base for the test classes below. Each has its own copy of the system."""

    number: ClassVar[int]
    stack: ClassVar[Stack]
    people: ClassVar[dict[str, Browser]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.stack = Stack(cls.number, EVERYTHING)
        cls.stack.__enter__()
        cls.addClassCleanup(cls.stack.__exit__)
        cls.people = {role: cls.stack.login(role) for role in ("operator", "analyst", "engineer", "admin")}
        time.sleep(1.5)

    def incident(self, wait: float = 5) -> dict[str, Any]:
        """The newest incident, as soon as there is one."""
        def newest() -> list[dict[str, Any]]:
            return list(self.people["analyst"].get("/incidents", status="all").json()["incidents"])

        self.assertTrue(self.stack.wait_for(newest, wait), "no incident appeared")
        return newest()[0]


class Decisions(Product):
    number = 14

    def test_override_and_policy(self) -> None:
        operator, engineer, admin = (self.people[r] for r in ("operator", "engineer", "admin"))
        with self.subTest("a dangerous command is blocked, and an override lets exactly this one pass"):
            self.assertEqual(operator.command(pressure_sp=16).status_code, 409)
            number = self.incident()["id"]
            alert = next(e for e in operator.get(f"/incidents/{number}").json()["timeline"] if e.get("rule") == "C-01")
            asked = operator.post("/overrides", {"seq": alert["seq"], "reason": "Test of the safety valve"})
            self.assertEqual(asked.status_code, 200, asked.text)
            wanted = engineer.get("/overrides").json()[0]
            self.assertEqual(engineer.post(f"/overrides/{wanted['id']}/approve").status_code, 200)
            self.assertEqual(operator.command(pressure_sp=17).status_code, 409)
            self.assertEqual(operator.command(pressure_sp=16).status_code, 200)
            self.assertEqual(operator.command(pressure_sp=10).status_code, 200)
        with self.subTest("a new policy takes effect only after the second person agrees"):
            self.assertEqual(operator.command(pressure_sp=11.5).status_code, 200)
            text = POLICY.replace("pressure_sp: [0, 20]", "pressure_sp: [0, 11]")
            proposed = engineer.post("/policy", {"text": text, "comment": "Lower the limit"}).json()
            self.assertEqual(operator.command(pressure_sp=11.6).status_code, 200)
            seen = {"compared_with": 1}
            self.assertEqual(engineer.post(f"/policy/{proposed['number']}/approve", seen).status_code, 403)
            self.assertEqual(admin.post(f"/policy/{proposed['number']}/approve", seen).status_code, 200)
            self.assertEqual(operator.command(pressure_sp=11.7).status_code, 409)
        with self.subTest("rolling back is a proposal like any other"):
            back = engineer.post("/policy", {"text": POLICY, "comment": "Back to version 1"}).json()
            seen = {"compared_with": proposed["number"]}
            self.assertEqual(admin.post(f"/policy/{back['number']}/approve", seen).status_code, 200)
            self.assertEqual(operator.command(pressure_sp=11.8).status_code, 200)
        with self.subTest("the audit log knows who did what"):
            titles = {e["title"] for e in admin.get("/audit").json()}
            self.assertLessEqual({"Policy change proposed", "Policy change approved", "Override approved"}, titles)


class Live(Product):
    number = 15

    def test_live_updates(self) -> None:
        analyst = self.people["analyst"]
        with self.stack.socket("web", "/api/v1/live", analyst.cookies) as s:
            kinds: dict[str, int] = {}
            sent, end = False, time.monotonic() + 6
            while time.monotonic() < end:
                message = json.loads(s.recv(timeout=5))
                kinds[message["kind"]] = kinds.get(message["kind"], 0) + 1
                if kinds.get("state", 0) > 5 and not sent:
                    sent = True
                    self.people["operator"].command(pressure_sp=16)
                    asked = time.monotonic()
                if message["kind"] == "incident":
                    print("incident on the screen after", round((time.monotonic() - asked) * 1000), "ms")
                    self.assertTrue(message["opened"])
                    self.assertEqual(message["incident"]["unread"], 1)
                    break
            self.assertGreater(kinds["traffic"], 0)
            self.assertIn("event", kinds)
            self.assertIn("incident", kinds)
        with self.subTest("logging out closes the live connections, also those of the other services"):
            extra = Browser(self.stack)
            extra.login("analyst", analyst.password)
            pages = {"web": "/api/v1/live", "hmi": "/hmi/live", "truth": "/truth"}
            stolen = extra.cookies  # a copy of the cookies must be worth nothing after the logout
            feeds = [self.stack.socket(service, path, stolen) for service, path in pages.items()]
            for feed in feeds:
                feed.recv(timeout=5)
            extra.post("/logout")
            for service, feed in zip(pages, feeds, strict=True):
                with self.subTest(service=service), self.assertRaises(ConnectionClosed):
                    end = time.monotonic() + 3
                    while time.monotonic() < end:
                        feed.recv(timeout=3)
                with self.subTest(service=service), self.assertRaises(InvalidStatus):
                    self.stack.socket(service, pages[service], stolen)


class Forensics(Product):
    number = 16

    def faultline(self, *args: str) -> subprocess.CompletedProcess[str]:
        env = {**self.stack.launcher.env, "PYTHONIOENCODING": "utf-8"}
        return subprocess.run([sys.executable, "-m", "faultline", *args], cwd=ROOT, env=env, capture_output=True, text=True,
                              encoding="utf-8", timeout=60, stdin=subprocess.DEVNULL)

    def test_from_attack_to_evidence(self) -> None:
        engineer, analyst, admin = (self.people[r] for r in ("engineer", "analyst", "admin"))
        time.sleep(4)
        off = {"mode": "off", "reason": "An attack that nobody records"}
        self.assertEqual(engineer.post("/mode", off).status_code, 403, "only an admin may lower the protection")
        self.assertEqual(admin.post("/mode", off).status_code, 200)
        engineer.post("/range/start/A3")
        time.sleep(1)
        engineer.post("/range/reset")
        self.assertEqual(engineer.post("/mode", {"mode": "protect", "reason": "The same boiler, now protected"}).status_code,
                         200, "but an engineer may raise it")
        time.sleep(3)
        engineer.post("/range/start/A4")  # so that the packets hold two kinds of attacks
        time.sleep(4)
        self.assertEqual(engineer.post("/range/stop").status_code, 200)
        engineer.post("/range/start/A1")
        self.assertTrue(self.stack.wait_for(lambda: engineer.get("/range").json()["runs"][0]["detected_ms"], 10))
        number = self.incident()["id"]
        self.assertTrue(self.stack.wait_for(
            lambda: analyst.get(f"/incidents/{number}").json()["captures"], 45, 1), "no capture was saved")
        with self.subTest("the replay, rebuilt from packets, raises the same alarms and knows when protection was off"):
            file = analyst.get(f"/incidents/{number}").json()["captures"][0]["file"]
            reply = analyst.get(f"/incidents/{number}/replay", file=file)
            self.assertEqual(reply.status_code, 200, reply.text)
            replay = reply.json()
            rebuilt, recorded = replay["again"], replay["expected"]
            self.assertLessEqual({"R-02", "R-07", "R-08", "P-01"}, set(rebuilt))
            self.assertEqual(rebuilt, recorded)
            self.assertIn(True, [m["text"].startswith("Set the pressure setpoint to 16") for m in replay["messages"]])
            self.assertGreater(len(replay["frames"]["ms"]), 100)
        with self.subTest("the report is a PDF"):
            self.assertTrue(analyst.get(f"/incidents/{number}/report.pdf").content.startswith(b"%PDF"))
        with self.subTest("the package checks itself on a computer without Faultline"):
            folder = Path(tempfile.mkdtemp(dir=self.stack.data))
            zipfile.ZipFile(io.BytesIO(analyst.get(f"/incidents/{number}/package.zip").content)).extractall(folder)

            def check() -> int:
                return subprocess.run([sys.executable, "verify.py"], cwd=folder, capture_output=True, timeout=60).returncode

            self.assertEqual(check(), 0)
            capture = next(folder.rglob("*.pcap"))
            capture.write_bytes(capture.read_bytes()[:-1] + b"\x00")
            self.assertEqual(check(), 1)
        with self.subTest("every look at the evidence is on record"):
            custody = [c["text"] for c in analyst.get(f"/incidents/{number}/evidence").json()["custody"]]
            self.assertGreaterEqual(len(custody), 2)
        with self.subTest("backup while it runs, verify, tamper, verify, restore"):
            saved = self.stack.data / "saved.zip"
            done = self.faultline("backup", str(saved))
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertEqual(self.faultline("verify").returncode, 0)
            self.assertEqual(self.faultline("restore", str(saved)).returncode, 1, "not while it runs")
            self.stack.launcher.down()
            path = next((self.stack.data / "evidence" / "proxy").glob("events-*"))
            path.write_bytes(path.read_bytes().replace(b"False level", b"Fine  level", 1))
            broken = self.faultline("verify")
            self.assertEqual(broken.returncode, 1)
            self.assertIn("first broken record", broken.stdout)
            safe = Path(tempfile.mkdtemp()) / "saved.zip"
            saved.replace(safe)
            back = self.faultline("restore", str(safe))
            self.assertEqual(back.returncode, 0, back.stdout + back.stderr)
            again = self.faultline("verify")
            self.assertEqual(again.returncode, 0, again.stdout)


del Product  # only a base: without this line unittest would try to run it


if __name__ == "__main__":
    unittest.main()
