"""The base for the API tests: the real app, running inside the test process.

Only the calls to the proxy and the attack lab are answered by a stand-in. The
tests in tests/e2e use the real ones.
"""

import asyncio
import hashlib
import io
import json
import logging
import os
import re
import shutil
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any, ClassVar
from unittest import mock

import httpx
from fastapi.routing import APIRoute

from api.app import create_app
from api.backend import Backend
from api.db import Database
from api.people import create_demo_accounts
from api.routes import admin, forensics, incidents, plant, policy, session
from common.chain import ChainWriter, read_records
from common.events import make_event
from common.keys import ensure_keys, private_key
from common.service import Service
from common.site import CONFIG
from faultline import __main__ as command_line
from faultline.proxy.policy import policy_hash

POLICY = (CONFIG / "policy.yaml").read_text(encoding="utf-8")
ROLES = ("operator", "analyst", "engineer", "admin")
OPEN_TO_ALL = {("POST", "/login"), ("GET", "/health")}
ROUTES = [r for topic in (session, incidents, plant, policy, forensics, admin) for r in topic.router.routes
          if isinstance(r, APIRoute)]


class FakeLink:
    """Stands in for the proxy or the attack lab, and remembers what it was asked."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, Any]] = []
        self.answers: dict[str, tuple[int, Any]] = {
            "/devices": (200, {"devices": {}, "connected": {}, "plc_answers": True}), "/metrics": (200, "x 1\n"),
            "/policy": (200, {"number": 1, "text": POLICY, "hash": policy_hash(POLICY)})}

    async def call(self, method: str, path: str, body: Any = None) -> tuple[int, Any]:
        self.calls.append((method, path, body))
        return self.answers.get(path.split("?")[0], (200, {"ok": True, "message": "Done"}))


class Tab:
    """An open live connection, driven by hand so that it runs inside the test process."""

    def __init__(self, web: Any, path: str, cookies: dict[str, str], origin: str):
        self.inbox: asyncio.Queue[Any] = asyncio.Queue()
        self.outbox: asyncio.Queue[Any] = asyncio.Queue()
        cookie = "; ".join(f"{k}={v}" for k, v in cookies.items())
        host = origin.removeprefix("http://")
        scope = {"type": "websocket", "asgi": {"version": "3.0"}, "scheme": "ws", "path": path, "raw_path": path.encode(),
                 "query_string": b"", "root_path": "", "subprotocols": [], "client": ("127.0.0.1", 50001),
                 "headers": [(b"host", host.encode()), (b"origin", origin.encode()), (b"cookie", cookie.encode())]}
        self.inbox.put_nowait({"type": "websocket.connect"})
        self.task = asyncio.ensure_future(web(scope, self.inbox.get, self.outbox.put))

    async def messages(self, seconds: float = 0.2) -> list[Any]:
        """What arrived so far: the decoded texts, or the type of anything else."""
        await asyncio.sleep(seconds)
        found = [self.outbox.get_nowait() for _ in range(self.outbox.qsize())]
        return [json.loads(m["text"]) if "text" in m else m["type"] for m in found]

    async def close(self) -> None:
        self.inbox.put_nowait({"type": "websocket.disconnect", "code": 1000})
        await self.task


class ApiTest(unittest.IsolatedAsyncioTestCase):
    template: Path
    passwords: ClassVar[dict[str, str]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.template = Path(tempfile.mkdtemp())
        ensure_keys(cls.template)
        db = Database(cls.template / "faultline.db")
        create_demo_accounts(db, cls.template)
        db.close()
        text = (cls.template / "demo-accounts.txt").read_text(encoding="utf-8")
        cls.passwords = {role: re.search(rf"^{role} +(\S+)$", text, re.M).group(1) for role in ROLES}  # type: ignore[union-attr]

    async def asyncSetUp(self) -> None:
        asyncio.get_running_loop().slow_callback_duration = 5  # password checks are slow on purpose
        self.data = Path(tempfile.mkdtemp()) / "data"
        shutil.copytree(self.template, self.data)
        os.environ["FAULTLINE_DATA"] = str(self.data)
        self.service = Service("api")
        self.app = Backend(self.service)
        self.app.proxy, self.app.lab = FakeLink(), FakeLink()  # type: ignore[assignment]
        await self.app.adopt_policy()
        self.web = create_app(self.app)
        self.origin = f"http://127.0.0.1:{self.app.site.browser_port('web')}"
        self.people: dict[str, httpx.AsyncClient] = {}

    async def asyncTearDown(self) -> None:
        for client in self.people.values():
            await client.aclose()
        await self.app.notifier.http.aclose()
        self.app.close()
        for handler in logging.getLogger("api").handlers:
            handler.close()
        del os.environ["FAULTLINE_DATA"]
        shutil.rmtree(self.data.parent, ignore_errors=True)

    def browser(self, **headers: str) -> httpx.AsyncClient:
        client = httpx.AsyncClient(transport=httpx.ASGITransport(self.web, client=("127.0.0.1", 50000)),
                                   base_url=self.origin, headers={"origin": self.origin} | headers)
        self.people[f"browser {len(self.people)}"] = client
        return client

    async def enter(self, username: str, password: str, code: str = "") -> httpx.AsyncClient:
        client = self.browser()
        reply = await client.post("/api/v1/login", json={"username": username, "password": password, "code": code})
        self.assertEqual(reply.status_code, 200, reply.text)
        client.headers["x-csrf-token"] = reply.json()["csrf"]
        return client

    def audit(self) -> list[tuple[str, str, str]]:
        """What the audit log says: (title, person, message), oldest first."""
        return [(e["title"], e.get("user", ""), e["message"]) for _, e in read_records(self.app.evidence / "api") if e]

    async def as_(self, role: str) -> httpx.AsyncClient:
        if role not in self.people:
            self.people[role] = await self.enter(role, self.passwords[role])
        return self.people[role]

    async def ask(self, role: str, method: str, path: str, body: Any = None) -> httpx.Response:
        client = await self.as_(role)
        return await client.request(method, "/api/v1" + path, json=body)

    async def command_line(self, *words: str) -> tuple[int, str]:
        """Stop, run `python -m faultline WORDS`, and start again. Returns the exit code and what it printed."""
        self.app.close()
        for handler in logging.getLogger("api").handlers:
            handler.close()
        with (mock.patch.object(sys, "argv", ["faultline", *words]), redirect_stdout(io.StringIO()) as said,
              mock.patch.object(command_line, "port_taken", return_value=None)):
            code = command_line.main()
        (self.data / "logs").mkdir(exist_ok=True)
        old, self.app = self.app, Backend(self.service)
        await old.notifier.http.aclose()
        self.app.proxy, self.app.lab = old.proxy, old.lab
        self.web = create_app(self.app)
        for client in self.people.values():
            client._transport = httpx.ASGITransport(self.web, client=("127.0.0.1", 50000))
        return code, said.getvalue()

    def alert(self, after: float = 0, **fields: Any) -> int:
        """An alert arrives from the proxy's evidence file."""
        if not hasattr(self, "chain"):
            self.chain = ChainWriter(self.app.evidence / "proxy", "proxy", private_key(self.data, "proxy"))
        body = {"layer": "consequence", "severity": "critical", "action": "blocked", "rule": "C-01", "device": "hmi",
                "title": "Dangerous command", "message": "It would trip the boiler.",
                "request": {"function": 6, "address": 1024, "values": [1600]}} | fields
        seq = self.chain.append(make_event(now=time.time() + after, **body))["seq"]
        self.app._take("proxy")
        return int(seq)

    def write_more(self) -> None:
        """The proxy writes on, and the API has not read it yet. Enough records for at least one signature."""
        for _ in range(60):
            self.chain.append(make_event(type="system", layer="system", severity="info", action="logged",
                                         title="Meanwhile", message="Faultline goes on writing."))

    def capture(self, content: bytes, from_ms: int, to_ms: int, name: str = "capture-000001.pcap") -> None:
        """A capture is saved, and its record is sealed."""
        folder = self.app.evidence / "captures"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / name).write_bytes(content)
        self.alert(type="capture", layer="system", severity="info", action="logged", rule="", title="Packet capture saved",
                   data={"file": name, "sha256": hashlib.sha256(content).hexdigest(), "from_ms": from_ms, "to_ms": to_ms,
                         "packets": 1, "size": len(content)})
