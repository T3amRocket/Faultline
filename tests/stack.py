"""Starts a full copy of Faultline for a test: real processes, real sockets.

Every copy has its own addresses, ports and data folder. So several can run at the
same time, and none of them touches a Faultline that is already running.

Each test class uses its own number: 1-4 harm, 5-7 protected, 8 zones,
9-13, 18, 50, 51, 58 and 59 failures, 14-16 and 52 product, 53-57 browser. The
experiments use the others.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, cast

import httpx
from websockets.exceptions import WebSocketException
from websockets.sync.client import ClientConnection, connect

from common import modbus, passes
from common.chain import Report, read_records, verify
from common.keys import ensure_keys, private_key, public_key, secret
from common.site import CONFIG, Site, load_yaml
from faultline.launcher import Launcher

DEVICES = ("plant", "gateway", "plc", "faultline.proxy", "hmi", "attacks")
EVERYTHING = (*DEVICES, "api")


class Stack:
    def __init__(self, number: int, modules: tuple[str, ...] = DEVICES, mode: str = "protect", seed: int = 4):
        base, offset = f"127.{40 + number}", 100 * number
        self.data = Path(tempfile.mkdtemp(prefix="faultline-test-"))
        ensure_keys(self.data)
        (self.data / "policy").mkdir()
        (self.data / "policy" / "mode.json").write_text(json.dumps({"mode": mode}), encoding="utf-8")
        self.site = Site(load_yaml(CONFIG / "site.yaml"), base, None, offset)
        self.token = secret(self.data, "internal.token")
        env = {"FAULTLINE_BASE": base, "FAULTLINE_PORT_OFFSET": str(offset), "FAULTLINE_DATA": str(self.data),
               "FAULTLINE_SEED": str(seed)}
        if "FAULTLINE_LINES" in os.environ:  # tests/coverage.py is counting lines
            env["PYTHONPATH"] = os.environ["PYTHONPATH"]
        self.launcher = Launcher(env, modules)
        self.clients: list[httpx.Client] = []

    def __enter__(self) -> Stack:
        if failed := self.launcher.up(40):
            self.launcher.down()
            raise RuntimeError(f"these did not start: {failed}, logs are in {self.data / 'logs'}")
        return self

    def __exit__(self, *_: object) -> None:
        for client in self.clients:
            client.close()
        self.launcher.down()

    def delete(self) -> None:
        shutil.rmtree(self.data, ignore_errors=True)

    # ---- the ways in, each from the address that is allowed to use it
    def client(self, **options: Any) -> httpx.Client:
        """A connection that is closed together with this copy."""
        self.clients.append(httpx.Client(trust_env=False, **options))
        return self.clients[-1]

    def _http(self, source: str, zone: str, target: str, service: str) -> httpx.Client:
        return self.client(
            base_url=f"http://{self.site.address(target, zone)}:{self.site.port(service)}", timeout=10,
            headers={"authorization": f"Bearer {self.token}"},
            transport=httpx.HTTPTransport(local_address=self.site.address(source, zone)))

    def proxy(self) -> httpx.Client:
        return self._http("api", "mgmt", "faultline", "control")

    def lab(self) -> httpx.Client:
        return self._http("api", "attack", "attack_lab", "control")

    def gateway(self) -> httpx.Client:
        """The way in that the attack lab uses to tamper with the readings."""
        return self._http("attack_lab", "attack", "gateway", "tamper")

    def modbus(self, source: str = "hmi", zone: str = "ops", target: str = "faultline") -> modbus.Client:
        return modbus.Client(self.site.address(target, zone), self.site.modbus_port, self.site.address(source, zone))

    def pass_cookie(self, user: str = "tess", roles: tuple[str, ...] = ("operator",), **changes: Any) -> tuple[str, str]:
        """A login pass signed with this copy's own key. Returns the cookie and its CSRF token."""
        csrf = "test-token"
        text = passes.issue(private_key(self.data, "pass"), user, user.title(), list(roles), csrf, **changes)
        return text, csrf

    def operator(self) -> httpx.Client:
        """Someone at the operator screen who has a login pass. This needs no API."""
        cookie, token = self.pass_cookie()
        return self.client(
            base_url=f"http://{self.site.browser_host}:{self.site.browser_port('hmi')}", timeout=10,
            headers={"cookie": f"{passes.COOKIE}={cookie}", "origin": self.origin, "x-csrf-token": token})

    def socket(self, service: str, path: str, cookie: str, origin: str | None = None) -> ClientConnection:
        """Open a live connection the way a browser does. service: web, hmi or truth."""
        return connect(f"ws://{self.site.browser_host}:{self.site.browser_port(service)}{path}",
                       origin=origin or self.origin, additional_headers={"Cookie": cookie}, proxy=None)  # type: ignore[arg-type]

    def watch(self) -> Watch:
        return Watch(self)

    @property
    def origin(self) -> str:
        return f"http://{self.site.browser_host}:{self.site.browser_port('web')}"

    def login(self, role: str) -> Browser:
        """Log in with the demo account for this role."""
        lines = (self.data / "demo-accounts.txt").read_text(encoding="utf-8").splitlines()
        password = next(line.split()[1] for line in lines if line.startswith(role + " "))
        browser = Browser(self)
        browser.login(role, password)
        return browser

    # ---- evidence
    def events(self, stream: str = "proxy") -> list[dict[str, Any]]:
        return cast(list[dict[str, Any]], [e for _, e in read_records(self.data / "evidence" / stream)])

    def verify(self, stream: str = "proxy") -> Report:
        return verify(self.data / "evidence" / stream, stream, public_key(self.data, stream))

    def wait_for(self, what: Any, seconds: float, step: float = 0.2) -> bool:
        """Wait until what() is true. Returns False when the time is up."""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if what():
                return True
            time.sleep(step)
        return bool(what())


class Watch:
    """Writes down what really happens in the boiler, and what the operator screen says meanwhile."""

    def __init__(self, stack: Stack):
        self.cookie = f"{passes.COOKIE}={stack.pass_cookie()[0]}"
        self.stack, self.done = stack, threading.Event()
        self.trip: str | None = None
        self.trip_at = 0.0
        self.real: dict[str, Any] = {}
        self.screen: dict[str, Any] = {}
        self.banners: list[str] = []  # each banner once, in order, until the boiler trips
        for service, path, take in (("truth", "/truth", self._truth), ("hmi", "/hmi/live", self._screen)):
            threading.Thread(target=self._listen, args=(service, path, take), daemon=True).start()

    def _listen(self, service: str, path: str, take: Any) -> None:
        with contextlib.suppress(WebSocketException, OSError), self.stack.socket(service, path, self.cookie) as s:
            while not self.done.is_set():
                take(json.loads(s.recv(timeout=5)))

    def _truth(self, values: dict[str, Any]) -> None:
        self.real = values
        if values["trip"] and not self.trip:
            self.trip, self.trip_at = values["trip"], time.time()

    def _screen(self, message: dict[str, Any]) -> None:
        self.screen = message
        if not self.trip and self.banners[-1:] != [message["banner"]["kind"]]:
            self.banners.append(message["banner"]["kind"])

    def forget(self) -> None:
        """Start again, after a reset."""
        self.trip, self.trip_at, self.banners = None, 0.0, []

    def stop(self) -> None:
        self.done.set()


class Browser:
    """Behaves like one browser: it keeps cookies and sends the Origin and CSRF headers."""

    def __init__(self, stack: Stack):
        self.stack = stack
        self.http = stack.client(base_url=stack.origin, headers={"origin": stack.origin}, timeout=20)
        self.hmi = f"http://{stack.site.browser_host}:{stack.site.browser_port('hmi')}"
        self.password = ""

    def login(self, username: str, password: str, code: str = "") -> httpx.Response:
        self.password = password
        reply = self.http.post("/api/v1/login", json={"username": username, "password": password, "code": code})
        if reply.status_code == 200 and "csrf" in reply.json():
            self.http.headers["x-csrf-token"] = reply.json()["csrf"]
        return reply

    def get(self, path: str, **params: Any) -> httpx.Response:
        return self.http.get("/api/v1" + path, params=params)

    def post(self, path: str, body: Any = None) -> httpx.Response:
        return self.http.post("/api/v1" + path, json={} if body is None else body)

    def put(self, path: str, body: Any) -> httpx.Response:
        return self.http.put("/api/v1" + path, json=body)

    @property
    def cookies(self) -> str:
        return "; ".join(f"{c.name}={c.value}" for c in self.http.cookies.jar)

    def command(self, **settings: float) -> httpx.Response:
        return self.http.post(self.hmi + "/hmi/command", json={"settings": settings})

    def stop_burner(self) -> httpx.Response:
        return self.http.post(self.hmi + "/hmi/burner/stop")
