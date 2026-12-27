"""What every service needs: logging, a clean stop, and a guarded web server."""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import json
import logging
import logging.handlers
import sys
from collections.abc import Awaitable, Callable, Iterable
from pathlib import Path
from typing import Any

import uvicorn
from starlette.types import ASGIApp, Receive, Scope, Send

from common.keys import ensure_keys, secret
from common.site import Site, data_dir


# How long an unused connection stays open. Our own clients drop theirs after 5 seconds. It must be longer here:
# otherwise a request can arrive just when the server hangs up, and fails.
KEEP_OPEN_S = 30


class JsonLines(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        line = {"time": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"), "level": record.levelname.lower(),
                "service": record.name, "message": record.getMessage()}
        if record.exc_info:
            line["error"] = self.formatException(record.exc_info)
        return json.dumps(line, ensure_ascii=False)


class OneLine(logging.Formatter):
    """For the screen. The details of an error are in the log file."""

    def format(self, record: logging.LogRecord) -> str:
        return f"[{record.name}] {record.getMessage()}"


class Service:
    """Shared context: the site map, the data folder, a logger and a stop signal."""

    def __init__(self, name: str):
        self.name, self.site, self.data = name, Site.load(), data_dir()
        ensure_keys(self.data)
        self.token = secret(self.data, "internal.token")
        self.stop = asyncio.Event()
        self.tasks: set[asyncio.Task[Any]] = set()
        self.closing: list[Callable[[], None]] = []
        self.servers: dict[QuietServer, asyncio.Task[Any]] = {}
        self.log = logging.getLogger(name)
        logs = self.data / "logs"
        logs.mkdir(exist_ok=True)
        file = logging.handlers.RotatingFileHandler(logs / f"{name}.log", maxBytes=2_000_000, backupCount=3,
                                                    encoding="utf-8")
        file.setFormatter(JsonLines())
        screen = logging.StreamHandler(sys.stderr)
        screen.setLevel(logging.WARNING)
        screen.setFormatter(OneLine())
        self.log.handlers = [file, screen]
        self.log.setLevel(logging.INFO)
        self.log.propagate = False

    def spawn(self, work: Awaitable[Any]) -> asyncio.Task[Any]:
        """Run something in the background. If it crashes, the service stops loudly."""
        task = asyncio.ensure_future(work)
        self.tasks.add(task)

        def done(t: asyncio.Task[Any]) -> None:
            self.tasks.discard(t)
            if not t.cancelled() and (error := t.exception()):
                self.log.critical("a background task failed: %s", error, exc_info=error)
                self.stop.set()

        task.add_done_callback(done)
        return task

    def on_stop(self, work: Callable[[], None]) -> None:
        """Run this just before the service ends."""
        self.closing.append(work)

    async def every(self, seconds: float, work: Callable[[], Awaitable[None]]) -> None:
        """Run `work` on a steady beat. If a turn is late, skip ahead instead of piling up.

        One failure is logged and forgiven, because a file can be locked for a moment. After
        ten in a row the service ends, and the launcher starts it afresh.
        """
        loop = asyncio.get_running_loop()
        due, failures = loop.time(), 0
        while not self.stop.is_set():
            try:
                await work()
                failures = 0
            except Exception as e:
                failures += 1
                self.log.error("a repeated task failed: %r", e, exc_info=e)
                if failures == 10:
                    raise
            due = max(due + seconds, loop.time())
            await asyncio.sleep(due - loop.time())

    async def web(self, app: ASGIApp, host: str, port: int) -> None:
        """Serve a web app inside this process. Returns once it is listening."""
        # No proxy_headers: with them, a caller could name any address as its own (see Guard).
        config = uvicorn.Config(app, host=host, port=port, log_level="warning", access_log=False, lifespan="off",
                                proxy_headers=False, server_header=False, timeout_graceful_shutdown=2, ws_max_size=65536,
                                timeout_keep_alive=KEEP_OPEN_S)
        server = QuietServer(config)
        task = self.servers[server] = self.spawn(server.serve())
        while not server.started and not task.done():  # noqa: ASYNC110 (uvicorn offers only this flag, no event)
            await asyncio.sleep(0.02)

    async def finish(self) -> None:
        """Stop in order: web servers first, then the background work, then the last records."""
        for server in self.servers:
            server.should_exit = True
        if self.servers:
            await asyncio.wait(self.servers.values(), timeout=3)  # let open requests finish
        for task in list(self.tasks):
            task.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)
        for work in self.closing:
            work()


class QuietServer(uvicorn.Server):
    """uvicorn without its own Ctrl+C handling, because the launcher does that."""

    @contextlib.contextmanager
    def capture_signals(self):  # type: ignore[no-untyped-def]
        yield


def launcher_gone() -> bool:
    """Has the launcher closed its end of our stdin?

    This only asks the pipe and never reads from it. A thread that waits inside a
    read looks simpler, but on Windows it stops other libraries from loading:
    scikit-learn hung here until the read ended.
    """
    if sys.platform == "win32":
        import ctypes
        import msvcrt

        pipe = ctypes.c_void_p(msvcrt.get_osfhandle(0))
        return not ctypes.windll.kernel32.PeekNamedPipe(pipe, None, 0, None, None, None)
    import select

    return bool(select.select([0], [], [], 0)[0])  # nothing is ever sent, so "readable" means closed


def run(name: str, main: Callable[[Service], Awaitable[None]]) -> None:
    """Start a service and keep it alive until the launcher goes away."""

    async def body() -> None:
        service = Service(name)

        async def watch_launcher() -> None:
            # The launcher holds the other end of stdin. When it ends for any
            # reason, the pipe closes and the service stops too. No orphans.
            if launcher_gone():
                service.stop.set()

        try:
            await main(service)
            if "--attached" in sys.argv:
                service.spawn(service.every(0.5, watch_launcher))
            print("READY", flush=True)
            await service.stop.wait()
        except Exception as e:
            service.log.critical("could not start: %s", e, exc_info=e)
            raise SystemExit(1) from None
        finally:
            await service.finish()

    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(body())


class Guard:
    """Stands in front of a web app and turns away callers that do not belong.

    Internal services accept only the addresses on the site map, plus a shared
    token. Browser pages check the Host header, which stops a hostile website
    from reaching this computer by pointing its own name at 127.0.0.1.
    """

    def __init__(self, app: ASGIApp, callers: Iterable[str], token: str | None = None, hosts: Iterable[str] = ()):
        self.app, self.callers, self.token, self.hosts = app, frozenset(callers), token, frozenset(hosts)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        headers = {k: v.decode("latin-1") for k, v in scope["headers"]}
        caller = scope["client"][0] if scope.get("client") else ""
        ok = caller in self.callers
        if ok and self.token:
            ok = hmac.compare_digest(headers.get(b"authorization", ""), f"Bearer {self.token}")
        if ok and self.hosts:
            ok = headers.get(b"host", "") in self.hosts
        if ok:
            return await self.app(scope, receive, send)
        if scope["type"] == "websocket":
            await receive()
            return await send({"type": "websocket.close", "code": 1008})
        await send({"type": "http.response.start", "status": 403, "headers": [(b"content-type", b"text/plain")]})
        await send({"type": "http.response.body", "body": b"This caller is not allowed here.\n"})


def folder_size(path: Path) -> int:
    return sum(f.stat().st_size for f in path.rglob("*") if f.is_file())
