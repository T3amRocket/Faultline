"""Puts the web app together: routes, live connection, security headers and static files."""

from __future__ import annotations

import asyncio
import json
import mimetypes
import re
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send
from starlette.websockets import WebSocket, WebSocketDisconnect

from api.access import SESSION_COOKIE, from_our_page
from api.backend import Backend
from api.links import Unreachable
from api.people import Person, person_for
from api.routes import admin, forensics, incidents, plant, policy, session
from common.service import Guard
from common.site import ROOT, Site
from faultline import __version__

MAX_BODY = 64 * 1024
# Windows sometimes has a wrong type for .js in its registry, and then browsers refuse to run it.
mimetypes.add_type("text/javascript", ".js")
mimetypes.add_type("image/svg+xml", ".svg")


def security_headers(site: Site) -> list[tuple[bytes, bytes]]:
    """Only our own files may run or load, and nobody may put this page in a frame."""
    ours = " ".join(f"{scheme}://{host}:{site.browser_port(page)}" for host in (site.browser_host, "localhost")
                    for scheme, page in (("ws", "web"), ("http", "hmi"), ("ws", "hmi"), ("ws", "truth")))
    policy = (f"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
              f"connect-src 'self' {ours}; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
    headers = {"content-security-policy": policy, "x-content-type-options": "nosniff", "referrer-policy": "no-referrer",
               "x-frame-options": "DENY", "cross-origin-opener-policy": "same-origin",
               "cross-origin-resource-policy": "same-origin", "cache-control": "no-store",
               "permissions-policy": "camera=(), microphone=(), geolocation=()"}
    return [(k.encode(), v.encode()) for k, v in headers.items()]


class Shield:
    """Adds the security headers to every reply, and refuses large uploads."""

    def __init__(self, app: ASGIApp, headers: list[tuple[bytes, bytes]]):
        self.app, self.headers = app, headers

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                message["headers"] = [*message.get("headers", []), *self.headers]
            await send(message)

        sent = dict(scope["headers"])
        size = sent.get(b"content-length", b"0")
        if b"transfer-encoding" in sent or not size.isdigit() or int(size) > MAX_BODY:
            return await JSONResponse({"message": "This request is too large."}, 413)(scope, receive, send_with_headers)
        await self.app(scope, receive, send_with_headers)


class WebFiles(StaticFiles):
    """Serves the web folder, and only ever by plain names.

    Without this check, a link to /%5C%5Cserver%5Cshare on any website would make
    Windows contact that server and offer it this user's login (CVE-2026-48818).
    """

    def get_path(self, scope: Scope) -> str:
        if ".." in scope["path"] or not re.fullmatch(r"[A-Za-z0-9_./-]+", scope["path"]):
            raise HTTPException(404)
        return super().get_path(scope)


def create_app(backend: Backend) -> ASGIApp:
    app = FastAPI(title="Faultline API", version=__version__, docs_url=None, redoc_url=None,
                  openapi_url="/api/v1/openapi.json")
    app.state.backend = backend
    for topic in (session, incidents, plant, policy, forensics, admin):
        app.include_router(topic.router, prefix="/api/v1", tags=[topic.__name__.split(".")[-1]])

    @app.exception_handler(HTTPException)
    async def refused(request: Request, e: HTTPException) -> JSONResponse:
        if e.status_code in (403, 429):  # every refusal ends up here, so none is forgotten in the audit log
            person: Person | None = getattr(request.state, "person", None)
            name = person.username if person else "Someone who is not logged in"
            route = getattr(request.scope.get("route"), "path", "")
            backend.record(person, "Not allowed", f"{name} tried {request.method} {request.url.path}. The answer was: "
                           f"{e.detail}", kind="refused", once=f"{name} {request.method} {route}")
        return JSONResponse({"message": e.detail}, e.status_code, headers=e.headers)

    @app.exception_handler(RequestValidationError)
    async def invalid(_: Request, e: RequestValidationError) -> JSONResponse:
        problems = [f"{'.'.join(str(x) for x in p['loc'][1:]) or 'request'}: {p['msg']}" for p in e.errors()]
        return JSONResponse({"message": "Please check your input. " + "; ".join(problems)}, 422)

    @app.exception_handler(Unreachable)
    async def silent(_: Request, e: Unreachable) -> JSONResponse:
        return JSONResponse({"message": str(e)}, 503)

    @app.exception_handler(Exception)
    async def crashed(request: Request, e: Exception) -> JSONResponse:
        backend.log.error("%s %s failed", request.method, request.scope["path"], exc_info=e)
        return JSONResponse({"message": "Something went wrong. The details are in the log."}, 500)

    @app.websocket("/api/v1/live")
    async def live(socket: WebSocket) -> None:
        """Pushes state, traffic, events and incidents to one open tab."""
        token = socket.cookies.get(SESSION_COOKIE)

        def welcome() -> bool:
            person = person_for(backend.db, token)
            return person is not None and not person.must_change

        if not from_our_page(socket, backend) or not welcome():
            return await socket.close(1008)
        await socket.accept()
        queue = backend.hub.join()

        async def push() -> None:
            await socket.send_text(json.dumps({"kind": "state", "state": backend.live}))
            while welcome() and (text := await queue.get()) is not None:  # ends right after a logout
                await socket.send_text(text)

        async def listen() -> None:
            while (await socket.receive())["type"] != "websocket.disconnect":
                pass  # nothing is expected, but this notices when the tab closes

        jobs = [asyncio.ensure_future(push()), asyncio.ensure_future(listen())]
        try:
            await asyncio.wait(jobs, return_when=asyncio.FIRST_COMPLETED)
        finally:
            backend.hub.leave(queue)
            for job in jobs:
                job.cancel()
            await asyncio.gather(*jobs, return_exceptions=True)
        try:
            await socket.close(1000)
        except (RuntimeError, WebSocketDisconnect):
            pass

    app.mount("/", WebFiles(directory=ROOT / "web", html=True, check_dir=False))
    site = backend.site
    port = site.browser_port("web")
    shielded = Shield(app, security_headers(site))
    return Guard(shielded, {site.browser_host}, hosts={f"{site.browser_host}:{port}", f"localhost:{port}"})


def describe() -> dict[str, Any]:
    """The API contract as OpenAPI, without starting anything: python -m api.app"""
    app = FastAPI(title="Faultline API", version=__version__)
    for topic in (session, incidents, plant, policy, forensics, admin):
        app.include_router(topic.router, prefix="/api/v1", tags=[topic.__name__.split(".")[-1]])
    return app.openapi()


if __name__ == "__main__":
    (ROOT / "contracts" / "openapi.json").write_text(json.dumps(describe(), indent=2) + "\n", encoding="utf-8", newline="\n")
    print("wrote contracts/openapi.json")
