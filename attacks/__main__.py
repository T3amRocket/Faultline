"""The attack lab as a service. The web app starts and stops attacks through it."""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections import deque
from typing import Any

import httpx
from starlette.applications import Starlette
from starlette.requests import Request as HttpRequest
from starlette.responses import JSONResponse
from starlette.routing import Route

from attacks import targets
from attacks.scenarios import ATTACKS, Attack, Tools
from common.service import Guard, Service, run


async def main(service: Service) -> None:
    site = service.site
    http = httpx.AsyncClient(
        transport=httpx.AsyncHTTPTransport(local_address=site.address("attack_lab", "attack")), timeout=5,
        headers={"authorization": f"Bearer {service.token}"}, trust_env=False)
    lines: deque[dict[str, Any]] = deque(maxlen=50)
    lock = asyncio.Lock()
    running: Attack | None = None
    started_ms = 0
    work: asyncio.Task[Any] | None = None

    def say(text: str) -> None:
        lines.append({"ms": round(time.time() * 1000), "text": text})
        service.log.info(text)

    tools = Tools(site, http, say)

    def status() -> dict[str, Any]:
        return {"running": running.id if running else None, "started_ms": started_ms if running else None,
                "log": list(lines), "attacks": [a.describe() for a in ATTACKS.values()]}

    async def halt() -> None:
        nonlocal running, work
        if work and not work.done():
            work.cancel()
            await asyncio.gather(work, return_exceptions=True)
        if running:
            attack, running = running, None
            with contextlib.suppress(httpx.HTTPError):
                await attack.stop(tools)
            say(f"{attack.id} stopped.")
        work = None

    async def attempt(attack: Attack) -> None:
        try:
            await attack.start(tools)
        except (httpx.HTTPError, OSError, targets.NotOurDevice) as e:
            say(f"{attack.id} could not run: {e or type(e).__name__}")

    async def start(request: HttpRequest) -> JSONResponse:
        nonlocal running, started_ms, work
        kind = ATTACKS.get(request.path_params["id"])
        if kind is None:
            return JSONResponse({"ok": False, "message": "There is no such attack."}, 404)
        async with lock:
            if running:
                return JSONResponse({"ok": False, "message": f"{running.id} is still running. Stop it first."}, 409)
            running, started_ms = kind(), round(time.time() * 1000)
            say(f"{running.id} started: {running.title}.")
            work = asyncio.ensure_future(attempt(running))
        return JSONResponse({"ok": True, **status()})

    async def stop(_: HttpRequest) -> JSONResponse:
        async with lock:
            await halt()
        return JSONResponse({"ok": True, **status()})

    async def reset(_: HttpRequest) -> JSONResponse:
        """Stop any attack, repair the gateway and give the boiler a fresh start."""
        async with lock:
            await halt()
            await tools.gateway("normal")
            boiler = targets.check(site, site.address("plant", "attack"))
            (await http.post(f"http://{boiler}:{site.port('sim')}/reset")).raise_for_status()
            say("The simulated plant was reset.")
        return JSONResponse({"ok": True, **status()})

    async def show(_: HttpRequest) -> JSONResponse:
        return JSONResponse(status())

    control = Starlette(routes=[Route("/range", show), Route("/range/start/{id}", start, methods=["POST"]),
                                Route("/range/stop", stop, methods=["POST"]),
                                Route("/range/reset", reset, methods=["POST"])])
    await service.web(Guard(control, site.callers("attack_lab", "attack", "control"), service.token),
                site.address("attack_lab", "attack"), site.port("control"))

    async def clean_up_after_a_crash() -> None:
        """If the lab died in the middle of an attack, the gateway may still be lying."""
        for _ in range(50):
            with contextlib.suppress(httpx.HTTPError):
                await tools.gateway("normal")
                return
            await asyncio.sleep(0.2)

    service.spawn(clean_up_after_a_crash())


if __name__ == "__main__":
    run("attacks", main)
