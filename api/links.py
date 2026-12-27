"""Connections: to the internal services, and to the open browser tabs."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx

from common.site import Site

Mail = asyncio.Queue[str | None]  # what waits for one open tab. None means: hang up


class Unreachable(Exception):
    """An internal service does not answer. The text is written for people."""


class Link:
    """Calls one internal service, from the address that is allowed to call it."""

    def __init__(self, site: Site, token: str, target: str, zone: str):
        self.name = site.label(target)
        self.http = httpx.AsyncClient(
            base_url=f"http://{site.address(target, zone)}:{site.port('control')}", trust_env=False,
            headers={"authorization": f"Bearer {token}"},
            transport=httpx.AsyncHTTPTransport(local_address=site.address("api", zone)))

    async def call(self, method: str, path: str, body: Any = None, limit_s: float = 5) -> tuple[int, Any]:
        try:
            reply = await self.http.request(method, path, json=body, timeout=limit_s)
            text = reply.headers.get("content-type", "").startswith("text/")
            return reply.status_code, reply.text if text else reply.json()
        except (httpx.HTTPError, ValueError):
            raise Unreachable(f"{self.name} does not answer.") from None


class Hub:
    """Sends live updates to every open tab. A tab that cannot keep up is dropped and reconnects."""

    def __init__(self) -> None:
        self.tabs: set[Mail] = set()

    def join(self) -> Mail:
        queue: Mail = asyncio.Queue(200)
        self.tabs.add(queue)
        return queue

    def leave(self, queue: Mail) -> None:
        self.tabs.discard(queue)

    def send(self, kind: str, **data: Any) -> None:
        if not self.tabs:
            return
        text = json.dumps({"kind": kind, **data}, ensure_ascii=False)
        for queue in list(self.tabs):
            try:
                queue.put_nowait(text)
            except asyncio.QueueFull:
                self.leave(queue)
                while not queue.empty():
                    queue.get_nowait()
                queue.put_nowait(None)
