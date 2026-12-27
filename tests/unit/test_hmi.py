"""The operator screen without a network: who may press, and what goes first."""

import asyncio
import json
import logging
import tempfile
import time
import unittest
from collections.abc import Sequence
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

import httpx

from common import modbus, passes
from common.chain import read_records
from common.keys import ensure_keys, private_key
from common.site import Site
from hmi import __main__ as hmi


class ScreenTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.data = Path(self.enterContext(tempfile.TemporaryDirectory()))
        ensure_keys(self.data)
        self.site, log = Site.load(), logging.getLogger("test_hmi")
        log.disabled = True
        self.sent: list[tuple[int, tuple[int, ...]]] = []  # what reached the proxy, in this order
        self.records_then: list[int] = []                  # how many records there were at that moment
        self.gate = asyncio.Event()                        # while it is closed, commands do not get through
        self.gate.set()
        pages: list[Any] = []

        async def web(app: Any, _host: str, _port: int) -> None:
            pages.append(app)

        def spawn(work: Any) -> None:
            work.close()  # these tests do not need the readings

        async def write(link: modbus.Client, address: int, values: Sequence[int]) -> None:
            if (address, tuple(values)) != STOP:
                await self.gate.wait()
            self.records_then.append(len(self.records()))
            self.sent.append((address, tuple(values)))

        self.enterContext(mock.patch.object(modbus.Client, "write", write))
        service: Any = SimpleNamespace(site=self.site, data=self.data, log=log, token="t", web=web, on_stop=self.addCleanup,
                                       spawn=spawn, every=self.never, stop=asyncio.Event())
        await hmi.main(service)
        self.page, self.hacked = pages
        self.where = f"http://{self.site.browser_host}:{self.site.browser_port('hmi')}"
        self.http = httpx.AsyncClient(transport=httpx.ASGITransport(self.page, client=(self.site.browser_host, 50_000)),
                                      base_url=self.where)
        self.addAsyncCleanup(self.http.aclose)

    async def never(self, *_: Any) -> None:
        pass

    def records(self) -> list[dict[str, Any]]:
        return [e for _, e in read_records(self.data / "evidence" / "hmi") if e]

    async def press(self, path: str, body: str = "", *, roles: tuple[str, ...] = ("operator",), age: float = 0,
                    csrf: str = "right", origin: str | None = None) -> httpx.Response:
        signed = passes.issue(private_key(self.data, "pass"), "olga", "Olga", list(roles), "right", time.time() - age)
        return await self.http.post(path, content=body, headers={
            "cookie": f"{passes.COOKIE}={signed}", "x-csrf-token": csrf,
            "origin": origin or next(iter(self.site.web_origins))})

    async def start(self, **more: Any) -> httpx.Response:
        return await self.press("/hmi/command", '{"settings": {"burner_enable": 1}}', **more)

    async def stop(self, **more: Any) -> httpx.Response:
        return await self.press("/hmi/burner/stop", **more)


STOP, START = (1028, (0,)), (1028, (1,))


class StopFirst(ScreenTest):
    async def test_a_stop_passes_everything_that_waits(self) -> None:
        """The proxy is slow. Two starts are waiting when the operator presses stop."""
        self.gate.clear()
        waiting = [asyncio.ensure_future(self.start()) for _ in range(2)]
        await asyncio.sleep(0.05)
        self.assertEqual((await self.stop()).status_code, 200)
        self.assertEqual(self.sent, [STOP], "the stop did not wait for the others")
        self.gate.set()
        first, second = await asyncio.gather(*waiting)
        # The first was on its way already, and nobody can call it back. The proxy refuses it (see test_proxy.py).
        self.assertEqual((first.status_code, second.status_code), (200, 409))
        self.assertIn("stopped after this command", second.json()["message"])
        self.assertEqual(self.sent, [STOP, START], "the second never left")
        self.assertEqual((await self.start()).status_code, 200, "a new start is a new decision")

    async def test_a_stop_goes_out_before_the_paperwork(self) -> None:
        await self.start()
        await self.stop()
        self.assertEqual(self.sent, [START, STOP])
        self.assertEqual(self.records_then, [1, 1], "the start was recorded first, the stop was sent first")
        self.assertEqual([r["title"] for r in self.records()], ["Operator command"] * 2)


class WhoMayPress(ScreenTest):
    async def test_an_old_pass_can_stop_but_not_start(self) -> None:
        for age, start, stop in ((0, 200, 200), (passes.LIFETIME_S + 5, 401, 200),
                                 (passes.LIFETIME_S + passes.STOP_GRACE_S + 5, 401, 401)):
            with self.subTest(age=age):
                self.assertEqual((await self.start(age=age)).status_code, start)
                self.assertEqual((await self.stop(age=age)).status_code, stop)

    async def test_after_a_logout_the_pass_is_worth_nothing(self) -> None:
        self.assertEqual((await self.stop()).status_code, 200)
        passes.Ended(self.data).add(["right"])
        self.assertEqual((await self.stop()).status_code, 401)
        self.assertEqual((await self.start()).status_code, 401)

    async def test_refusals_are_recorded_but_cannot_fill_the_disk(self) -> None:
        for _ in range(20):
            self.assertEqual((await self.stop(roles=("analyst",))).status_code, 403)
        self.assertEqual((await self.stop(csrf="wrong")).status_code, 403)
        self.assertEqual((await self.stop(origin="http://evil.example")).status_code, 403)
        found = [(r["title"], r["user"], r["message"].split(": ")[1]) for r in self.records()]
        self.assertEqual(found, [("Not allowed", "olga", "Only an operator can do this."),
                                 ("Not allowed", "olga", "This request did not come from the Faultline page.")])
        self.assertEqual(self.sent, [])

    async def test_commands_that_make_no_sense(self) -> None:
        for settings in ({}, {"level_source": 1}, {"nonsense": 1}, {"pressure_sp": 10, "feed_manual": 5}, {"pressure_sp": 1e9},
                         {"pressure_sp": -1}, {"burner_enable": -1}, {"pressure_sp": 1e999}, {"pressure_sp": "high"}):
            text = json.dumps({"settings": settings}).replace("Infinity", "1e999")
            reply = await self.press("/hmi/command", text)
            self.assertEqual(reply.status_code, 422, settings)
        self.assertEqual(self.sent, [])

    async def test_the_hacked_screen_of_the_attack_range(self) -> None:
        """Its commands leave from the approved address, and nobody writes them down."""
        async with httpx.AsyncClient(
                transport=httpx.ASGITransport(self.hacked, client=(self.site.address("attack_lab", "attack"), 50_000)),
                base_url=f"http://{self.site.address('hmi', 'attack')}", headers={"authorization": "Bearer t"}) as attacker:
            for body in ("", "{}", '{"address": 70000, "values": [1]}', '{"address": 1024, "values": []}'):
                self.assertEqual((await attacker.post("/implant", content=body)).status_code, 422, body)
            self.assertEqual(self.sent, [])
            reply = await attacker.post("/implant", content='{"address": 1024, "values": [1600]}')
        self.assertEqual((reply.json(), self.sent), ({"accepted": True, "code": 0}, [(1024, (1600,))]))
        self.assertEqual(self.records(), [])

    async def test_the_record_says_what_was_really_sent(self) -> None:
        await self.press("/hmi/command", '{"settings": {"pressure_sp": 10.1234}}')
        self.assertEqual(self.sent, [(1024, (1012,))])
        self.assertIn("10.12 bar", self.records()[0]["message"])


class Banner(unittest.TestCase):
    def test_what_the_operator_is_told(self) -> None:
        normal = {"status": 0, "burner_enable": 1, "level": 50, "pressure": 10}
        for change, text in (({}, "All normal"), ({"status": 2}, "The controller is starting"), ({"status": 1}, "Boiler tripped"),
                             ({"burner_enable": 0}, "Burner stopped"), ({"level": 30}, "Check level and pressure")):
            self.assertEqual(hmi.banner({**normal, **change})["text"], text)
        self.assertEqual(hmi.banner(None)["text"], "No connection to the controller")


del ScreenTest  # only a base: without this line unittest would try to run it


if __name__ == "__main__":
    unittest.main()
