"""What every service shares: repeated work, and a loud end when something breaks."""

import asyncio
import logging
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from common.service import Guard, Service


class ServiceTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(mock.patch.dict("os.environ", {"FAULTLINE_DATA": folder}))
        self.service, self.turns = Service("test_service"), 0
        self.service.log.handlers.pop()  # nothing on the screen
        for handler in self.service.log.handlers:
            self.addCleanup(handler.close)
        self.log = Path(folder) / "logs" / "test_service.log"

    async def test_one_failure_is_forgiven(self) -> None:
        async def work() -> None:
            self.turns += 1
            if self.turns % 10:  # nine failures in a row, then a good turn, again and again
                raise PermissionError("a virus scanner reads the file right now")
            if self.turns == 30:
                self.service.stop.set()

        await self.service.every(0, work)
        self.assertEqual(self.turns, 30)
        self.assertIn("a virus scanner", self.log.read_text(encoding="utf-8"))

    async def test_ten_failures_in_a_row_end_the_service(self) -> None:
        async def work() -> None:
            self.turns += 1
            raise OSError("the disk is gone")

        self.service.spawn(self.service.every(0, work))
        await asyncio.wait_for(self.service.stop.wait(), 5)  # the launcher starts it afresh then
        self.assertEqual(self.turns, 10)

    async def test_late_turns_do_not_pile_up(self) -> None:
        started = []

        async def work() -> None:
            started.append(time.perf_counter())
            await asyncio.sleep(0.5 if len(started) == 1 else 0)
            if len(started) == 5:
                self.service.stop.set()

        # Before Python 3.13, the clock on Windows moves in steps of about 16 ms. The beat must be much longer than that.
        await self.service.every(0.1, work)
        pauses = [b - a for a, b in zip(started[1:], started[2:], strict=False)]
        self.assertGreater(min(pauses), 0.05, "after a slow turn, the missed ones are skipped")

    async def test_it_does_not_hang_up_before_our_own_clients_do(self) -> None:
        async def app(_scope: Any, _receive: Any, send: Any) -> None:
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"0")]})
            await send({"type": "http.response.body", "body": b""})

        await self.service.web(app, "127.0.0.1", 0)
        port = next(iter(self.service.servers)).servers[0].sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        for pause in (0, 6):  # httpx keeps an unused connection for 5 seconds
            await asyncio.sleep(pause)
            writer.write(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n")
            answer = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
            self.assertTrue(answer.startswith(b"HTTP/1.1 200"), answer)
        writer.close()
        await self.service.finish()


class WhoMayCall(unittest.IsolatedAsyncioTestCase):
    async def answers(self, kind: str, caller: str = "127.10.4.1", token: str = "secret",
                      host: str = "127.0.0.1:8411") -> list[Any]:
        async def app(_scope: Any, _receive: Any, send: Any) -> None:
            await send("the app")

        sent: list[Any] = []
        scope = {"type": kind, "client": (caller, 50_000),
                 "headers": [(b"authorization", f"Bearer {token}".encode()), (b"host", host.encode())]}
        guard = Guard(app, {"127.10.4.1"}, "secret", {"127.0.0.1:8411"})
        await guard(scope, mock.AsyncMock(), mock.AsyncMock(side_effect=sent.append))
        return [s if isinstance(s, str) else s.get("status", s.get("code")) for s in sent]

    async def test_the_address_the_token_and_the_name(self) -> None:
        """The name matters because a hostile website can point its own name at 127.0.0.1."""
        for kind, refused in (("http", [403, None]), ("websocket", [1008])):
            with self.subTest(kind):
                self.assertEqual(await self.answers(kind), ["the app"])
                for wrong in ({"caller": "127.10.1.66"}, {"token": "guess"}, {"token": ""}, {"host": "evil.example"}):
                    self.assertEqual(await self.answers(kind, **wrong), refused, wrong)


if __name__ == "__main__":
    logging.disable()
    unittest.main()
