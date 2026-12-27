"""The Modbus parser and server. Anything unclear must be refused."""

import asyncio
import random
import unittest

from common import modbus as m

SEED = 20261227
PORT = 15502


class Codec(unittest.TestCase):
    def test_known_bytes(self) -> None:
        """The example from the comment in common/modbus.py: pressure 16.00 bar."""
        pdu = m.write_request(1024, [1600])
        self.assertEqual(m.Frame(1, 1, pdu).encode().hex(" "), "00 01 00 00 00 06 01 06 04 00 06 40")
        self.assertEqual(m.parse_request(pdu).writes, {1024: 1600})

    def test_round_trip(self) -> None:
        r = random.Random(SEED)
        for _ in range(2000):
            address, values = r.randrange(65000), [r.randrange(65536) for _ in range(r.randint(1, 123))]
            self.assertEqual(m.parse_request(m.write_request(address, values)).writes,
                             {address + i: v for i, v in enumerate(values)})
            q = m.parse_request(m.read_request(address, r.randint(1, 125)))
            self.assertTrue(q.is_read and not q.is_write)

    def test_refuses_what_does_not_add_up(self) -> None:
        bad = {"empty": "", "read 0 registers": "0300000000", "read 126 registers": "030000007e", "too short": "0304",
               "extra byte": "03000000010a", "past the end": "03ffff0002", "wrong byte count": "10040000020300010002",
               "missing values": "1004000002040001", "write 0 registers": "100400000000"}
        for name, text in bad.items():
            with self.subTest(name), self.assertRaises(m.BadFrame):
                m.parse_request(bytes.fromhex(text))

    def test_random_bytes_never_crash_it(self) -> None:
        r, accepted = random.Random(SEED), 0
        for _ in range(100_000):
            data = r.randbytes(r.randint(0, 20))
            try:
                request = m.parse_request(data)
            except m.BadFrame:
                continue
            accepted += 1
            if request.count:  # whatever is accepted must mean exactly these bytes
                again = (m.write_request(request.address, request.values) if request.is_write
                         else m.read_request(request.address, request.count, request.function))
                self.assertEqual(m.parse_request(again).addresses, request.addresses)
        self.assertGreater(accepted, 0)


class OverTheNetwork(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.memory = dict.fromkeys(range(100), 7)

        def handler(request: m.Request) -> list[int]:
            if request.is_write:
                self.memory.update(request.writes)
                return []
            if not all(a in self.memory for a in request.addresses):
                raise m.ModbusError(m.ILLEGAL_ADDRESS)
            return [self.memory[a] for a in request.addresses]

        self.server = await m.serve("127.90.0.1", PORT, frozenset({"127.90.0.2"}), handler)
        self.client = m.Client("127.90.0.1", PORT, "127.90.0.2")

    async def asyncTearDown(self) -> None:
        await self.client.close()
        self.server.close()

    async def raw(self, source: str = "127.90.0.2") -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        return await asyncio.open_connection("127.90.0.1", PORT, local_addr=(source, 0))

    async def test_read_write_and_exceptions(self) -> None:
        await self.client.write(5, [1, 2])
        self.assertEqual(await self.client.read(4, 4), (7, 1, 2, 7))
        with self.assertRaises(m.ModbusError) as e:
            await self.client.read(500, 1)
        self.assertEqual(e.exception.code, m.ILLEGAL_ADDRESS)

    async def test_a_stranger_gets_no_answer(self) -> None:
        reader, writer = await self.raw("127.90.0.3")
        writer.write(m.Frame(1, 1, m.read_request(0, 1)).encode())
        with self.assertRaises((asyncio.IncompleteReadError, ConnectionError)):
            await asyncio.wait_for(reader.readexactly(1), 2)
        writer.close()

    async def test_split_and_joined_messages(self) -> None:
        reader, writer = await self.raw()
        two = m.Frame(1, 1, m.read_request(0, 1)).encode() + m.Frame(2, 1, m.read_request(1, 1)).encode()
        for i in range(len(two)):  # one byte at a time
            writer.write(two[i:i + 1])
            await writer.drain()
        answers = [await m.read_frame(reader) for _ in range(2)]
        self.assertEqual([f.transaction for f in answers if f], [1, 2])
        writer.write(two)  # both at once
        answers = [await m.read_frame(reader) for _ in range(2)]
        self.assertEqual([f.transaction for f in answers if f], [1, 2])
        writer.close()

    async def test_the_first_message_after_a_restart_arrives(self) -> None:
        """The other side was restarted. Our old connection is dead, and only this message notices it."""
        calls = 0

        async def hangs_up_after_one(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            nonlocal calls
            calls += 1
            if (frame := await m.read_frame(reader)) and answers:
                writer.write(m.Frame(frame.transaction, 1, m.reply_for(m.parse_request(frame.pdu))).encode())
            await m.close(writer)

        answers = True
        server = await asyncio.start_server(hangs_up_after_one, "127.90.0.4", PORT)
        client = m.Client("127.90.0.4", PORT, "127.90.0.2")
        for value in (1, 0):
            await client.write(5, [value])
            await asyncio.sleep(0.05)
        self.assertEqual(calls, 2)
        answers = False
        with self.assertRaises(m.ModbusError) as e:
            await client.write(5, [0])
        self.assertEqual((e.exception.code, calls), (m.NO_REPLY, 3), "a new connection that fails is not repeated")
        server.close()

    async def test_a_reply_that_makes_no_sense_counts_as_no_reply(self) -> None:
        """A broken or hacked device. Its caller must get the error it is prepared for, or it would crash."""
        replies: list[bytes] = []

        async def device(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            while frame := await m.read_frame(reader):
                writer.write(m.Frame(frame.transaction, 1, replies.pop()).encode())
            await m.close(writer)

        server = await asyncio.start_server(device, "127.90.0.5", PORT)
        client = m.Client("127.90.0.5", PORT, "127.90.0.2")
        for what, question, reply in (
                ("another function", m.read_request(5, 1), b"\x04\x02\x00\x07"),
                ("two values, asked for one", m.read_request(5, 1), b"\x03\x04\x00\x07\x00\x07"),
                ("another value written", m.write_request(5, [1]), m.write_request(5, [2]))):
            replies.append(reply)
            with self.subTest(what), self.assertRaises(m.ModbusError) as e:
                await client.request(question)
            self.assertEqual(e.exception.code, m.NO_REPLY)
        await client.close()
        server.close()

    async def test_garbage_closes_the_connection(self) -> None:
        reader, writer = await self.raw()
        writer.write(b"GET / HTTP/1.1\r\n\r\n")
        self.assertIsNone(await asyncio.wait_for(m.read_frame(reader), 2))
        writer.close()

    async def test_a_message_has_to_be_finished(self) -> None:
        half = m.Frame(1, 1, m.read_request(0, 1)).encode()[:9]
        for hang_up, problem in ((False, "not finished in time"), (True, "closed in the middle")):
            reader = asyncio.StreamReader()
            reader.feed_data(half)
            if hang_up:
                reader.feed_eof()
            with self.subTest(problem), self.assertRaisesRegex(m.BadFrame, problem) as e:
                await m.read_frame(reader, 0.05)
            self.assertEqual(e.exception.raw, half, "what did arrive is kept")

    async def test_other_units_and_functions(self) -> None:
        reader, writer = await self.raw()
        writer.write(m.Frame(1, 9, m.read_request(0, 1)).encode())  # for another unit: not our business
        writer.write(m.Frame(2, 1, b"\x07").encode())
        reply = await m.read_frame(reader)
        self.assertEqual(reply, m.Frame(2, 1, m.exception_reply(7, m.ILLEGAL_FUNCTION)))
        writer.close()


if __name__ == "__main__":
    unittest.main()
