"""Modbus/TCP: message format, a small server and a small client.

A message is a 7-byte header, then a function code, then data. All numbers are
big-endian. Setting pressure to 16.00 bar looks like this:

    00 01  00 00  00 06  01  06  04 00  06 40
     ID    proto  length unit code addr  value

The parser is strict on purpose. Anything it does not fully understand is
refused, because a proxy that guesses can be tricked.
"""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import struct
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass, field

READ_HOLDING, READ_INPUT, WRITE_ONE, WRITE_MANY = 3, 4, 6, 16
READS, WRITES = (READ_HOLDING, READ_INPUT), (WRITE_ONE, WRITE_MANY)
FUNCTION_NAMES = {3: "Read holding registers", 4: "Read input registers", 6: "Write one register",
                  16: "Write several registers", 1: "Read coils", 2: "Read discrete inputs",
                  5: "Write one coil", 15: "Write several coils", 43: "Read device identification"}

# Exception codes from the Modbus specification
ILLEGAL_FUNCTION, ILLEGAL_ADDRESS, ILLEGAL_VALUE, DEVICE_FAILURE, DEVICE_BUSY, NO_REPLY = 1, 2, 3, 4, 6, 11
EXCEPTION_NAMES = {1: "illegal function", 2: "illegal data address", 3: "illegal data value",
                   4: "server device failure", 6: "server device busy", 11: "gateway target failed to respond"}

HEADER = struct.Struct(">HHHB")
MAX_PDU = 253


class BadFrame(Exception):
    """The bytes are not a valid Modbus message. The connection must close,
    because nobody can tell where the next message starts. `raw` is what arrived."""

    def __init__(self, problem: str, raw: bytes = b""):
        super().__init__(problem)
        self.raw = raw


class ModbusError(Exception):
    """A proper Modbus exception reply."""

    def __init__(self, code: int):
        super().__init__(f"Modbus exception {code}: {EXCEPTION_NAMES.get(code, 'unknown')}")
        self.code = code


@dataclass(frozen=True)
class Request:
    """A decoded request. For unknown function codes only `function` is set."""

    function: int
    address: int = 0
    count: int = 0
    values: tuple[int, ...] = ()

    @property
    def is_write(self) -> bool:
        return self.function in WRITES

    @property
    def is_read(self) -> bool:
        return self.function in READS

    @property
    def addresses(self) -> range:
        return range(self.address, self.address + self.count)

    @property
    def writes(self) -> dict[int, int]:
        return dict(zip(self.addresses, self.values, strict=True)) if self.is_write else {}


# ---------------------------------------------------------------- requests

def parse_request(pdu: bytes) -> Request:
    """Decode a request. Raises BadFrame if the length or counts are wrong."""
    if not 1 <= len(pdu) <= MAX_PDU:
        raise BadFrame("empty or oversized message")
    function = pdu[0]
    if function in READS:
        if len(pdu) != 5:
            raise BadFrame("a read request must be 5 bytes")
        address, count = struct.unpack(">HH", pdu[1:])
        if not 1 <= count <= 125:
            raise BadFrame("a read must ask for 1 to 125 registers")
        _check_range(address, count)
        return Request(function, address, count)
    if function == WRITE_ONE:
        if len(pdu) != 5:
            raise BadFrame("a single write must be 5 bytes")
        address, value = struct.unpack(">HH", pdu[1:])
        return Request(function, address, 1, (value,))
    if function == WRITE_MANY:
        if len(pdu) < 6:
            raise BadFrame("a multiple write is too short")
        address, count, size = struct.unpack(">HHB", pdu[1:6])
        if not 1 <= count <= 123 or size != count * 2 or len(pdu) != 6 + size:
            raise BadFrame("the counts in a multiple write do not match its length")
        _check_range(address, count)
        return Request(function, address, count, struct.unpack(f">{count}H", pdu[6:]))
    if function == 0 or function >= 0x80:
        raise BadFrame("not a request function code")
    return Request(function)


def _check_range(address: int, count: int) -> None:
    if address + count > 65536:
        raise BadFrame("the message runs past the last register")


def read_request(address: int, count: int, function: int = READ_HOLDING) -> bytes:
    return struct.pack(">BHH", function, address, count)


def write_request(address: int, values: Sequence[int]) -> bytes:
    """One value uses function code 6, several use 16."""
    if len(values) == 1:
        return struct.pack(">BHH", WRITE_ONE, address, values[0])
    return struct.pack(f">BHHB{len(values)}H", WRITE_MANY, address, len(values), len(values) * 2, *values)


# ----------------------------------------------------------------- replies

def exception_reply(function: int, code: int) -> bytes:
    return bytes([function | 0x80, code])


def reply_for(request: Request, values: Sequence[int] = ()) -> bytes:
    if request.is_read:
        return struct.pack(f">BB{len(values)}H", request.function, len(values) * 2, *values)
    if request.function == WRITE_ONE:
        return struct.pack(">BHH", WRITE_ONE, request.address, request.values[0])
    return struct.pack(">BHH", WRITE_MANY, request.address, request.count)


def parse_reply(request: Request, pdu: bytes) -> tuple[int, ...]:
    """Return the values of a read reply. Raises ModbusError for an exception reply."""
    if len(pdu) == 2 and pdu[0] == request.function | 0x80:
        raise ModbusError(pdu[1])
    if not pdu or pdu[0] != request.function:
        raise BadFrame("the reply does not match the request")
    if request.is_read:
        if len(pdu) != 2 + request.count * 2 or pdu[1] != request.count * 2:
            raise BadFrame("the reply has the wrong length")
        return struct.unpack(f">{request.count}H", pdu[2:])
    if pdu != reply_for(request):
        raise BadFrame("the write reply does not echo the request")
    return ()


# ----------------------------------------------------------------- framing

@dataclass(frozen=True)
class Frame:
    transaction: int
    unit: int
    pdu: bytes

    def encode(self) -> bytes:
        return HEADER.pack(self.transaction, 0, len(self.pdu) + 1, self.unit) + self.pdu

    def request(self, unit: int) -> Request:
        """What this message asks for. It must be for this unit."""
        try:
            if self.unit != unit:
                raise BadFrame(f"unit {self.unit} does not exist here")
            return parse_request(self.pdu)
        except BadFrame as e:
            raise BadFrame(str(e), self.encode()) from None


def parse_header(data: bytes) -> tuple[int, int, int]:
    """Return (transaction, bytes still to read, unit)."""
    transaction, protocol, length, unit = HEADER.unpack_from(data)
    if protocol != 0:
        raise BadFrame("the protocol number must be 0")
    if not 2 <= length <= MAX_PDU + 1:
        raise BadFrame("the length field is out of range")
    return transaction, length - 1, unit


def parse_frame(data: bytes) -> Frame:
    """One whole message that was captured."""
    if len(data) < HEADER.size or len(data) < HEADER.size + parse_header(data)[1]:
        raise BadFrame("this is only a part of a message", data)
    transaction, _, unit = parse_header(data)
    return Frame(transaction, unit, data[HEADER.size:])


async def read_frame(reader: asyncio.StreamReader, finish_within: float = 5.0) -> Frame | None:
    """Read exactly one message. Returns None when the other side has closed.

    TCP is a stream: one read can hold half a message or three. So read 7 bytes,
    then exactly the length they announce. Waiting for a new message is fine.
    Starting one and not finishing it is not.
    """
    data = await reader.read(1)
    if not data:
        return None

    async def read_until(size: int) -> None:
        nonlocal data
        while len(data) < size:
            more = await reader.read(size - len(data))
            if not more:
                raise BadFrame("the connection closed in the middle of a message")
            data += more

    try:
        async with asyncio.timeout(finish_within):
            await read_until(HEADER.size)
            transaction, size, unit = parse_header(data)
            await read_until(HEADER.size + size)
    except TimeoutError:
        raise BadFrame("the message was started but not finished in time", data) from None
    except BadFrame as e:
        raise BadFrame(str(e), data) from None
    return Frame(transaction, unit, data[HEADER.size:])


async def close(writer: asyncio.StreamWriter) -> None:
    writer.close()
    with contextlib.suppress(Exception):
        await writer.wait_closed()


# ------------------------------------------------------------------ server

Handler = Callable[[Request], Sequence[int] | Awaitable[Sequence[int]]]


async def serve(host: str, port: int, allowed: Iterable[str], handler: Handler, unit: int = 1) -> asyncio.Server:
    """A plain Modbus server for the boiler, the gateway and the PLC.

    `handler` gets a Request and returns the values of a read (or nothing for a
    write). It raises ModbusError to refuse.
    """
    allowed = frozenset(allowed)

    async def client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if writer.get_extra_info("peername")[0] not in allowed:
                return  # not on the site map: hang up without a word
            while frame := await read_frame(reader):
                if frame.unit != unit:
                    continue
                request = parse_request(frame.pdu)
                try:
                    if not (request.is_read or request.is_write):
                        raise ModbusError(ILLEGAL_FUNCTION)
                    result = handler(request)
                    pdu = reply_for(request, await result if isinstance(result, Awaitable) else result)
                except ModbusError as e:
                    pdu = exception_reply(request.function, e.code)
                writer.write(Frame(frame.transaction, unit, pdu).encode())
                await writer.drain()
        except (BadFrame, ConnectionError):
            pass
        finally:
            await close(writer)

    return await asyncio.start_server(client, host, port)


# ------------------------------------------------------------------ client

@dataclass
class Client:
    """A Modbus client with one connection that repairs itself.

    `source` is the device's own address, so the other side knows who is calling.
    `tap` sees every message in both directions (used for packet captures).
    """

    host: str
    port: int
    source: str
    timeout: float = 1.0
    unit: int = 1
    tap: Callable[[bool, tuple[str, int], tuple[str, int], bytes], None] | None = None
    _ids: itertools.count[int] = field(default_factory=lambda: itertools.count(1), repr=False)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)
    _link: tuple[asyncio.StreamReader, asyncio.StreamWriter] | None = field(default=None, repr=False)

    async def send(self, pdu: bytes) -> bytes:
        """Send raw bytes and return the raw reply. One request at a time."""
        async with self._lock:
            old = self._link is not None
            try:
                return await self._exchange(pdu)
            except ConnectionError:
                # An old connection may be dead because the other side was restarted, and nobody
                # notices before the next message. That could be a burner stop, so try once more
                # on a new connection. Writing the same values twice does no harm.
                if not old:
                    raise
                return await self._exchange(pdu)

    async def _exchange(self, pdu: bytes) -> bytes:
        try:
            async with asyncio.timeout(self.timeout):
                if self._link is None:
                    self._link = await asyncio.open_connection(self.host, self.port, local_addr=(self.source, 0))
                reader, writer = self._link
                transaction = next(self._ids) % 65536
                message = Frame(transaction, self.unit, pdu).encode()
                self._see(True, writer, message)
                writer.write(message)
                await writer.drain()
                while True:
                    frame = await read_frame(reader, self.timeout)
                    if frame is None:
                        raise ConnectionError("the device closed the connection")
                    self._see(False, writer, frame.encode())
                    if frame.transaction == transaction:  # skip late replies to older requests
                        return frame.pdu
        except BaseException:
            # After any error the stream may be out of step, so start afresh.
            await self._drop()
            raise

    def _see(self, outgoing: bool, writer: asyncio.StreamWriter, message: bytes) -> None:
        if self.tap:
            self.tap(outgoing, writer.get_extra_info("sockname")[:2], writer.get_extra_info("peername")[:2], message)

    async def request(self, pdu: bytes) -> tuple[int, ...]:
        """Send and decode. Any failure to get an answer that makes sense becomes exception 11."""
        try:
            return parse_reply(parse_request(pdu), await self.send(pdu))
        except (OSError, TimeoutError, BadFrame):
            raise ModbusError(NO_REPLY) from None

    async def read(self, address: int, count: int, function: int = READ_HOLDING) -> tuple[int, ...]:
        return await self.request(read_request(address, count, function))

    async def write(self, address: int, values: Sequence[int]) -> None:
        await self.request(write_request(address, values))

    async def _drop(self) -> None:
        if self._link:
            link, self._link = self._link, None
            link[1].close()

    async def close(self) -> None:
        async with self._lock:
            await self._drop()
