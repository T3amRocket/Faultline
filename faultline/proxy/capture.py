"""Packet captures for Wireshark, one per incident.

Faultline writes these from the bytes it received and sent itself. The Modbus
content and the times are exact. The network headers around it are rebuilt, so
this is Faultline's own record and not a tap on the wire. The file says so in the
evidence list too.

A ring buffer always holds the last two minutes. When an alert comes, the capture
starts with that history, so it also shows what led up to the incident. A patient
lie is almost a minute old before anybody notices it.

The hash is taken from the bytes on their way to the disk. So a file that somebody
changes while it is still being written shows up as changed, too.
"""

from __future__ import annotations

import hashlib
import ipaddress
import shutil
import struct
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from forensics.pcap import read_pcap

BEFORE_S, AFTER_S, LONGEST_S = 120.0, 30.0, 600.0
MOST_PACKETS = 50_000        # so that a flood cannot fill the memory...
KEEP_FREE = 1_000_000_000    # ...or the disk: the evidence chain needs its last gigabyte more
LINKTYPE_RAW = 101           # packets start with the IP header
# magic, version 2.4, time zone, accuracy, longest packet, link type
HEADER = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, LINKTYPE_RAW)
PSH_ACK = 0x18

Endpoint = tuple[str, int]


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


@dataclass
class Capture:
    """One capture that is not finished yet. Until then its file name ends with ".part"."""

    path: Path
    first: float
    last_alert: float
    packets: int = 0
    last: float = 0.0
    size: int = 0
    sha256: Any = field(default_factory=hashlib.sha256)

    @property
    def part(self) -> Path:
        return self.path.with_name(self.path.name + ".part")


@dataclass
class Recorder:
    folder: Path
    ring: deque[tuple[float, bytes]] = field(default_factory=lambda: deque(maxlen=MOST_PACKETS))
    sequence: dict[tuple[Endpoint, Endpoint], int] = field(default_factory=dict)
    open: Capture | None = None
    buffer: list[bytes] = field(default_factory=list)

    def see(self, source: Endpoint, target: Endpoint, payload: bytes, now: float) -> None:
        """Remember one message."""
        packet = self._packet(source, target, payload)
        self.ring.append((now, packet))
        while now - self.ring[0][0] > BEFORE_S:
            self.ring.popleft()
        if self.open:
            self._write(now, packet)

    def alert(self, name: str, now: float) -> None:
        """Start a capture, or keep the current one running. This never touches the disk."""
        if self.open:
            self.open.last_alert = now
            return
        self.open = Capture(self.folder / f"{name}.pcap", self.ring[0][0] if self.ring else now, now)
        self.buffer = [HEADER]
        for when, packet in self.ring:
            self._write(when, packet)

    def tick(self, now: float, stopping: bool = False) -> dict[str, Any] | None:
        """Write to disk, and finish the file when things have been quiet. Returns its details then.

        After an OSError nothing is lost, and the next call tries again.
        """
        c = self.open
        if c is None:
            return None
        self.folder.mkdir(parents=True, exist_ok=True)
        full = shutil.disk_usage(self.folder).free < KEEP_FREE
        if full and not c.size:
            self.open = None
            raise OSError("no capture was made, because the disk is almost full")
        block = b"".join(self.buffer)
        with c.part.open("r+b" if c.size else "wb") as f:
            f.seek(c.size)  # if the last try stopped in the middle, this writes over it
            f.write(block)
        c.size += len(block)
        c.sha256.update(block)
        self.buffer.clear()
        if not (stopping or full or now - c.last_alert >= AFTER_S or now - c.first >= LONGEST_S):
            return None
        c.part.replace(c.path)
        self.open = None
        # The next capture does not reach back past this one's last alert. A replay that starts in the middle
        # of a lie takes it for the truth. After the alert, the sealed records say how things stood.
        while self.ring and self.ring[0][0] < c.last_alert + 0.01:
            self.ring.popleft()
        return {"file": c.path.name, "packets": c.packets, "size": c.size, "sha256": c.sha256.hexdigest(),
                "from_ms": round(c.first * 1000), "to_ms": round((c.last or now) * 1000)}

    def leftovers(self) -> Iterator[dict[str, Any]]:
        """Finish the captures that were still open when Faultline was killed."""
        for part in sorted(self.folder.glob("*.pcap.part")):
            path = part.with_name(part.name.removesuffix(".part"))
            try:
                data = part.read_bytes()
                packets = list(read_pcap(part)) if data else []
                part.replace(path)
            except (OSError, ValueError):
                continue  # it stays as it is, and the next start tries again
            first, last = (packets[0].time, packets[-1].time) if packets else (0, 0)
            yield {"file": path.name, "packets": len(packets), "size": len(data),
                   "sha256": hashlib.sha256(data).hexdigest(), "from_ms": round(first * 1000), "to_ms": round(last * 1000)}

    def _write(self, when: float, packet: bytes) -> None:
        assert self.open is not None
        if len(self.buffer) > 2 * MOST_PACKETS:
            return  # the disk does not take them at the moment
        self.buffer.append(struct.pack("<IIII", int(when), int(when % 1 * 1e6), len(packet), len(packet)) + packet)
        self.open.packets += 1
        self.open.last = when

    def _packet(self, source: Endpoint, target: Endpoint, payload: bytes) -> bytes:
        """Wrap the message in IP and TCP headers, with sequence numbers Wireshark can follow."""
        sent = self.sequence.get((source, target), 1)
        received = self.sequence.get((target, source), 1)
        self.sequence[source, target] = (sent + len(payload)) % 2**32
        if len(self.sequence) > 2000:  # old connections
            for old in list(self.sequence)[:1000]:
                del self.sequence[old]
        a, b = ipaddress.ip_address(source[0]).packed, ipaddress.ip_address(target[0]).packed
        size = 20 + len(payload)
        tcp = struct.pack(">HHIIBBHHH", source[1], target[1], sent, received, 5 << 4, PSH_ACK, 65535, 0, 0) + payload
        tcp_sum = checksum(a + b + struct.pack(">BBH", 0, 6, size) + tcp)
        tcp = tcp[:16] + struct.pack(">H", tcp_sum) + tcp[18:]
        ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + size, 0, 0x4000, 64, 6, 0, a, b)
        return ip[:10] + struct.pack(">H", checksum(ip)) + ip[12:] + tcp
