"""Reads the capture files that Faultline writes."""

from __future__ import annotations

import struct
from collections.abc import Iterator
from dataclasses import dataclass
from ipaddress import IPv4Address
from pathlib import Path

MAGIC, RAW_IP = 0xA1B2C3D4, 101


@dataclass(frozen=True)
class Packet:
    time: float
    source: tuple[str, int]
    target: tuple[str, int]
    payload: bytes


def read_pcap(path: Path) -> Iterator[Packet]:
    """Yield the packets of a capture. Stops at a half-written packet at the end."""
    data = path.read_bytes()
    if len(data) < 24 or struct.unpack_from("<I", data)[0] != MAGIC or struct.unpack_from("<I", data, 20)[0] != RAW_IP:
        raise ValueError(f"{path.name} is not a capture written by Faultline")
    at = 24
    while at + 16 <= len(data):
        seconds, micros, size, _ = struct.unpack_from("<IIII", data, at)
        packet = data[at + 16:at + 16 + size]
        if len(packet) < size:
            return
        try:
            ip = (packet[0] & 15) * 4
            source_port, target_port = struct.unpack_from(">HH", packet, ip)
            start = ip + (packet[ip + 12] >> 4) * 4
        except (IndexError, struct.error):
            raise ValueError(f"the packet at byte {at} of {path.name} makes no sense") from None
        yield Packet(seconds + micros / 1e6, (str(IPv4Address(packet[12:16])), source_port),
                     (str(IPv4Address(packet[16:20])), target_port), packet[start:])
        at += 16 + size
