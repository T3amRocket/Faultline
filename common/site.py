"""The site map: which device lives where, and who may talk to whom.

Without Docker there are no separate networks, so every service checks the
caller's address against the conduits in config/site.yaml before it reads
anything. This simulates network zones. It is not real isolation: another
program on this computer could borrow an address. docs/THREAT_MODEL.md says so.
"""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
from typing import Any, cast

import yaml

ROOT = Path(__file__).resolve().parent.parent
CONFIG = ROOT / "config"


def load_yaml(path: Path) -> Any:
    with path.open(encoding="utf-8") as f:
        return yaml.safe_load(f)


@dataclass(frozen=True)
class Conduit:
    zone: str
    source: str
    target: str
    service: str


class Site:
    """Answers "what is the address of X?" and "may X call Y?"."""

    def __init__(self, raw: dict[str, Any], base: str | None = None, modbus_port: int | None = None,
                 browser_offset: int = 0):
        self.raw = raw
        self.base = base or raw["base"]
        self.modbus_port = modbus_port or raw["modbus_port"]
        self.browser_offset = browser_offset
        if not ipaddress.ip_address(f"{self.base}.0.1").is_loopback:
            raise ValueError(f"the site must use loopback addresses, not {self.base}")
        self.conduits = [Conduit(c["zone"], c["from"], c["to"], c["service"]) for c in raw["conduits"]]

    @classmethod
    def load(cls) -> Site:
        """Read config/site.yaml. Tests change the base and ports through the environment."""
        return cls(
            load_yaml(CONFIG / "site.yaml"),
            base=os.environ.get("FAULTLINE_BASE"),
            modbus_port=int(os.environ.get("FAULTLINE_MODBUS_PORT", 0)) or None,
            browser_offset=int(os.environ.get("FAULTLINE_PORT_OFFSET", 0)),
        )

    @property
    def zones(self) -> dict[str, dict[str, Any]]:
        return cast(dict[str, dict[str, Any]], self.raw["zones"])

    @property
    def hosts(self) -> dict[str, dict[str, int]]:
        return cast(dict[str, dict[str, int]], self.raw["hosts"])

    def address(self, host: str, zone: str) -> str:
        return f"{self.base}.{self.zones[zone]['net']}.{self.hosts[host][zone]}"

    def port(self, service: str) -> int:
        return self.modbus_port if service == "modbus" else self.raw["service_ports"][service]

    def callers(self, target: str, zone: str, service: str) -> frozenset[str]:
        """Addresses that may open this service. This is the whole firewall."""
        return frozenset(
            self.address(c.source, c.zone)
            for c in self.conduits
            if (c.target, c.zone, c.service) == (target, zone, service)
        )

    @cached_property
    def names(self) -> dict[str, str]:
        """Address -> device name, for example 127.10.1.10 -> hmi."""
        return {self.address(h, z): h for h, zones in self.hosts.items() for z in zones}

    def name_of(self, address: str) -> str:
        return self.names.get(address, "unknown")

    def label(self, host: str) -> str:
        return str(self.raw["labels"].get(host, host))

    # What the browser opens
    @property
    def browser_host(self) -> str:
        return str(self.raw["browser"]["host"])

    def browser_port(self, page: str) -> int:
        return int(self.raw["browser"][page]) + self.browser_offset

    @cached_property
    def web_origins(self) -> frozenset[str]:
        port = self.browser_port("web")
        return frozenset({f"http://{self.browser_host}:{port}", f"http://localhost:{port}"})


def data_dir() -> Path:
    """Where the running system keeps its files. Git ignores this folder."""
    path = Path(os.environ.get("FAULTLINE_DATA", ROOT / "data"))
    path.mkdir(parents=True, exist_ok=True)
    return path
