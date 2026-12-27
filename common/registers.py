"""The register map from config/registers.yaml, and scaling both ways."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache

from common.site import CONFIG, load_yaml


@dataclass(frozen=True)
class Register:
    name: str
    address: int
    scale: int
    unit: str
    writer: str = ""
    label: str = ""
    words: tuple[str, ...] = ()

    def encode(self, value: float) -> int:
        """Real value to register. Values that do not fit are held at the edge."""
        return max(0, min(65535, round(value * self.scale)))

    def decode(self, raw: int) -> float:
        return raw / self.scale

    def say(self, value: float) -> str:
        """The value for people: "16 bar", or "manual" instead of 1."""
        if self.words and value in range(len(self.words)):
            return self.words[int(value)]
        return f"{value:g} {self.unit}".strip()


class RegisterMap:
    def __init__(self, entries: Mapping[str, Mapping[str, object]]):
        self.by_name = {name: Register(name=name, **e) for name, e in entries.items()}  # type: ignore[arg-type]
        self.by_address = {r.address: r for r in self.by_name.values()}
        if len(self.by_address) != len(self.by_name):
            raise ValueError("two registers share one address")

    def __getitem__(self, name: str) -> Register:
        return self.by_name[name]

    def addresses(self) -> list[int]:
        return sorted(self.by_address)

    def encode_block(self, values: Mapping[str, float]) -> list[int]:
        """Encode registers that sit next to each other, in address order."""
        regs = sorted((self.by_name[n] for n in values), key=lambda r: r.address)
        if [r.address for r in regs] != list(range(regs[0].address, regs[0].address + len(regs))):
            raise ValueError("these registers are not next to each other")
        return [r.encode(values[r.name]) for r in regs]

    def decode_block(self, start: int, raw: Sequence[int]) -> dict[str, float]:
        return {
            self.by_address[start + i].name: self.by_address[start + i].decode(v)
            for i, v in enumerate(raw)
            if start + i in self.by_address
        }


@lru_cache
def _maps() -> dict[str, RegisterMap]:
    return {name: RegisterMap(entries) for name, entries in load_yaml(CONFIG / "registers.yaml").items()}


def plc_registers() -> RegisterMap:
    return _maps()["plc"]


def field_inputs() -> RegisterMap:
    return _maps()["field_input"]


def field_holdings() -> RegisterMap:
    return _maps()["field_holding"]
