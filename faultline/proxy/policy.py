"""The security policy, and the checks that keep a bad one from being used."""

from __future__ import annotations

import hashlib
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from common.registers import plc_registers

Mode = Literal["off", "monitor", "protect"]
MAX_TEXT = 20_000


class PolicyError(ValueError):
    """The policy text cannot be used. The message is written for a person."""


class Part(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Device(Part):
    name: str
    rights: list[Literal["read", "write"]]


class Range(Part):
    start: int = Field(alias="from", ge=0, le=65535)
    end: int = Field(alias="to", ge=0, le=65535)

    def __contains__(self, address: int) -> bool:
        return self.start <= address <= self.end


class Scan(Part):
    window_s: float = Field(ge=1, le=300)
    max_addresses: int = Field(ge=16, le=1000)
    max_function_codes: int = Field(ge=1, le=20)
    max_exceptions: int = Field(ge=2, le=100)


class WriteRate(Part):
    window_s: float = Field(ge=1, le=300)
    max_writes: int = Field(ge=1, le=1000)


class Connections(Part):
    per_device: int = Field(ge=2, le=50)
    total: int = Field(ge=5, le=200)
    reserved_for_approved: int = Field(ge=2, le=100)


class Timing(Part):
    check_ms: int = Field(ge=20, le=200)
    frame_s: float = Field(ge=1, le=30)
    state_age_s: float = Field(ge=0.5, le=5)
    plc_reply_s: float = Field(ge=0.2, le=5)


class Estimator(Part):
    gain: float = Field(gt=0, le=1)
    threshold: float = Field(ge=1, le=20)
    hold_s: float = Field(ge=0.4, le=30)


class Physics(Part):
    model_error: float = Field(ge=0, le=0.3)
    fast: Estimator
    slow: Estimator


class Replay(Part):
    memory_s: float = Field(ge=30, le=3600)
    window_s: float = Field(ge=1, le=30)
    share: float = Field(ge=0.1, le=1)
    frozen_s: float = Field(ge=1, le=30)


class Consequence(Part):
    horizon_s: float = Field(ge=60, le=600)
    demand_spread: float = Field(ge=0, le=20)
    level_margin: float = Field(ge=0, le=10)
    pressure_margin: float = Field(ge=0, le=2)


class ResponseTimes(Part):
    untrusted_timeout_s: float = Field(ge=10, le=600)


class Learning(Part):
    enabled: bool
    consecutive: int = Field(ge=1, le=60)


class Policy(Part):
    name: str = Field(min_length=1, max_length=100)
    starting_mode: Mode
    devices: list[Device]
    function_codes: list[Literal[3, 4, 6, 16]]
    writable: Range
    protected: Range
    value_limits: dict[str, Annotated[list[float], Field(min_length=2, max_length=2)]]
    scan: Scan
    write_rate: WriteRate
    connections: Connections
    timing: Timing
    physics: Physics
    replay: Replay
    consequence: Consequence
    response: ResponseTimes
    learning: Learning

    @model_validator(mode="after")
    def _keep_the_safety_rules(self) -> Policy:
        """Some choices would switch protection off by accident. Refuse those."""
        registers = plc_registers()
        for register in registers.by_name.values():
            if register.writer == "faultline" and (register.address not in self.protected
                                                   or register.address in self.writable):
                raise ValueError(f"{register.name} ({register.address}) must stay protected: "
                                 "whoever writes it decides what the PLC believes")
            if register.address in self.writable and register.name not in self.value_limits:
                raise ValueError(f"{register.name} can be written, so it needs a value limit")
        if registers["burner_enable"].address not in self.writable or 6 not in self.function_codes:
            raise ValueError("operators must always be able to stop the burner")
        if not any("write" in d.rights for d in self.devices):
            raise ValueError("at least one device needs the write right, or nobody can stop the burner")
        for name, (low, high) in self.value_limits.items():
            if name not in registers.by_name:
                raise ValueError(f"unknown register in value_limits: {name}")
            if low > high:
                raise ValueError(f"the limits for {name} are the wrong way round")
        if self.connections.reserved_for_approved >= self.connections.total:
            raise ValueError("reserved connections must be fewer than the total")
        return self


class PlainYaml(yaml.SafeLoader):  # type: ignore[misc]  # PyYAML comes without type information
    """YAML without two of its tricks. People approve what they read, so the text must mean what it says."""

    def compose_node(self, parent: yaml.Node | None, index: Any) -> yaml.Node | None:
        if self.check_event(yaml.AliasEvent):  # twenty short lines of them can also stand for a billion settings
            raise PolicyError("YAML aliases (*name) are not allowed. Write the settings out.")
        return super().compose_node(parent, index)

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        names = [str(key.value) for key, _ in node.value]
        if len(set(names)) < len(names):  # YAML would silently take the last one
            twice = next(n for i, n in enumerate(names) if n in names[:i])
            raise PolicyError(f"this setting is there twice: {twice}")
        settings: dict[Any, Any] = super().construct_mapping(node, deep)
        return settings


def parse_policy(text: str, known_devices: frozenset[str] | None = None) -> Policy:
    if len(text) > MAX_TEXT:
        raise PolicyError("the policy is too long")
    try:
        raw = yaml.load(text, PlainYaml)  # nosec B506: PlainYaml is a SafeLoader
    except yaml.YAMLError as e:
        raise PolicyError(f"this is not valid YAML: {e}") from None
    except RecursionError:
        raise PolicyError("the settings are nested too deeply") from None
    if not isinstance(raw, dict):
        raise PolicyError("the policy must be a list of named settings")
    try:
        policy = Policy.model_validate(raw)
    except ValidationError as e:
        lines = [f"{'.'.join(map(str, p['loc'])) or 'policy'}: {p['msg'].removeprefix('Value error, ')}"
                 for p in e.errors()]
        raise PolicyError("\n".join(lines)) from None
    if known_devices is not None and (unknown := {d.name for d in policy.devices} - known_devices):
        raise PolicyError(f"not on the site map: {', '.join(sorted(unknown))}")
    return policy


def policy_hash(text: str) -> str:
    """Proves which policy was active. Any change to the text changes it."""
    return hashlib.sha256(text.replace("\r\n", "\n").encode()).hexdigest()
