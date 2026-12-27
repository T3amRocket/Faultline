"""The one event format. Rules, physics, people and the system all use it.

Measurements are stored as whole numbers with a scale (5025 with scale 100 means
50.25), so the hash in the evidence chain never depends on rounding.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["info", "warning", "critical"]
Action = Literal["logged", "warned", "blocked", "would_block", "contained"]
Layer = Literal["rules", "learning", "physics", "consequence", "response", "system", "person"]

# MITRE ATT&CK for ICS. T0855 and T0856 were replaced by the sub-techniques of
# T1692. Checked on attack.mitre.org on 27 December 2026.
TECHNIQUES = {
    "T1692.001": "Unauthorized Message: Command Message",
    "T1692.002": "Unauthorized Message: Reporting Message",
    "T0836": "Modify Parameter",
    "T0846": "Remote System Discovery",
}


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Measurement(Strict):
    label: str
    value: int
    scale: int = 1
    unit: str = ""


class SeenRequest(Strict):
    """What was attempted, including the raw bytes so others can check our parsing."""

    function: int
    address: int | None = None
    values: list[int] = []
    raw: str = ""


class Event(Strict):
    v: Literal[1] = 1
    time_ms: int
    time: str
    type: Literal["alert", "response", "system", "action", "capture"]
    layer: Layer
    severity: Severity
    action: Action
    rule: str = ""
    technique: str = ""
    source: str = ""                # address
    device: str = ""                # name from the site map
    title: str = Field(max_length=200)
    message: str = Field(max_length=2000)
    evidence: list[Measurement] = []
    request: SeenRequest | None = None
    mode: str = ""
    state: str = ""                 # does Faultline trust the readings, now that this has happened?
    policy: str = ""                # first part of the policy's hash
    took_us: int = 0
    user: str = ""
    data: dict[str, Any] = {}       # extra whole numbers and text
    # filled in by the chain
    stream: str = ""
    seq: int = 0
    prev: str = ""
    hash: str = ""


def measure(label: str, value: float, unit: str = "", scale: int = 100) -> dict[str, Any]:
    return {"label": label, "value": round(value * scale), "scale": scale, "unit": unit}


def iso(time_ms: int) -> str:
    return datetime.fromtimestamp(time_ms / 1000, UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def make_event(*, now: float | None = None, **fields: Any) -> dict[str, Any]:
    """Build and check one event. Empty fields are left out to keep records short."""
    time_ms = round((time.time() if now is None else now) * 1000)
    fields.setdefault("type", "alert")
    event = Event(time_ms=time_ms, time=iso(time_ms), **fields)
    return event.model_dump(exclude_defaults=True) | {"v": 1}
