"""Layer 1: is this device allowed to do this?

The rules run in order and the first refusal decides. They know nothing about
the plant. A dangerous but valid command from an approved screen passes all of
them, and is caught by the consequence engine instead.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field

from common.events import Severity
from common.modbus import DEVICE_BUSY, FUNCTION_NAMES, ILLEGAL_ADDRESS, ILLEGAL_FUNCTION, ILLEGAL_VALUE, Request
from common.registers import plc_registers
from faultline.proxy.policy import Policy

COMMAND, DISCOVERY, PARAMETER = "T1692.001", "T0846", "T0836"
REMIND_S = 60.0  # repeat a "still happening" alert at most once a minute


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: Severity
    title: str
    message: str
    technique: str = ""
    refuse_with: int | None = None  # a Modbus exception code, or None to only raise an alert


@dataclass
class Watch:
    """What one address did recently."""

    touched: deque[tuple[float, int, range]] = field(default_factory=deque)
    exceptions: deque[float] = field(default_factory=deque)
    writes: deque[float] = field(default_factory=deque)
    reminded: dict[str, float] = field(default_factory=dict)

    def refusals(self, now: float, window_s: float) -> int:
        while self.exceptions and now - self.exceptions[0] > window_s:
            self.exceptions.popleft()
        return len(self.exceptions)

    def due(self, rule: str, now: float) -> bool:
        if now - self.reminded.get(rule, -REMIND_S) < REMIND_S:
            return False
        self.reminded[rule] = now
        return True


def is_burner_stop(request: Request) -> bool:
    """A message that stops the burner and does nothing else."""
    return request.writes == {plc_registers()["burner_enable"].address: 0}


def is_burner_start(request: Request) -> bool:
    return bool(request.writes.get(plc_registers()["burner_enable"].address))


class Rules:
    def __init__(self, policy: Policy, label: Callable[[str], str] = str):
        self.policy, self.map, self.label = policy, plc_registers(), label
        self.rights = {d.name: frozenset(d.rights) for d in policy.devices}
        self.watches: dict[str, Watch] = {}

    def may(self, device: str, right: str) -> bool:
        return right in self.rights.get(device, ())

    def check(self, source: str, device: str, request: Request, now: float) -> list[Finding]:
        """Return the findings in order. If one refuses, it is the last."""
        watch = self.watches.setdefault(source, Watch())
        who = f"{self.label(device)} ({source})" if device != "unknown" else source
        found = [f] if (f := self._scan(watch, who, request, now)) else []

        def refuse(rule: str, severity: Severity, code: int, title: str, message: str,
                   technique: str = "") -> list[Finding]:
            return [*found, Finding(rule, severity, title, message, technique, code)]

        name = FUNCTION_NAMES.get(request.function, "unknown function")
        if request.function not in self.policy.function_codes:
            return refuse("R-02", "critical", ILLEGAL_FUNCTION, "Function code not allowed",
                          f"{who} used function code {request.function} ({name}). Only "
                          f"{', '.join(map(str, self.policy.function_codes))} are allowed.", COMMAND)
        if request.is_read:
            if not self.may(device, "read") and watch.due("R-07", now):
                found.append(Finding("R-07", "warning", "Unapproved device is reading the PLC",
                                     f"{who} is reading registers and is not on the approved list. "
                                     "The reading is allowed."))
            return found

        if not self.may(device, "write"):
            return refuse("R-03", "critical", ILLEGAL_VALUE, "Command from an unapproved device",
                          f"{who} tried to set {self.describe(request)}. Only approved devices may send "
                          "commands.", COMMAND)
        if is_burner_stop(request):
            return found  # always allowed, and never counted against the write limit
        if any(a in self.policy.protected for a in request.addresses):
            return refuse("R-04", "critical", ILLEGAL_ADDRESS, "Write to a protected register",
                          f"{who} tried to set {self.describe(request)}. Only Faultline may write there, because "
                          "these registers decide what the PLC believes.", COMMAND)
        if any(a not in self.policy.writable for a in request.addresses):
            return refuse("R-05", "warning", ILLEGAL_ADDRESS, "Write outside the allowed registers",
                          f"{who} tried to set {self.describe(request)}, which is outside registers "
                          f"{self.policy.writable.start} to {self.policy.writable.end}.", COMMAND)
        for address, raw in request.writes.items():
            register = self.map.by_address[address]
            low, high = self.policy.value_limits[register.name]
            if not low <= register.decode(raw) <= high:
                return refuse("R-06", "warning", ILLEGAL_VALUE, "Impossible value",
                              f"{who} tried to set the {register.label} to {register.decode(raw):g} {register.unit}. "
                              f"The allowed range is {low:g} to {high:g}.", PARAMETER)
        rate = self.policy.write_rate
        while watch.writes and now - watch.writes[0] > rate.window_s:
            watch.writes.popleft()
        if len(watch.writes) >= rate.max_writes:
            return refuse("R-09", "warning", DEVICE_BUSY, "Too many commands",
                          f"{who} sent more than {rate.max_writes} commands in {rate.window_s:g} seconds. "
                          "Stopping the burner still works.", COMMAND)
        watch.writes.append(now)
        return found

    def _scan(self, watch: Watch, who: str, request: Request, now: float) -> Finding | None:
        limits = self.policy.scan
        watch.touched.append((now, request.function, request.addresses))
        while now - watch.touched[0][0] > limits.window_s:
            watch.touched.popleft()
        refusals = watch.refusals(now, limits.window_s)
        addresses = len(set().union(*(a for _, _, a in watch.touched)))
        functions = len({f for _, f, _ in watch.touched})
        reasons = [text for hit, text in (
            (addresses > limits.max_addresses, f"touched {addresses} different addresses"),
            (functions > limits.max_function_codes, f"used {functions} different function codes"),
            (refusals >= limits.max_exceptions, f"was refused {refusals} times")) if hit]
        if not reasons or not watch.due("R-08", now):
            return None
        return Finding("R-08", "warning", "Network scan",
                       f"{who} {' and '.join(reasons)} within {limits.window_s:g} seconds. "
                       "This is how someone maps out a controller before an attack.", DISCOVERY)

    def refused(self, source: str, now: float) -> None:
        """Remember that this address got an exception reply. Scanners collect many."""
        self.watches.setdefault(source, Watch()).exceptions.append(now)

    def refusals(self, source: str, now: float) -> int:
        """How many of those it got in the last seconds."""
        return self.watches.setdefault(source, Watch()).refusals(now, self.policy.scan.window_s)

    def describe(self, request: Request) -> str:
        """A write in words: "the pressure setpoint to 16 bar"."""
        parts = []
        for address, raw in list(request.writes.items())[:4]:
            register = self.map.by_address.get(address)
            parts.append(f"the {register.label} to {register.say(register.decode(raw))}" if register
                         else f"register {address} to {raw}")
        return ", ".join(parts) + (" and more" if request.count > 4 else "")
