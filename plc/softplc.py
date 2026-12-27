"""The PLC program: a small controller that repeats the same steps ten times a second.

It believes whatever it is told. It has no way to know that a reading is false or
that a command is hostile. That is normal for PLCs, and the reason Faultline exists.
"""

from __future__ import annotations

from collections.abc import Mapping

from common.modbus import ILLEGAL_ADDRESS, ModbusError, Request
from common.registers import plc_registers

CYCLE_S = 0.1
SENSOR_LOST_S = 1.0       # stop the burner if readings stay away this long
ESTIMATE_LOST_S = 2.0     # the same for Faultline's estimate
LOW_WATER, HIGH_PRESSURE = 15.0, 14.0
LEVEL_GAIN, PRESSURE_GAIN = 15.0, 10.0
RUNNING, TRIPPED, STARTING = 0, 1, 2  # what the status register can say

DEFAULTS = {"pressure_sp": 10.0, "level_sp": 50.0, "feed_mode": 0, "feed_manual": 0.0, "burner_enable": 1,
            "level_source": 0, "level_estimate": 50.0, "estimate_heartbeat": 0}


def clamp(value: float) -> float:
    return max(0.0, min(100.0, value))


class SoftPlc:
    def __init__(self) -> None:
        self.map = plc_registers()
        self.memory = dict.fromkeys(self.map.addresses(), 0)
        for name, value in DEFAULTS.items():
            self._put(name, value)
        self.tripped = False
        self.started = False       # True after the first reading
        self._readings_age = 0.0
        self._put("status", STARTING)
        self._estimate_age = 0.0
        self._last_beat = -1

    def _put(self, name: str, value: float) -> None:
        register = self.map[name]
        self.memory[register.address] = register.encode(value)

    def get(self, name: str) -> float:
        register = self.map[name]
        return register.decode(self.memory[register.address])

    # ---- Modbus side. No login and no questions asked, like the real thing.
    def handle(self, request: Request) -> list[int]:
        if request.function not in (3, 6, 16) or not all(a in self.memory for a in request.addresses):
            raise ModbusError(ILLEGAL_ADDRESS)
        if request.is_read:
            return [self.memory[a] for a in request.addresses]
        if min(request.addresses) < self.map["pressure_sp"].address:
            raise ModbusError(ILLEGAL_ADDRESS)  # the program owns registers 0 to 7
        for address, value in request.writes.items():
            if address == self.map["burner_enable"].address and value and not self.get("burner_enable"):
                self.tripped = False  # stop, then start: the operator has reset the trip
            self.memory[address] = value
        return []

    # ---- control side
    def cycle(self, readings: Mapping[str, float] | None, seconds: float = CYCLE_S) -> dict[str, float]:
        """One turn. `readings` is None when the gateway did not answer. `seconds` is the time since the last turn."""
        if not readings and not self.started:
            # Waiting for the first reading is a start, not a lost sensor. Keep the
            # burner off, but do not trip.
            return {"feed_valve_cmd": 0.0, "burner_cmd": 0.0}
        if readings:
            self.started = True
            self._readings_age = 0.0
            for name in ("level", "pressure", "steam_flow", "feed_flow"):
                self._put(name, readings[name])
        else:
            self._readings_age += seconds

        # Is somebody still updating the estimate? A frozen number would run the boiler dry.
        beat = int(self.get("estimate_heartbeat"))
        self._estimate_age = 0.0 if beat != self._last_beat else self._estimate_age + seconds
        self._last_beat = beat

        on_estimate = self.get("level_source") == 1
        level = self.get("level_estimate") if on_estimate else self.get("level")
        pressure, steam = self.get("pressure"), self.get("steam_flow")
        enabled = self.get("burner_enable") != 0

        if enabled and (level < LOW_WATER or pressure > HIGH_PRESSURE or self._readings_age > SENSOR_LOST_S
                        or (on_estimate and self._estimate_age > ESTIMATE_LOST_S)):
            self.tripped = True  # stays tripped until someone stops and restarts the burner

        firing = enabled and not self.tripped
        burner = clamp(steam + PRESSURE_GAIN * (self.get("pressure_sp") - pressure)) if firing else 0.0
        if self.get("feed_mode") == 1:
            valve = clamp(self.get("feed_manual"))
        else:
            # With the burner off, follow the level only. Also following a false steam
            # reading would keep pumping water into a boiler that makes no steam.
            valve = clamp((steam if firing else 0.0) + LEVEL_GAIN * (self.get("level_sp") - level))

        self._put("feed_valve_cmd", valve)
        self._put("burner_cmd", burner)
        self._put("status", TRIPPED if self.tripped else RUNNING)
        self.memory[self.map["heartbeat"].address] = (self.memory[self.map["heartbeat"].address] + 1) % 65536
        return {"feed_valve_cmd": valve, "burner_cmd": burner}
