"""Faultline's own copy of the boiler numbers, from config/plant.yaml."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from common.site import CONFIG, load_yaml


@dataclass(frozen=True)
class ShadowNumbers:
    level_rate: float
    pressure_rate: float
    valve_lag_s: float
    burner_lag_s: float
    steam_valve_lag_s: float
    normal_flow: float
    normal_level: float
    normal_pressure: float
    low_water: float
    high_water: float
    high_pressure: float
    level_gain: float
    pressure_gain: float

    @classmethod
    def load(cls) -> ShadowNumbers:
        raw: dict[str, Any] = load_yaml(CONFIG / "plant.yaml")
        return cls(
            level_rate=raw["level_rate"], pressure_rate=raw["pressure_rate"], valve_lag_s=raw["valve_lag_s"],
            burner_lag_s=raw["burner_lag_s"], steam_valve_lag_s=raw["steam_valve_lag_s"],
            normal_flow=raw["normal"]["flow"], normal_level=raw["normal"]["level"],
            normal_pressure=raw["normal"]["pressure"], low_water=raw["trips"]["low_water"],
            high_water=raw["trips"]["high_water"], high_pressure=raw["trips"]["high_pressure"],
            level_gain=raw["control"]["level_gain"], pressure_gain=raw["control"]["pressure_gain"])
