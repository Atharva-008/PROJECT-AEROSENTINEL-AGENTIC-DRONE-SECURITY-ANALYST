"""Centralized configuration, constants, and security policy thresholds."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")

DATA_DIR = PROJECT_ROOT / "data"
ASSETS_DIR = PROJECT_ROOT / "assets"
DEFAULT_DB_PATH = Path(os.getenv("AEROSENTINEL_DB_PATH", str(DATA_DIR / "aerosentinel.db")))
if not DEFAULT_DB_PATH.is_absolute():
    DEFAULT_DB_PATH = PROJECT_ROOT / DEFAULT_DB_PATH

SCENARIOS_PATH = DATA_DIR / "demo_scenarios.json"

PROPERTY_NAME = "Northgate Industrial Logistics Park"
DRONE_CALLSIGN = "AS-MK4-SIM01"

ZONES = [
    "Main Entrance Gate",
    "Parking Area",
    "Warehouse",
    "Restricted Zone",
    "Loading and Unloading Area",
    "Perimeter Fencing",
    "Administrative Building",
]

RESTRICTED_ZONES = {"Restricted Zone"}

# Simulated property geofence & no-fly boundary (local lat/lon grid around Pune-like industrial park)
PROPERTY_BOUNDS = {
    "lat_min": 18.5180,
    "lat_max": 18.5260,
    "lon_min": 73.8520,
    "lon_max": 73.8620,
}

# Prohibited fly zone (high-voltage substation / adjoining airspace)
PROHIBITED_BOUNDARY = {
    "name": "East Substation No-Fly Zone",
    "lat_min": 18.5238,
    "lat_max": 18.5260,
    "lon_min": 73.8592,
    "lon_max": 73.8620,
}

# Simplified relative map coordinates (0..100) for property SVG schematic visualization
ZONE_MAP_COORDS = {
    "Main Entrance Gate": {"x": 14, "y": 72, "w": 18, "h": 14},
    "Parking Area": {"x": 36, "y": 68, "w": 24, "h": 18},
    "Administrative Building": {"x": 64, "y": 66, "w": 22, "h": 20},
    "Warehouse": {"x": 20, "y": 30, "w": 30, "h": 26},
    "Loading and Unloading Area": {"x": 54, "y": 34, "w": 20, "h": 22},
    "Restricted Zone": {"x": 78, "y": 24, "w": 15, "h": 28},
    "Perimeter Fencing": {"x": 6, "y": 10, "w": 88, "h": 8},
}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except ValueError:
        return default


@dataclass(frozen=True)
class SecurityPolicy:
    """Configurable rule thresholds for deterministic alert generation."""

    loitering_threshold_sec: int = field(
        default_factory=lambda: _env_int("AEROSENTINEL_LOITERING_THRESHOLD_SEC", 120)
    )
    loitering_min_observations: int = 3
    after_hours_start_hour: int = field(
        default_factory=lambda: _env_int("AEROSENTINEL_AFTER_HOURS_START", 22)
    )
    after_hours_end_hour: int = field(
        default_factory=lambda: _env_int("AEROSENTINEL_AFTER_HOURS_END", 6)
    )
    max_altitude_m: float = field(
        default_factory=lambda: _env_float("AEROSENTINEL_MAX_ALTITUDE_M", 120.0)
    )
    min_altitude_m: float = 10.0
    max_speed_mps: float = field(
        default_factory=lambda: _env_float("AEROSENTINEL_MAX_SPEED_MPS", 18.0)
    )
    min_battery_pct: float = field(
        default_factory=lambda: _env_float("AEROSENTINEL_MIN_BATTERY_PCT", 20.0)
    )
    repeated_vehicle_min_appearances: int = 2
    incident_dedup_window_sec: int = 1800  # 30 min window to group continuous incidents


def get_gemini_config() -> tuple[str | None, str]:
    """Read Gemini API key safely from environment or Streamlit secrets (never hardcoded)."""
    api_key = os.getenv("GEMINI_API_KEY", "").strip() or None
    model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"

    if not api_key:
        try:
            import streamlit as st

            secret_key = st.secrets.get("GEMINI_API_KEY", "")
            if isinstance(secret_key, str) and secret_key.strip():
                api_key = secret_key.strip()
            secret_model = st.secrets.get("GEMINI_MODEL", "")
            if isinstance(secret_model, str) and secret_model.strip():
                model = secret_model.strip()
        except Exception:
            pass

    return api_key, model
