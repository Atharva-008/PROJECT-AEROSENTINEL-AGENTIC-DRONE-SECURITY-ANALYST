"""Drone telemetry validation, geofencing, and safety anomaly detection."""

from __future__ import annotations

import json
from dataclasses import dataclass, asdict
from typing import Any

from src.config import PROHIBITED_BOUNDARY, PROPERTY_BOUNDS, SecurityPolicy
from src.database import Database


@dataclass(frozen=True)
class TelemetryAnomaly:
    code: str
    severity: str
    message: str
    value: float | str
    limit: float | str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def is_in_prohibited_boundary(lat: float, lon: float) -> bool:
    """Return True if coordinates enter the configured no-fly zone."""
    b = PROHIBITED_BOUNDARY
    return b["lat_min"] <= lat <= b["lat_max"] and b["lon_min"] <= lon <= b["lon_max"]


def is_outside_property_geofence(lat: float, lon: float) -> bool:
    """Return True if coordinates fall outside the outer property perimeter."""
    p = PROPERTY_BOUNDS
    return not (p["lat_min"] <= lat <= p["lat_max"] and p["lon_min"] <= lon <= p["lon_max"])


def evaluate_telemetry(
    telemetry: dict[str, Any],
    policy: SecurityPolicy | None = None,
) -> list[TelemetryAnomaly]:
    """Check simulated telemetry against operational and geofence limits."""
    pol = policy or SecurityPolicy()
    anomalies: list[TelemetryAnomaly] = []

    lat = float(telemetry["latitude"])
    lon = float(telemetry["longitude"])
    alt = float(telemetry["altitude_m"])
    speed = float(telemetry["speed_mps"])
    battery = float(telemetry["battery_pct"])
    signal_dbm = float(telemetry.get("signal_dbm", -60.0))

    if is_in_prohibited_boundary(lat, lon):
        anomalies.append(
            TelemetryAnomaly(
                code="NO_FLY_ZONE_BREACH",
                severity="Critical",
                message=f"Drone entered prohibited airspace ({PROHIBITED_BOUNDARY['name']}) at ({lat:.4f}, {lon:.4f}).",
                value=f"{lat:.4f}, {lon:.4f}",
                limit=PROHIBITED_BOUNDARY["name"],
            )
        )
    elif is_outside_property_geofence(lat, lon):
        anomalies.append(
            TelemetryAnomaly(
                code="GEOFENCE_BREACH",
                severity="High",
                message=f"Drone exited authorised property perimeter at ({lat:.4f}, {lon:.4f}).",
                value=f"{lat:.4f}, {lon:.4f}",
                limit="Property geofence",
            )
        )

    if alt > pol.max_altitude_m:
        anomalies.append(
            TelemetryAnomaly(
                code="ALTITUDE_EXCEEDED",
                severity="High",
                message=f"Altitude {alt:.1f} m exceeded maximum ceiling of {pol.max_altitude_m:.1f} m.",
                value=round(alt, 1),
                limit=pol.max_altitude_m,
            )
        )
    elif alt < pol.min_altitude_m:
        anomalies.append(
            TelemetryAnomaly(
                code="ALTITUDE_TOO_LOW",
                severity="Medium",
                message=f"Altitude {alt:.1f} m fell below safe operating floor of {pol.min_altitude_m:.1f} m.",
                value=round(alt, 1),
                limit=pol.min_altitude_m,
            )
        )

    if speed > pol.max_speed_mps:
        anomalies.append(
            TelemetryAnomaly(
                code="SPEED_EXCEEDED",
                severity="Medium",
                message=f"Ground speed {speed:.1f} m/s exceeded limit of {pol.max_speed_mps:.1f} m/s.",
                value=round(speed, 1),
                limit=pol.max_speed_mps,
            )
        )

    if battery < pol.min_battery_pct:
        sev = "High" if battery < 15.0 else "Medium"
        anomalies.append(
            TelemetryAnomaly(
                code="LOW_BATTERY",
                severity=sev,
                message=f"Battery level dropped to {battery:.1f}% (minimum threshold {pol.min_battery_pct:.1f}%).",
                value=round(battery, 1),
                limit=pol.min_battery_pct,
            )
        )

    if signal_dbm <= -80.0:
        anomalies.append(
            TelemetryAnomaly(
                code="WEAK_RF_LINK",
                severity="Medium",
                message=f"Control link signal degraded to {signal_dbm:.0f} dBm.",
                value=round(signal_dbm, 0),
                limit=-80.0,
            )
        )

    return anomalies


def store_telemetry(
    db: Database,
    session_id: str,
    telemetry_id: str,
    frame_id: str | None,
    telemetry: dict[str, Any],
    anomalies: list[TelemetryAnomaly],
) -> None:
    """Persist telemetry sample with computed anomaly flags in SQLite."""
    flags_json = json.dumps([a.to_dict() for a in anomalies])
    with db.connect() as conn:
        conn.execute(
            """
            INSERT INTO telemetry (
                telemetry_id, session_id, frame_id, timestamp,
                latitude, longitude, altitude_m, speed_mps, heading_deg,
                battery_pct, signal_dbm, flight_mode, anomaly_flags
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(telemetry_id) DO UPDATE SET
                frame_id = excluded.frame_id,
                anomaly_flags = excluded.anomaly_flags
            """,
            (
                telemetry_id,
                session_id,
                frame_id,
                telemetry["timestamp"],
                float(telemetry["latitude"]),
                float(telemetry["longitude"]),
                float(telemetry["altitude_m"]),
                float(telemetry["speed_mps"]),
                float(telemetry["heading_deg"]),
                float(telemetry["battery_pct"]),
                float(telemetry.get("signal_dbm", -60.0)),
                telemetry.get("flight_mode", "AUTONOMOUS_PATROL"),
                flags_json,
            ),
        )
