"""Telemetry safety limits, geofencing, and timestamp alignment tests."""

from __future__ import annotations

import pytest

from src.config import SecurityPolicy
from src.database import Database
from src.ingestion import align_frame_and_telemetry
from src.simulation import SimulationOrchestrator
from src.telemetry_processor import evaluate_telemetry


def test_telemetry_anomaly_detection_scenario_e(
    temp_db: Database, orchestrator: SimulationOrchestrator
) -> None:
    session, _ = orchestrator.process_all_frames("SCENARIO_E", reset_existing=True)
    alerts = temp_db.get_alerts(session["session_id"])
    tel_alerts = [a for a in alerts if a["category"] == "TELEMETRY_ANOMALY"]
    assert len(tel_alerts) == 1
    assert tel_alerts[0]["severity"] == "Critical"
    assert "FRM-029" in tel_alerts[0]["supporting_frame_ids"]


def test_evaluate_telemetry_flags_all_violations(policy: SecurityPolicy) -> None:
    sample = {
        "timestamp": "2026-12-23T01:21:10Z",
        "latitude": 18.5246,
        "longitude": 73.8604,
        "altitude_m": 135.0,
        "speed_mps": 22.0,
        "heading_deg": 45.0,
        "battery_pct": 14.0,
        "signal_dbm": -84.0,
    }
    codes = {a.code for a in evaluate_telemetry(sample, policy)}
    assert {"NO_FLY_ZONE_BREACH", "ALTITUDE_EXCEEDED", "SPEED_EXCEEDED", "LOW_BATTERY", "WEAK_RF_LINK"} == codes


def test_alignment_rejects_excessive_timestamp_skew() -> None:
    bad_frame = {
        "frame_id": "FRM-BAD",
        "timestamp": "2026-12-22T10:00:00Z",
        "zone": "Main Entrance Gate",
        "description": "Test frame",
        "telemetry": {
            "timestamp": "2026-12-22T10:01:00Z",
            "latitude": 18.5190,
            "longitude": 73.8535,
            "altitude_m": 40.0,
            "speed_mps": 3.0,
            "heading_deg": 90.0,
            "battery_pct": 80.0,
        },
    }
    with pytest.raises(ValueError, match="skew"):
        align_frame_and_telemetry(bad_frame, sequence_num=1, max_skew_sec=5.0)
