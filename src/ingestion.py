"""Scenario loading and timestamp-aligned frame + telemetry ingestion."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.config import SCENARIOS_PATH


def parse_iso_timestamp(ts: str) -> datetime:
    """Parse ISO-8601 timestamp string into timezone-aware UTC datetime."""
    cleaned = ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@dataclass(frozen=True)
class AlignedPacket:
    """Single timestamp-aligned drone frame and telemetry sample."""

    sequence_num: int
    frame_id: str
    timestamp: str
    zone: str
    lighting: str
    description: str
    observations: list[dict[str, Any]]
    telemetry: dict[str, Any]
    alignment_skew_sec: float


def load_scenario_catalog(path: Path | None = None) -> dict[str, Any]:
    """Load the simulation dataset JSON catalog."""
    target = path or SCENARIOS_PATH
    with target.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def list_scenarios(path: Path | None = None) -> list[dict[str, str]]:
    catalog = load_scenario_catalog(path)
    return [
        {
            "id": s["id"],
            "code": s.get("code", s["id"]),
            "name": s["name"],
            "summary": s.get("summary", ""),
        }
        for s in catalog["scenarios"]
    ]


def get_scenario_frames(scenario_id: str, path: Path | None = None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Resolve scenario metadata and its ordered raw frame list."""
    catalog = load_scenario_catalog(path)
    scenarios = {s["id"]: s for s in catalog["scenarios"]}
    if scenario_id not in scenarios:
        raise KeyError(f"Unknown scenario_id: {scenario_id}")

    master_frames = {f["frame_id"]: f for f in scenarios["FULL_PATROL"]["frames"]}
    scenario = scenarios[scenario_id]

    if "frames" in scenario:
        frames = list(scenario["frames"])
    else:
        frames = [master_frames[fid] for fid in scenario.get("frame_ids", []) if fid in master_frames]

    frames.sort(key=lambda item: parse_iso_timestamp(item["timestamp"]))
    return scenario, frames


def align_frame_and_telemetry(
    raw_frame: dict[str, Any],
    sequence_num: int,
    max_skew_sec: float = 5.0,
) -> AlignedPacket:
    """Validate and align a simulated video frame with its telemetry record by timestamp."""
    frame_ts = raw_frame["timestamp"]
    telemetry = dict(raw_frame.get("telemetry", {}))
    telem_ts = telemetry.get("timestamp", frame_ts)
    telemetry["timestamp"] = telem_ts

    skew = abs((parse_iso_timestamp(frame_ts) - parse_iso_timestamp(telem_ts)).total_seconds())
    if skew > max_skew_sec:
        raise ValueError(
            f"Telemetry alignment skew ({skew:.1f}s) exceeds {max_skew_sec:.1f}s for {raw_frame['frame_id']}"
        )

    return AlignedPacket(
        sequence_num=sequence_num,
        frame_id=raw_frame["frame_id"],
        timestamp=frame_ts,
        zone=raw_frame["zone"],
        lighting=raw_frame.get("lighting", "DAYLIGHT"),
        description=raw_frame["description"],
        observations=list(raw_frame.get("observations", [])),
        telemetry=telemetry,
        alignment_skew_sec=round(skew, 3),
    )
