"""End-to-end simulation orchestrator coordinating the full agentic pipeline."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from src.alert_engine import AlertEngine
from src.config import DRONE_CALLSIGN, PROPERTY_NAME, SecurityPolicy
from src.context_engine import ContextEngine
from src.database import Database, utc_now_iso
from src.frame_analyzer import analyze_frame
from src.frame_indexer import FrameIndexer
from src.ingestion import align_frame_and_telemetry, get_scenario_frames
from src.object_tracker import ObjectTracker
from src.telemetry_processor import evaluate_telemetry, store_telemetry


@dataclass
class StepResult:
    frame_id: str
    timestamp: str
    zone: str
    track_ids: list[str]
    event_ids: list[str]
    alert_ids: list[str]
    anomaly_count: int
    analysis_summary: str
    alignment_skew_sec: float


class SimulationOrchestrator:
    """Runs frame-by-frame or full-scenario drone security analysis into SQLite."""

    def __init__(
        self,
        db: Database,
        policy: SecurityPolicy | None = None,
    ) -> None:
        self.db = db
        self.policy = policy or SecurityPolicy()
        self.tracker = ObjectTracker(db)
        self.context = ContextEngine(db, self.policy)
        self.alerts = AlertEngine(db, self.policy)
        self.indexer = FrameIndexer(db)

    def create_session(
        self,
        scenario_id: str = "FULL_PATROL",
        session_id: str | None = None,
        reset_existing: bool = True,
    ) -> dict[str, Any]:
        scenario, raw_frames = get_scenario_frames(scenario_id)
        sid = session_id or f"SES-{scenario_id}"

        if reset_existing:
            self.db.reset_session_data(sid)

        session_doc = {
            "session_id": sid,
            "scenario_id": scenario["id"],
            "scenario_name": scenario["name"],
            "property_name": PROPERTY_NAME,
            "drone_callsign": DRONE_CALLSIGN,
            "status": "READY",
            "started_at": utc_now_iso(),
            "last_frame_timestamp": None,
            "current_cursor": 0,
            "total_frames": len(raw_frames),
            "notes": scenario.get("summary", ""),
        }
        self.db.upsert_session(session_doc)
        return self.db.get_session(sid) or session_doc

    def get_or_create_session(self, scenario_id: str = "FULL_PATROL") -> dict[str, Any]:
        sid = f"SES-{scenario_id}"
        existing = self.db.get_session(sid)
        if existing:
            return existing
        return self.create_session(scenario_id=scenario_id, session_id=sid, reset_existing=False)

    def process_next_frame(self, session_id: str) -> StepResult | None:
        """Process exactly one frame + aligned telemetry sample through the entire pipeline."""
        session = self.db.get_session(session_id)
        if not session:
            raise ValueError(f"Session not found: {session_id}")

        scenario, raw_frames = get_scenario_frames(session["scenario_id"])
        cursor = int(session["current_cursor"])
        if cursor >= len(raw_frames):
            session["status"] = "COMPLETED"
            self.db.upsert_session(session)
            return None

        raw_frame = raw_frames[cursor]
        packet = align_frame_and_telemetry(raw_frame, sequence_num=cursor + 1)

        # Stage 1: Evaluate and store telemetry first (FK target for frames)
        telemetry_id = f"TEL-{session_id}-{packet.frame_id}"
        anomalies = evaluate_telemetry(packet.telemetry, self.policy)
        store_telemetry(self.db, session_id, telemetry_id, packet.frame_id, packet.telemetry, anomalies)

        # Stage 2: Create frame base record (FK target for appearances & evidence)
        self.indexer.create_frame_record(session_id, packet, telemetry_id)

        # Stage 3: Deterministic frame interpretation & object extraction
        analysis = analyze_frame(
            frame_id=packet.frame_id,
            zone=packet.zone,
            description=packet.description,
            observations=packet.observations,
        )

        # Stage 4: Persistent cross-frame object tracking
        track_updates = [
            self.tracker.register_detection(
                session_id=session_id,
                frame_id=packet.frame_id,
                timestamp=packet.timestamp,
                zone=packet.zone,
                entity=ent,
            )
            for ent in analysis.detected_entities
        ]
        track_ids = list(dict.fromkeys(u.object_id for u in track_updates))

        # Stage 5: Cross-frame contextual reasoning & consolidated events
        event_ids, signals = self.context.reason_over_frame(
            session_id=session_id,
            frame_id=packet.frame_id,
            timestamp=packet.timestamp,
            zone=packet.zone,
            track_updates=track_updates,
            telemetry_anomalies=anomalies,
        )

        # Stage 6: Rule-based alert engine with deduplication & frame evidence
        alert_ids = self.alerts.evaluate_signals(
            session_id=session_id,
            frame_id=packet.frame_id,
            timestamp=packet.timestamp,
            zone=packet.zone,
            signals=signals,
        )

        # Stage 7: Finalize SQLite frame index entry with all links
        self.indexer.update_frame_index(
            frame_id=packet.frame_id,
            detected_objects=[e.to_dict() for e in analysis.detected_entities],
            activity_labels=analysis.activity_labels,
            track_ids=track_ids,
            event_ids=event_ids,
            alert_ids=alert_ids,
            analysis_summary=analysis.analysis_summary,
            confidence=analysis.confidence,
        )

        # Stage 8: Advance session cursor & metadata
        new_cursor = cursor + 1
        session["current_cursor"] = new_cursor
        session["last_frame_timestamp"] = packet.timestamp
        session["total_frames"] = len(raw_frames)
        session["status"] = "COMPLETED" if new_cursor >= len(raw_frames) else "RUNNING"
        self.db.upsert_session(session)

        return StepResult(
            frame_id=packet.frame_id,
            timestamp=packet.timestamp,
            zone=packet.zone,
            track_ids=track_ids,
            event_ids=event_ids,
            alert_ids=alert_ids,
            anomaly_count=len(anomalies),
            analysis_summary=analysis.analysis_summary,
            alignment_skew_sec=packet.alignment_skew_sec,
        )

    def process_all_frames(
        self,
        scenario_id: str = "FULL_PATROL",
        session_id: str | None = None,
        reset_existing: bool = True,
    ) -> tuple[dict[str, Any], list[StepResult]]:
        """Create/reset a session and process every frame in the scenario."""
        session = self.create_session(
            scenario_id=scenario_id,
            session_id=session_id,
            reset_existing=reset_existing,
        )
        sid = session["session_id"]
        results: list[StepResult] = []
        while True:
            step = self.process_next_frame(sid)
            if step is None:
                break
            results.append(step)
        updated = self.db.get_session(sid) or session
        return updated, results

    def reset_session(self, scenario_id: str) -> dict[str, Any]:
        sid = f"SES-{scenario_id}"
        return self.create_session(scenario_id=scenario_id, session_id=sid, reset_existing=True)

    def set_session_status(self, session_id: str, status: str) -> None:
        session = self.db.get_session(session_id)
        if session:
            session["status"] = status
            self.db.upsert_session(session)
