"""SQLite persistent storage layer for AeroSentinel.

Implements the normalized schema with foreign keys, indexes, and helper CRUD
operations covering sessions, telemetry, frames, tracked objects, object
appearances, contextual events, security alerts, and frame-level evidence links.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from src.config import DEFAULT_DB_PATH


SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS monitoring_sessions (
    session_id TEXT PRIMARY KEY,
    scenario_id TEXT NOT NULL,
    scenario_name TEXT NOT NULL,
    property_name TEXT NOT NULL,
    drone_callsign TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'IDLE',
    started_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_frame_timestamp TEXT,
    current_cursor INTEGER NOT NULL DEFAULT 0,
    total_frames INTEGER NOT NULL DEFAULT 0,
    notes TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS telemetry (
    telemetry_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    frame_id TEXT,
    timestamp TEXT NOT NULL,
    latitude REAL NOT NULL,
    longitude REAL NOT NULL,
    altitude_m REAL NOT NULL,
    speed_mps REAL NOT NULL,
    heading_deg REAL NOT NULL,
    battery_pct REAL NOT NULL,
    signal_dbm REAL DEFAULT -62.0,
    flight_mode TEXT DEFAULT 'AUTONOMOUS_PATROL',
    anomaly_flags TEXT DEFAULT '[]',
    FOREIGN KEY (session_id) REFERENCES monitoring_sessions(session_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS frames (
    frame_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    sequence_num INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    zone TEXT NOT NULL,
    description TEXT NOT NULL,
    telemetry_id TEXT,
    detected_objects TEXT NOT NULL DEFAULT '[]',
    activity_labels TEXT NOT NULL DEFAULT '[]',
    track_ids TEXT NOT NULL DEFAULT '[]',
    event_ids TEXT NOT NULL DEFAULT '[]',
    alert_ids TEXT NOT NULL DEFAULT '[]',
    analysis_summary TEXT NOT NULL DEFAULT '',
    scene_lighting TEXT DEFAULT 'DAYLIGHT',
    confidence REAL DEFAULT 0.90,
    ingested_at TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES monitoring_sessions(session_id) ON DELETE CASCADE,
    FOREIGN KEY (telemetry_id) REFERENCES telemetry(telemetry_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS tracked_objects (
    object_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    object_class TEXT NOT NULL,
    subtype TEXT NOT NULL,
    label TEXT NOT NULL,
    signature_key TEXT NOT NULL,
    attributes_json TEXT NOT NULL DEFAULT '{}',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    appearance_count INTEGER NOT NULL DEFAULT 1,
    zones_json TEXT NOT NULL DEFAULT '[]',
    activities_json TEXT NOT NULL DEFAULT '[]',
    is_authorized INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    identity_note TEXT NOT NULL DEFAULT 'Matched via simulated text descriptors (non-biometric)',
    FOREIGN KEY (session_id) REFERENCES monitoring_sessions(session_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS object_appearances (
    appearance_id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    object_id TEXT NOT NULL,
    frame_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    zone TEXT NOT NULL,
    activity TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 0.90,
    descriptor TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (session_id) REFERENCES monitoring_sessions(session_id) ON DELETE CASCADE,
    FOREIGN KEY (object_id) REFERENCES tracked_objects(object_id) ON DELETE CASCADE,
    FOREIGN KEY (frame_id) REFERENCES frames(frame_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    end_timestamp TEXT,
    zone TEXT NOT NULL,
    object_id TEXT,
    severity_hint TEXT NOT NULL DEFAULT 'INFO',
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    frame_ids_json TEXT NOT NULL DEFAULT '[]',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY (session_id) REFERENCES monitoring_sessions(session_id) ON DELETE CASCADE,
    FOREIGN KEY (object_id) REFERENCES tracked_objects(object_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    incident_key TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    last_triggered_at TEXT NOT NULL,
    zone TEXT NOT NULL,
    object_id TEXT,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    trigger_reason TEXT NOT NULL,
    recommended_response TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'OPEN',
    acknowledged INTEGER NOT NULL DEFAULT 0,
    occurrence_count INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES monitoring_sessions(session_id) ON DELETE CASCADE,
    FOREIGN KEY (object_id) REFERENCES tracked_objects(object_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS alert_evidence (
    evidence_id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT NOT NULL,
    frame_id TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    added_at TEXT NOT NULL,
    UNIQUE(alert_id, frame_id),
    FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE CASCADE,
    FOREIGN KEY (frame_id) REFERENCES frames(frame_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_frames_session_ts ON frames(session_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_frames_zone ON frames(zone);
CREATE INDEX IF NOT EXISTS idx_telemetry_session_ts ON telemetry(session_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_objects_session_sig ON tracked_objects(session_id, signature_key);
CREATE INDEX IF NOT EXISTS idx_appearances_object ON object_appearances(object_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_appearances_frame ON object_appearances(frame_id);
CREATE INDEX IF NOT EXISTS idx_events_session_ts ON events(session_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);
CREATE INDEX IF NOT EXISTS idx_alerts_session_status ON alerts(session_id, status);
CREATE INDEX IF NOT EXISTS idx_alerts_incident_key ON alerts(session_id, incident_key);
CREATE INDEX IF NOT EXISTS idx_evidence_alert ON alert_evidence(alert_id);
"""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _json_loads(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return default


class Database:
    """SQLite database gateway with safe transactions and schema initialization."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = Path(db_path) if db_path else DEFAULT_DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        with self.connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.executescript(SCHEMA_SQL)

    def reset_session_data(self, session_id: str | None = None) -> None:
        """Delete a single session (cascading all related rows) or clear all sessions."""
        with self.connect() as conn:
            if session_id:
                conn.execute("DELETE FROM monitoring_sessions WHERE session_id = ?", (session_id,))
            else:
                for table in (
                    "alert_evidence",
                    "alerts",
                    "events",
                    "object_appearances",
                    "tracked_objects",
                    "frames",
                    "telemetry",
                    "monitoring_sessions",
                ):
                    conn.execute(f"DELETE FROM {table}")

    def upsert_session(self, session: dict[str, Any]) -> None:
        now = utc_now_iso()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO monitoring_sessions (
                    session_id, scenario_id, scenario_name, property_name,
                    drone_callsign, status, started_at, updated_at,
                    last_frame_timestamp, current_cursor, total_frames, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    status = excluded.status,
                    updated_at = excluded.updated_at,
                    last_frame_timestamp = excluded.last_frame_timestamp,
                    current_cursor = excluded.current_cursor,
                    total_frames = excluded.total_frames,
                    notes = excluded.notes
                """,
                (
                    session["session_id"],
                    session["scenario_id"],
                    session["scenario_name"],
                    session["property_name"],
                    session["drone_callsign"],
                    session.get("status", "RUNNING"),
                    session.get("started_at", now),
                    now,
                    session.get("last_frame_timestamp"),
                    session.get("current_cursor", 0),
                    session.get("total_frames", 0),
                    session.get("notes", ""),
                ),
            )

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM monitoring_sessions WHERE session_id = ?", (session_id,)
            ).fetchone()
            return dict(row) if row else None

    def get_latest_session(self) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM monitoring_sessions ORDER BY updated_at DESC LIMIT 1"
            ).fetchone()
            return dict(row) if row else None

    def list_sessions(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM monitoring_sessions ORDER BY updated_at DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    def get_session_metrics(self, session_id: str) -> dict[str, int]:
        """Compute live operational counts directly from persisted SQLite rows."""
        with self.connect() as conn:
            frames = conn.execute(
                "SELECT COUNT(*) FROM frames WHERE session_id = ?", (session_id,)
            ).fetchone()[0]
            objects = conn.execute(
                "SELECT COUNT(*) FROM tracked_objects WHERE session_id = ?", (session_id,)
            ).fetchone()[0]
            events = conn.execute(
                "SELECT COUNT(*) FROM events WHERE session_id = ?", (session_id,)
            ).fetchone()[0]
            alerts = conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE session_id = ?", (session_id,)
            ).fetchone()[0]
            high_priority = conn.execute(
                """
                SELECT COUNT(*) FROM alerts
                WHERE session_id = ? AND severity IN ('Critical', 'High') AND status != 'RESOLVED'
                """,
                (session_id,),
            ).fetchone()[0]
            open_alerts = conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE session_id = ? AND status != 'RESOLVED'",
                (session_id,),
            ).fetchone()[0]
            telemetry_rows = conn.execute(
                "SELECT COUNT(*) FROM telemetry WHERE session_id = ?", (session_id,)
            ).fetchone()[0]
        return {
            "frames_processed": int(frames),
            "indexed_frames": int(frames),
            "unique_objects": int(objects),
            "events_detected": int(events),
            "security_alerts": int(alerts),
            "high_priority_alerts": int(high_priority),
            "open_alerts": int(open_alerts),
            "telemetry_records": int(telemetry_rows),
        }

    def get_frames(self, session_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT f.*, t.latitude, t.longitude, t.altitude_m, t.speed_mps,
                       t.heading_deg, t.battery_pct, t.signal_dbm, t.flight_mode, t.anomaly_flags
                FROM frames f
                LEFT JOIN telemetry t ON f.telemetry_id = t.telemetry_id
                WHERE f.session_id = ?
                ORDER BY f.sequence_num ASC, f.timestamp ASC
                """,
                (session_id,),
            ).fetchall()
        result = []
        for row in rows:
            d = dict(row)
            d["detected_objects"] = _json_loads(d.get("detected_objects"), [])
            d["activity_labels"] = _json_loads(d.get("activity_labels"), [])
            d["track_ids"] = _json_loads(d.get("track_ids"), [])
            d["event_ids"] = _json_loads(d.get("event_ids"), [])
            d["alert_ids"] = _json_loads(d.get("alert_ids"), [])
            d["anomaly_flags"] = _json_loads(d.get("anomaly_flags"), [])
            result.append(d)
        return result

    def get_telemetry(self, session_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM telemetry WHERE session_id = ? ORDER BY timestamp ASC",
                (session_id,),
            ).fetchall()
        out = []
        for row in rows:
            d = dict(row)
            d["anomaly_flags"] = _json_loads(d.get("anomaly_flags"), [])
            out.append(d)
        return out

    def get_tracked_objects(self, session_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM tracked_objects
                WHERE session_id = ?
                ORDER BY appearance_count DESC, last_seen DESC
                """,
                (session_id,),
            ).fetchall()
        out = []
        for row in rows:
            d = dict(row)
            d["attributes"] = _json_loads(d.pop("attributes_json", "{}"), {})
            d["zones"] = _json_loads(d.pop("zones_json", "[]"), [])
            d["activities"] = _json_loads(d.pop("activities_json", "[]"), [])
            d["is_authorized"] = bool(d.get("is_authorized", 0))
            out.append(d)
        return out

    def get_object_appearances(self, session_id: str, object_id: str | None = None) -> list[dict[str, Any]]:
        with self.connect() as conn:
            if object_id:
                rows = conn.execute(
                    """
                    SELECT oa.*, f.description AS frame_description
                    FROM object_appearances oa
                    LEFT JOIN frames f ON oa.frame_id = f.frame_id
                    WHERE oa.session_id = ? AND oa.object_id = ?
                    ORDER BY oa.timestamp ASC
                    """,
                    (session_id, object_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT oa.*, f.description AS frame_description
                    FROM object_appearances oa
                    LEFT JOIN frames f ON oa.frame_id = f.frame_id
                    WHERE oa.session_id = ?
                    ORDER BY oa.timestamp ASC
                    """,
                    (session_id,),
                ).fetchall()
        return [dict(r) for r in rows]

    def get_events(self, session_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM events WHERE session_id = ? ORDER BY timestamp DESC",
                (session_id,),
            ).fetchall()
        out = []
        for row in rows:
            d = dict(row)
            d["frame_ids"] = _json_loads(d.pop("frame_ids_json", "[]"), [])
            d["metadata"] = _json_loads(d.pop("metadata_json", "{}"), {})
            out.append(d)
        return out

    def get_alerts(self, session_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM alerts
                WHERE session_id = ?
                ORDER BY
                    CASE severity
                        WHEN 'Critical' THEN 1
                        WHEN 'High' THEN 2
                        WHEN 'Medium' THEN 3
                        ELSE 4
                    END,
                    timestamp DESC
                """,
                (session_id,),
            ).fetchall()
            evidence_rows = conn.execute(
                """
                SELECT ae.alert_id, ae.frame_id, ae.note
                FROM alert_evidence ae
                JOIN alerts a ON ae.alert_id = a.alert_id
                WHERE a.session_id = ?
                ORDER BY ae.frame_id ASC
                """,
                (session_id,),
            ).fetchall()

        ev_map: dict[str, list[dict[str, str]]] = {}
        for er in evidence_rows:
            ev_map.setdefault(er["alert_id"], []).append(
                {"frame_id": er["frame_id"], "note": er["note"]}
            )

        out = []
        for row in rows:
            d = dict(row)
            ev = ev_map.get(d["alert_id"], [])
            d["evidence"] = ev
            d["supporting_frame_ids"] = [item["frame_id"] for item in ev]
            d["acknowledged"] = bool(d.get("acknowledged", 0))
            out.append(d)
        return out

    def update_alert_status(
        self,
        alert_id: str,
        status: str,
        acknowledged: bool | None = None,
    ) -> bool:
        valid_statuses = {"OPEN", "ACKNOWLEDGED", "INVESTIGATING", "RESOLVED"}
        normalized = status.upper()
        if normalized not in valid_statuses:
            raise ValueError(f"Invalid alert status: {status}")

        now = utc_now_iso()
        with self.connect() as conn:
            row = conn.execute(
                "SELECT acknowledged FROM alerts WHERE alert_id = ?", (alert_id,)
            ).fetchone()
            if not row:
                return False
            ack_val = int(acknowledged) if acknowledged is not None else int(
                bool(row["acknowledged"]) or normalized in {"ACKNOWLEDGED", "INVESTIGATING", "RESOLVED"}
            )
            conn.execute(
                """
                UPDATE alerts
                SET status = ?, acknowledged = ?, updated_at = ?
                WHERE alert_id = ?
                """,
                (normalized, ack_val, now, alert_id),
            )
        return True

    def get_table_counts(self) -> dict[str, int]:
        tables = [
            "monitoring_sessions",
            "telemetry",
            "frames",
            "tracked_objects",
            "object_appearances",
            "events",
            "alerts",
            "alert_evidence",
        ]
        counts: dict[str, int] = {}
        with self.connect() as conn:
            for tbl in tables:
                counts[tbl] = int(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])
        return counts
