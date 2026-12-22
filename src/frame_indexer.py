"""Persistent SQLite frame-by-frame indexer and multi-criteria query engine."""

from __future__ import annotations

import json
from typing import Any

from src.database import Database, _json_loads, utc_now_iso
from src.ingestion import AlignedPacket


class FrameIndexer:
    """Indexes every processed frame and enables real SQLite-backed retrieval."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def create_frame_record(
        self,
        session_id: str,
        packet: AlignedPacket,
        telemetry_id: str,
    ) -> None:
        """Insert the base frame row prior to FK-linked tracking and evidence updates."""
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO frames (
                    frame_id, session_id, sequence_num, timestamp, zone,
                    description, telemetry_id, scene_lighting, ingested_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(frame_id) DO UPDATE SET
                    description = excluded.description,
                    telemetry_id = excluded.telemetry_id,
                    scene_lighting = excluded.scene_lighting
                """,
                (
                    packet.frame_id,
                    session_id,
                    packet.sequence_num,
                    packet.timestamp,
                    packet.zone,
                    packet.description,
                    telemetry_id,
                    packet.lighting,
                    utc_now_iso(),
                ),
            )

    def update_frame_index(
        self,
        frame_id: str,
        detected_objects: list[dict[str, Any]],
        activity_labels: list[str],
        track_ids: list[str],
        event_ids: list[str],
        alert_ids: list[str],
        analysis_summary: str,
        confidence: float,
    ) -> None:
        """Attach analysis results, object IDs, event IDs, and alert IDs to the indexed frame."""
        with self.db.connect() as conn:
            conn.execute(
                """
                UPDATE frames
                SET detected_objects = ?,
                    activity_labels = ?,
                    track_ids = ?,
                    event_ids = ?,
                    alert_ids = ?,
                    analysis_summary = ?,
                    confidence = ?
                WHERE frame_id = ?
                """,
                (
                    json.dumps(detected_objects),
                    json.dumps(activity_labels),
                    json.dumps(track_ids),
                    json.dumps(event_ids),
                    json.dumps(alert_ids),
                    analysis_summary,
                    float(confidence),
                    frame_id,
                ),
            )

    def search(
        self,
        session_id: str,
        query: str | None = None,
        zone: str | None = None,
        object_id: str | None = None,
        alert_id: str | None = None,
        activity: str | None = None,
        start_ts: str | None = None,
        end_ts: str | None = None,
        object_class: str | None = None,
    ) -> list[dict[str, Any]]:
        """Query the persistent SQLite frame index across text, zone, time, object, and alert filters."""
        sql = [
            """
            SELECT DISTINCT f.*, t.latitude, t.longitude, t.altitude_m,
                   t.speed_mps, t.heading_deg, t.battery_pct, t.signal_dbm,
                   t.flight_mode, t.anomaly_flags
            FROM frames f
            LEFT JOIN telemetry t ON f.telemetry_id = t.telemetry_id
            """
        ]
        params: list[Any] = []
        where: list[str] = ["f.session_id = ?"]
        params.append(session_id)

        if alert_id and alert_id.upper() != "ALL":
            sql.append("JOIN alert_evidence ae ON f.frame_id = ae.frame_id")
            where.append("ae.alert_id = ?")
            params.append(alert_id)

        if zone and zone.upper() != "ALL":
            where.append("f.zone = ?")
            params.append(zone)

        if start_ts:
            where.append("f.timestamp >= ?")
            params.append(start_ts)

        if end_ts:
            where.append("f.timestamp <= ?")
            params.append(end_ts)

        if object_id and object_id.upper() != "ALL":
            where.append("f.track_ids LIKE ?")
            params.append(f'%"{object_id}"%')

        if activity and activity.upper() != "ALL":
            where.append("LOWER(f.activity_labels) LIKE ?")
            params.append(f"%{activity.lower()}%")

        if object_class and object_class.upper() != "ALL":
            where.append('LOWER(f.detected_objects) LIKE ?')
            params.append(f'%"object_class": "{object_class.lower()}"%')

        if query and query.strip():
            terms = [tok.strip().lower() for tok in query.strip().split() if tok.strip()]
            for tok in terms:
                like = f"%{tok}%"
                where.append(
                    "("
                    "LOWER(f.frame_id) LIKE ? OR "
                    "LOWER(f.zone) LIKE ? OR "
                    "LOWER(f.description) LIKE ? OR "
                    "LOWER(f.analysis_summary) LIKE ? OR "
                    "LOWER(f.detected_objects) LIKE ? OR "
                    "LOWER(f.activity_labels) LIKE ? OR "
                    "LOWER(f.track_ids) LIKE ? OR "
                    "LOWER(f.event_ids) LIKE ? OR "
                    "LOWER(f.alert_ids) LIKE ?"
                    ")"
                )
                params.extend([like] * 9)

        sql.append("WHERE " + " AND ".join(where))
        sql.append("ORDER BY f.timestamp ASC, f.sequence_num ASC")

        with self.db.connect() as conn:
            rows = conn.execute("\n".join(sql), params).fetchall()

        results: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["detected_objects"] = _json_loads(item.get("detected_objects"), [])
            item["activity_labels"] = _json_loads(item.get("activity_labels"), [])
            item["track_ids"] = _json_loads(item.get("track_ids"), [])
            item["event_ids"] = _json_loads(item.get("event_ids"), [])
            item["alert_ids"] = _json_loads(item.get("alert_ids"), [])
            item["anomaly_flags"] = _json_loads(item.get("anomaly_flags"), [])
            results.append(item)
        return results

    def get_frame(self, frame_id: str) -> dict[str, Any] | None:
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT f.*, t.latitude, t.longitude, t.altitude_m,
                       t.speed_mps, t.heading_deg, t.battery_pct, t.signal_dbm,
                       t.flight_mode, t.anomaly_flags
                FROM frames f
                LEFT JOIN telemetry t ON f.telemetry_id = t.telemetry_id
                WHERE f.frame_id = ?
                """,
                (frame_id,),
            ).fetchone()
        if not row:
            return None
        item = dict(row)
        item["detected_objects"] = _json_loads(item.get("detected_objects"), [])
        item["activity_labels"] = _json_loads(item.get("activity_labels"), [])
        item["track_ids"] = _json_loads(item.get("track_ids"), [])
        item["event_ids"] = _json_loads(item.get("event_ids"), [])
        item["alert_ids"] = _json_loads(item.get("alert_ids"), [])
        item["anomaly_flags"] = _json_loads(item.get("anomaly_flags"), [])
        return item
