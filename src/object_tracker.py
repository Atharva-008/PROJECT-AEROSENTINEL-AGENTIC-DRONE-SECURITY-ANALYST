"""Persistent cross-frame object tracking using deterministic descriptor matching.

Note on limitations: identity association uses simulated text descriptors and
partial identifiers (vehicle color, type, markings, partial plate). It does NOT
perform biometric facial recognition or guarantee real-world visual re-ID.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from src.database import Database
from src.frame_analyzer import DetectedEntity


@dataclass
class TrackUpdate:
    object_id: str
    is_new: bool
    is_repeated_appearance: bool
    previous_zone: str | None
    previous_seen: str | None
    appearance_count: int
    entity: DetectedEntity
    zones: list[str]
    activities: list[str]


class ObjectTracker:
    """Session-scoped object tracker backed by SQLite."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def _next_object_id(self, conn: Any, session_id: str, obj_class: str) -> str:
        prefix = "VEH" if obj_class == "vehicle" else "PER"
        count = conn.execute(
            "SELECT COUNT(*) FROM tracked_objects WHERE session_id = ? AND object_class = ?",
            (session_id, obj_class),
        ).fetchone()[0]
        return f"{prefix}-{count + 1:03d}"

    def _find_existing_object(
        self,
        conn: Any,
        session_id: str,
        entity: DetectedEntity,
    ) -> dict[str, Any] | None:
        # Primary deterministic match on signature key
        row = conn.execute(
            """
            SELECT * FROM tracked_objects
            WHERE session_id = ? AND signature_key = ?
            LIMIT 1
            """,
            (session_id, entity.signature_key),
        ).fetchone()
        if row:
            return dict(row)

        # Secondary attribute match for vehicles carrying matching color + partial plate
        plate = str(entity.attributes.get("plate_partial", "")).strip().lower()
        color = str(entity.attributes.get("color", "")).strip().lower()
        if entity.object_class == "vehicle" and plate and color:
            candidates = conn.execute(
                """
                SELECT * FROM tracked_objects
                WHERE session_id = ? AND object_class = 'vehicle' AND subtype = ?
                """,
                (session_id, entity.subtype),
            ).fetchall()
            for cand in candidates:
                attrs = json.loads(cand["attributes_json"] or "{}")
                if (
                    str(attrs.get("plate_partial", "")).strip().lower() == plate
                    and str(attrs.get("color", "")).strip().lower() == color
                ):
                    return dict(cand)
        return None

    def register_detection(
        self,
        session_id: str,
        frame_id: str,
        timestamp: str,
        zone: str,
        entity: DetectedEntity,
    ) -> TrackUpdate:
        """Create or update a persistent tracked object record and log its appearance."""
        with self.db.connect() as conn:
            existing = self._find_existing_object(conn, session_id, entity)

            if existing is None:
                object_id = self._next_object_id(conn, session_id, entity.object_class)
                zones = [zone]
                activities = [entity.activity]
                conn.execute(
                    """
                    INSERT INTO tracked_objects (
                        object_id, session_id, object_class, subtype, label,
                        signature_key, attributes_json, first_seen, last_seen,
                        appearance_count, zones_json, activities_json,
                        is_authorized, status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, 'ACTIVE')
                    """,
                    (
                        object_id,
                        session_id,
                        entity.object_class,
                        entity.subtype,
                        entity.label,
                        entity.signature_key,
                        json.dumps(entity.attributes),
                        timestamp,
                        timestamp,
                        json.dumps(zones),
                        json.dumps(activities),
                        int(entity.authorized),
                    ),
                )
                is_new = True
                is_repeated = False
                prev_zone = None
                prev_seen = None
                count = 1
            else:
                object_id = existing["object_id"]
                zones = json.loads(existing["zones_json"] or "[]")
                activities = json.loads(existing["activities_json"] or "[]")
                prev_zone = zones[-1] if zones else None
                prev_seen = existing["last_seen"]
                if zone not in zones:
                    zones.append(zone)
                if entity.activity not in activities:
                    activities.append(entity.activity)
                count = int(existing["appearance_count"]) + 1
                merged_attrs = json.loads(existing["attributes_json"] or "{}")
                merged_attrs.update(entity.attributes)

                conn.execute(
                    """
                    UPDATE tracked_objects
                    SET last_seen = ?,
                        appearance_count = ?,
                        zones_json = ?,
                        activities_json = ?,
                        attributes_json = ?,
                        status = ?
                    WHERE object_id = ?
                    """,
                    (
                        timestamp,
                        count,
                        json.dumps(zones),
                        json.dumps(activities),
                        json.dumps(merged_attrs),
                        "REPEATED" if count >= 2 else "ACTIVE",
                        object_id,
                    ),
                )
                is_new = False
                is_repeated = count >= 2

            conn.execute(
                """
                INSERT INTO object_appearances (
                    session_id, object_id, frame_id, timestamp,
                    zone, activity, confidence, descriptor
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    object_id,
                    frame_id,
                    timestamp,
                    zone,
                    entity.activity,
                    entity.confidence,
                    entity.label,
                ),
            )

        return TrackUpdate(
            object_id=object_id,
            is_new=is_new,
            is_repeated_appearance=is_repeated,
            previous_zone=prev_zone,
            previous_seen=prev_seen,
            appearance_count=count,
            entity=entity,
            zones=zones,
            activities=activities,
        )
