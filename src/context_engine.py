"""Cross-frame contextual reasoning and consolidated event generation."""

from __future__ import annotations

import json
from typing import Any

from src.config import RESTRICTED_ZONES, SecurityPolicy
from src.database import Database
from src.ingestion import parse_iso_timestamp
from src.object_tracker import TrackUpdate
from src.telemetry_processor import TelemetryAnomaly


def is_after_hours(timestamp: str, policy: SecurityPolicy | None = None) -> bool:
    """Return True when timestamp hour lies inside configured restricted hours."""
    pol = policy or SecurityPolicy()
    hour = parse_iso_timestamp(timestamp).hour
    start, end = pol.after_hours_start_hour, pol.after_hours_end_hour
    if start > end:
        return hour >= start or hour < end
    return start <= hour < end


class ContextEngine:
    """Maintains session memory across frames to derive contextual security events."""

    def __init__(self, db: Database, policy: SecurityPolicy | None = None) -> None:
        self.db = db
        self.policy = policy or SecurityPolicy()

    def _next_event_id(self, conn: Any, session_id: str) -> str:
        count = conn.execute(
            "SELECT COUNT(*) FROM events WHERE session_id = ?", (session_id,)
        ).fetchone()[0]
        return f"EVT-{count + 1:04d}"

    def _insert_event(
        self,
        conn: Any,
        session_id: str,
        event_type: str,
        timestamp: str,
        zone: str,
        object_id: str | None,
        severity_hint: str,
        title: str,
        description: str,
        frame_ids: list[str],
        metadata: dict[str, Any] | None = None,
    ) -> str:
        event_id = self._next_event_id(conn, session_id)
        conn.execute(
            """
            INSERT INTO events (
                event_id, session_id, event_type, timestamp, end_timestamp,
                zone, object_id, severity_hint, title, description,
                frame_ids_json, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                session_id,
                event_type,
                timestamp,
                timestamp,
                zone,
                object_id,
                severity_hint,
                title,
                description,
                json.dumps(frame_ids),
                json.dumps(metadata or {}),
            ),
        )
        return event_id

    def reason_over_frame(
        self,
        session_id: str,
        frame_id: str,
        timestamp: str,
        zone: str,
        track_updates: list[TrackUpdate],
        telemetry_anomalies: list[TelemetryAnomaly],
    ) -> tuple[list[str], dict[str, Any]]:
        """Derive contextual events from object tracks, history, time, and telemetry.

        Returns `(event_ids, reasoning_signals)` so the alert engine can act on
        verified cross-frame signals (duration, appearances, restricted-zone access).
        """
        event_ids: list[str] = []
        loitering_signals: list[dict[str, Any]] = []
        repeated_signals: list[dict[str, Any]] = []
        intrusion_signals: list[dict[str, Any]] = []
        after_hours_signals: list[dict[str, Any]] = []

        after_hrs = is_after_hours(timestamp, self.policy)

        with self.db.connect() as conn:
            for upd in track_updates:
                ent = upd.entity
                apps = conn.execute(
                    """
                    SELECT frame_id, timestamp, zone, activity
                    FROM object_appearances
                    WHERE session_id = ? AND object_id = ?
                    ORDER BY timestamp ASC
                    """,
                    (session_id, upd.object_id),
                ).fetchall()
                all_frame_ids = [r["frame_id"] for r in apps]

                # 1. Restricted-zone intrusion
                if zone in RESTRICTED_ZONES and not ent.authorized:
                    eid = self._insert_event(
                        conn,
                        session_id,
                        "RESTRICTED_INTRUSION",
                        timestamp,
                        zone,
                        upd.object_id,
                        "Critical",
                        f"Restricted zone intrusion — {ent.label}",
                        f"{ent.label} ({upd.object_id}) detected inside unauthorised zone '{zone}' during {'restricted hours' if after_hrs else 'daytime hours'}.",
                        all_frame_ids,
                        {"activity": ent.activity, "after_hours": after_hrs},
                    )
                    event_ids.append(eid)
                    intrusion_signals.append(
                        {"object_id": upd.object_id, "label": ent.label, "zone": zone, "frame_ids": all_frame_ids, "after_hours": after_hrs}
                    )

                # 2. Loitering duration check (same zone consecutive/nearby observations)
                if ent.object_class == "person" and not ent.authorized:
                    same_zone_apps = [r for r in apps if r["zone"] == zone]
                    if len(same_zone_apps) >= 2:
                        first_dt = parse_iso_timestamp(same_zone_apps[0]["timestamp"])
                        last_dt = parse_iso_timestamp(same_zone_apps[-1]["timestamp"])
                        dwell_sec = (last_dt - first_dt).total_seconds()
                    else:
                        dwell_sec = 0.0

                    if dwell_sec >= self.policy.loitering_threshold_sec and (
                        len(same_zone_apps) >= self.policy.loitering_min_observations
                        or ent.activity == "loitering"
                    ):
                        sz_frames = [r["frame_id"] for r in same_zone_apps]
                        eid = self._insert_event(
                            conn,
                            session_id,
                            "LOITERING_ACTIVITY",
                            timestamp,
                            zone,
                            upd.object_id,
                            "High",
                            f"Ongoing loitering detected — {ent.label}",
                            f"{ent.label} ({upd.object_id}) remained in {zone} for {int(dwell_sec)}s across {len(same_zone_apps)} observations.",
                            sz_frames,
                            {"dwell_seconds": int(dwell_sec), "observation_count": len(same_zone_apps), "after_hours": after_hrs},
                        )
                        event_ids.append(eid)
                        loitering_signals.append(
                            {
                                "object_id": upd.object_id,
                                "label": ent.label,
                                "zone": zone,
                                "dwell_seconds": int(dwell_sec),
                                "observation_count": len(same_zone_apps),
                                "frame_ids": sz_frames,
                                "after_hours": after_hrs,
                            }
                        )

                # 3. After-hours unverified presence
                if after_hrs and not ent.authorized:
                    eid = self._insert_event(
                        conn,
                        session_id,
                        "AFTER_HOURS_PRESENCE",
                        timestamp,
                        zone,
                        upd.object_id,
                        "High",
                        f"After-hours activity — {ent.label}",
                        f"Unverified {ent.object_class} ({upd.object_id}) detected at {zone} during restricted hours ({self.policy.after_hours_start_hour:02d}:00–{self.policy.after_hours_end_hour:02d}:00 UTC).",
                        all_frame_ids,
                        {"activity": ent.activity},
                    )
                    event_ids.append(eid)
                    after_hours_signals.append(
                        {"object_id": upd.object_id, "label": ent.label, "zone": zone, "frame_ids": [frame_id]}
                    )

                # 4. Repeated vehicle appearance across session
                if (
                    ent.object_class == "vehicle"
                    and upd.appearance_count >= self.policy.repeated_vehicle_min_appearances
                ):
                    zones_text = " → ".join(upd.zones)
                    if not ent.authorized:
                        eid = self._insert_event(
                            conn,
                            session_id,
                            "REPEATED_APPEARANCE",
                            timestamp,
                            zone,
                            upd.object_id,
                            "Medium",
                            f"{ent.label} observed {upd.appearance_count} times",
                            f"{ent.label} ({upd.object_id}) reappeared at {zone}. Session path: {zones_text} ({upd.appearance_count} total observations).",
                            all_frame_ids,
                            {"appearance_count": upd.appearance_count, "zones": upd.zones},
                        )
                        event_ids.append(eid)
                        repeated_signals.append(
                            {
                                "object_id": upd.object_id,
                                "label": ent.label,
                                "zone": zone,
                                "appearance_count": upd.appearance_count,
                                "zones": upd.zones,
                                "frame_ids": all_frame_ids,
                            }
                        )
                    else:
                        eid = self._insert_event(
                            conn,
                            session_id,
                            "AUTHORIZED_ACTIVITY",
                            timestamp,
                            zone,
                            upd.object_id,
                            "INFO",
                            f"Authorised vehicle repeat — {ent.label}",
                            f"Authorised fleet vehicle {ent.label} ({upd.object_id}) observed again at {zone}. Routine session count: {upd.appearance_count}.",
                            all_frame_ids,
                            {"appearance_count": upd.appearance_count, "zones": upd.zones},
                        )
                        event_ids.append(eid)

                # 5. Baseline new / authorised activity logging
                if upd.is_new:
                    ev_type = "AUTHORIZED_ACTIVITY" if ent.authorized else "NEW_OBJECT"
                    sev_hint = "INFO" if ent.authorized else "Low"
                    title = (
                        f"Authorised {ent.object_class} — {ent.label}"
                        if ent.authorized
                        else f"New {ent.object_class} observed — {ent.label}"
                    )
                    desc = (
                        f"{ent.label} ({upd.object_id}) entered monitoring record at {zone} "
                        f"performing '{ent.activity.replace('_', ' ')}'."
                    )
                    eid = self._insert_event(
                        conn,
                        session_id,
                        ev_type,
                        timestamp,
                        zone,
                        upd.object_id,
                        sev_hint,
                        title,
                        desc,
                        [frame_id],
                        {"authorized": ent.authorized, "activity": ent.activity},
                    )
                    event_ids.append(eid)

            # 6. Telemetry safety anomaly events
            for anom in telemetry_anomalies:
                eid = self._insert_event(
                    conn,
                    session_id,
                    "TELEMETRY_ANOMALY",
                    timestamp,
                    zone,
                    None,
                    anom.severity,
                    f"Telemetry anomaly: {anom.code.replace('_', ' ').title()}",
                    anom.message,
                    [frame_id],
                    anom.to_dict(),
                )
                event_ids.append(eid)

        return event_ids, {
            "loitering": loitering_signals,
            "repeated": repeated_signals,
            "intrusion": intrusion_signals,
            "after_hours": after_hours_signals,
            "telemetry_anomalies": telemetry_anomalies,
            "is_after_hours": after_hrs,
        }
