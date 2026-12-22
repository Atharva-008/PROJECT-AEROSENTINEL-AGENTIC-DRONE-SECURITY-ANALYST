"""Deterministic rule-based security alert engine with incident deduplication.

Every alert links directly to supporting frame evidence in `alert_evidence`.
Ongoing incidents reuse the same `incident_key` so continuous multi-frame
events consolidate into one alert rather than flooding operators with duplicates.
"""

from __future__ import annotations

from typing import Any

from src.config import SecurityPolicy
from src.database import Database, utc_now_iso


class AlertEngine:
    """Evaluates contextual signals into deduplicated, evidence-backed alerts."""

    def __init__(self, db: Database, policy: SecurityPolicy | None = None) -> None:
        self.db = db
        self.policy = policy or SecurityPolicy()

    def _next_alert_id(self, conn: Any, session_id: str) -> str:
        count = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE session_id = ?", (session_id,)
        ).fetchone()[0]
        return f"ALT-{count + 1:04d}"

    def _upsert_alert(
        self,
        conn: Any,
        session_id: str,
        incident_key: str,
        category: str,
        severity: str,
        timestamp: str,
        zone: str,
        object_id: str | None,
        title: str,
        description: str,
        trigger_reason: str,
        recommended_response: str,
        frame_ids: list[str],
    ) -> str:
        now = utc_now_iso()
        existing = conn.execute(
            """
            SELECT alert_id, occurrence_count FROM alerts
            WHERE session_id = ? AND incident_key = ?
            LIMIT 1
            """,
            (session_id, incident_key),
        ).fetchone()

        if existing:
            alert_id = existing["alert_id"]
            conn.execute(
                """
                UPDATE alerts
                SET last_triggered_at = ?,
                    description = ?,
                    trigger_reason = ?,
                    occurrence_count = ?,
                    updated_at = ?
                WHERE alert_id = ?
                """,
                (
                    timestamp,
                    description,
                    trigger_reason,
                    int(existing["occurrence_count"]) + 1,
                    now,
                    alert_id,
                ),
            )
        else:
            alert_id = self._next_alert_id(conn, session_id)
            conn.execute(
                """
                INSERT INTO alerts (
                    alert_id, session_id, incident_key, category, severity,
                    timestamp, last_triggered_at, zone, object_id,
                    title, description, trigger_reason, recommended_response,
                    status, acknowledged, occurrence_count, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', 0, 1, ?)
                """,
                (
                    alert_id,
                    session_id,
                    incident_key,
                    category,
                    severity,
                    timestamp,
                    timestamp,
                    zone,
                    object_id,
                    title,
                    description,
                    trigger_reason,
                    recommended_response,
                    now,
                ),
            )

        for fid in frame_ids:
            conn.execute(
                """
                INSERT OR IGNORE INTO alert_evidence (alert_id, frame_id, note, added_at)
                VALUES (?, ?, ?, ?)
                """,
                (alert_id, fid, f"Supporting observation for {category}", now),
            )

        return alert_id

    def evaluate_signals(
        self,
        session_id: str,
        frame_id: str,
        timestamp: str,
        zone: str,
        signals: dict[str, Any],
    ) -> list[str]:
        """Apply all 5 deterministic alert rules and return touched alert IDs."""
        touched_ids: list[str] = []

        with self.db.connect() as conn:
            # Rule 1: Restricted Zone Intrusion
            for sig in signals.get("intrusion", []):
                aid = self._upsert_alert(
                    conn,
                    session_id=session_id,
                    incident_key=f"INTRUSION:{sig['object_id']}:{sig['zone']}",
                    category="RESTRICTED_ZONE_INTRUSION",
                    severity="Critical",
                    timestamp=timestamp,
                    zone=sig["zone"],
                    object_id=sig["object_id"],
                    title=f"Restricted Zone Intrusion — {sig['label']}",
                    description=(
                        f"{sig['label']} ({sig['object_id']}) breached the unauthorised zone '{sig['zone']}'. "
                        f"Tracked across {len(sig['frame_ids'])} supporting frame(s)."
                    ),
                    trigger_reason=(
                        f"Unverified entity entered restricted boundary '{sig['zone']}'"
                        + (" during after-hours window." if sig.get("after_hours") else ".")
                    ),
                    recommended_response=(
                        "Dispatch on-site response team immediately, keep drone in safe orbit above perimeter, "
                        "lock adjacent building doors, and preserve frame evidence."
                    ),
                    frame_ids=sig["frame_ids"],
                )
                touched_ids.append(aid)

            # Rule 2: Person Loitering
            for sig in signals.get("loitering", []):
                sev = "High" if sig.get("after_hours") else "Medium"
                aid = self._upsert_alert(
                    conn,
                    session_id=session_id,
                    incident_key=f"LOITERING:{sig['object_id']}:{sig['zone']}",
                    category="PERSON_LOITERING",
                    severity=sev,
                    timestamp=timestamp,
                    zone=sig["zone"],
                    object_id=sig["object_id"],
                    title=f"Person Loitering — {sig['label']}",
                    description=(
                        f"{sig['label']} ({sig['object_id']}) remained at {sig['zone']} for "
                        f"{sig['dwell_seconds']} seconds across {sig['observation_count']} observations."
                    ),
                    trigger_reason=(
                        f"Dwell duration {sig['dwell_seconds']}s exceeded configured threshold "
                        f"({self.policy.loitering_threshold_sec}s) in {sig['zone']}."
                    ),
                    recommended_response=(
                        "Verify individual identity via gate guard radio, illuminate perimeter lighting, "
                        "and monitor live drone feed until subject departs."
                    ),
                    frame_ids=sig["frame_ids"],
                )
                touched_ids.append(aid)

            # Rule 3: After-Hours Activity
            for sig in signals.get("after_hours", []):
                aid = self._upsert_alert(
                    conn,
                    session_id=session_id,
                    incident_key=f"AFTER_HOURS:{sig['object_id']}:{sig['zone']}",
                    category="AFTER_HOURS_ACTIVITY",
                    severity="High",
                    timestamp=timestamp,
                    zone=sig["zone"],
                    object_id=sig["object_id"],
                    title=f"After-Hours Activity — {sig['label']}",
                    description=(
                        f"Unverified presence of {sig['label']} ({sig['object_id']}) recorded at {sig['zone']} "
                        f"outside permitted operating hours."
                    ),
                    trigger_reason=(
                        f"Observation occurred inside restricted hours "
                        f"({self.policy.after_hours_start_hour:02d}:00–{self.policy.after_hours_end_hour:02d}:00 UTC)."
                    ),
                    recommended_response=(
                        "Cross-check night maintenance log and contact shift supervisor to verify authorisation."
                    ),
                    frame_ids=sig["frame_ids"],
                )
                touched_ids.append(aid)

            # Rule 4: Repeated Vehicle Appearance
            for sig in signals.get("repeated", []):
                zones_path = " → ".join(sig["zones"])
                aid = self._upsert_alert(
                    conn,
                    session_id=session_id,
                    incident_key=f"REPEATED_VEHICLE:{sig['object_id']}",
                    category="REPEATED_VEHICLE_APPEARANCE",
                    severity="Medium",
                    timestamp=timestamp,
                    zone=sig["zone"],
                    object_id=sig["object_id"],
                    title=f"Repeated Vehicle Appearance — {sig['label']}",
                    description=(
                        f"{sig['label']} ({sig['object_id']}) observed {sig['appearance_count']} times "
                        f"across the monitoring session. Observed route: {zones_path}."
                    ),
                    trigger_reason=(
                        f"Unverified identifiable vehicle reached {sig['appearance_count']} appearances "
                        f"(threshold: {self.policy.repeated_vehicle_min_appearances})."
                    ),
                    recommended_response=(
                        "Flag vehicle details at main entrance gate security desk and inspect parking/loading areas "
                        "for unscheduled visitor clearance."
                    ),
                    frame_ids=sig["frame_ids"],
                )
                touched_ids.append(aid)

            # Rule 5: Telemetry Anomaly
            anomalies = signals.get("telemetry_anomalies", [])
            if anomalies:
                highest = sorted(
                    anomalies,
                    key=lambda a: {"Critical": 1, "High": 2, "Medium": 3, "Low": 4}.get(a.severity, 5),
                )[0]
                summary_lines = "; ".join(a.message for a in anomalies)
                aid = self._upsert_alert(
                    conn,
                    session_id=session_id,
                    incident_key=f"TELEMETRY:{session_id}:SAFETY",
                    category="TELEMETRY_ANOMALY",
                    severity=highest.severity,
                    timestamp=timestamp,
                    zone=zone,
                    object_id=None,
                    title=f"Drone Telemetry Anomaly ({len(anomalies)} violation{'s' if len(anomalies) > 1 else ''})",
                    description=summary_lines,
                    trigger_reason=(
                        "One or more simulated drone telemetry limits or geofence boundaries were breached: "
                        + ", ".join(a.code for a in anomalies)
                        + "."
                    ),
                    recommended_response=(
                        "Initiate Return-To-Home (RTH) override, inspect flight logs, verify wind/RF interference, "
                        "and recharge or swap battery before relaunching patrol."
                    ),
                    frame_ids=[frame_id],
                )
                touched_ids.append(aid)

        return list(dict.fromkeys(touched_ids))
