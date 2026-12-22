"""Alert engine rules, deduplication, evidence integrity, and triage tests."""

from __future__ import annotations

from src.database import Database
from src.simulation import SimulationOrchestrator


def test_loitering_and_after_hours_alerts_with_deduplication(
    temp_db: Database, orchestrator: SimulationOrchestrator
) -> None:
    session, _ = orchestrator.process_all_frames("SCENARIO_B", reset_existing=True)
    sid = session["session_id"]
    alerts = temp_db.get_alerts(sid)

    loiter_alerts = [a for a in alerts if a["category"] == "PERSON_LOITERING"]
    after_hrs_alerts = [a for a in alerts if a["category"] == "AFTER_HOURS_ACTIVITY"]

    # Deduplication: exactly ONE loitering alert and ONE after-hours alert for the continuous incident
    assert len(loiter_alerts) == 1
    assert loiter_alerts[0]["severity"] == "High"
    assert loiter_alerts[0]["occurrence_count"] >= 2
    assert set(loiter_alerts[0]["supporting_frame_ids"]).issuperset({"FRM-023", "FRM-024", "FRM-025"})

    assert len(after_hrs_alerts) == 1
    assert after_hrs_alerts[0]["occurrence_count"] == 4


def test_restricted_zone_intrusion_alert(temp_db: Database, orchestrator: SimulationOrchestrator) -> None:
    session, _ = orchestrator.process_all_frames("SCENARIO_C", reset_existing=True)
    alerts = temp_db.get_alerts(session["session_id"])

    intrusions = [a for a in alerts if a["category"] == "RESTRICTED_ZONE_INTRUSION"]
    assert len(intrusions) == 1
    assert intrusions[0]["severity"] == "Critical"
    assert set(intrusions[0]["supporting_frame_ids"]) == {"FRM-027", "FRM-028"}


def test_normal_authorized_activity_no_high_alerts(
    temp_db: Database, orchestrator: SimulationOrchestrator
) -> None:
    session, _ = orchestrator.process_all_frames("SCENARIO_D", reset_existing=True)
    alerts = temp_db.get_alerts(session["session_id"])
    severe = [a for a in alerts if a["severity"] in ("Critical", "High")]
    assert severe == []


def test_all_alert_evidence_references_valid_frames(
    temp_db: Database, orchestrator: SimulationOrchestrator
) -> None:
    session, _ = orchestrator.process_all_frames("FULL_PATROL", reset_existing=True)
    sid = session["session_id"]
    valid_fids = {f["frame_id"] for f in temp_db.get_frames(sid)}
    alerts = temp_db.get_alerts(sid)
    assert len(alerts) >= 4
    for a in alerts:
        assert len(a["supporting_frame_ids"]) >= 1
        assert set(a["supporting_frame_ids"]).issubset(valid_fids)


def test_alert_status_transitions_persist(
    temp_db: Database, orchestrator: SimulationOrchestrator
) -> None:
    session, _ = orchestrator.process_all_frames("SCENARIO_C", reset_existing=True)
    alert_id = temp_db.get_alerts(session["session_id"])[0]["alert_id"]

    assert temp_db.update_alert_status(alert_id, "ACKNOWLEDGED")
    refreshed = {a["alert_id"]: a for a in temp_db.get_alerts(session["session_id"])}
    assert refreshed[alert_id]["status"] == "ACKNOWLEDGED"
    assert refreshed[alert_id]["acknowledged"] is True

    assert temp_db.update_alert_status(alert_id, "INVESTIGATING")
    assert temp_db.update_alert_status(alert_id, "RESOLVED")
    refreshed = {a["alert_id"]: a for a in temp_db.get_alerts(session["session_id"])}
    assert refreshed[alert_id]["status"] == "RESOLVED"
