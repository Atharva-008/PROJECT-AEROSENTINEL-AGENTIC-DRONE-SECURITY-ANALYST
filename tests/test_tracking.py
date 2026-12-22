"""Cross-frame object tracking and contextual reasoning tests."""

from __future__ import annotations

from src.ai_analyst import SecurityAnalyst
from src.database import Database
from src.simulation import SimulationOrchestrator


def test_repeated_vehicle_retains_object_id(temp_db: Database, orchestrator: SimulationOrchestrator) -> None:
    session, _ = orchestrator.process_all_frames("SCENARIO_A", reset_existing=True)
    sid = session["session_id"]

    objects = temp_db.get_tracked_objects(sid)
    pickups = [o for o in objects if "pickup" in o["subtype"]]
    assert len(pickups) == 1, "Same blue pickup truck must consolidate to ONE persistent object ID"

    truck = pickups[0]
    assert truck["appearance_count"] == 3
    assert "Main Entrance Gate" in truck["zones"]
    assert "Parking Area" in truck["zones"]
    assert "Loading and Unloading Area" in truck["zones"]

    appearances = temp_db.get_object_appearances(sid, truck["object_id"])
    assert [a["frame_id"] for a in appearances] == ["FRM-007", "FRM-011", "FRM-014"]

    events = temp_db.get_events(sid)
    assert any(e["event_type"] == "REPEATED_APPEARANCE" and e["object_id"] == truck["object_id"] for e in events)


def test_ai_analyst_answers_grounded_repeated_query(temp_db: Database, orchestrator: SimulationOrchestrator) -> None:
    session, _ = orchestrator.process_all_frames("FULL_PATROL", reset_existing=True)
    analyst = SecurityAnalyst(temp_db)
    resp = analyst.ask(session["session_id"], "Which objects appeared more than once?")
    assert "Blue Pickup Truck" in resp.answer
    assert len(resp.evidence_frame_ids) >= 3
    assert len(resp.related_object_ids) >= 1


def test_all_suggested_analyst_questions_succeed(temp_db: Database, orchestrator: SimulationOrchestrator) -> None:
    from src.ai_analyst import SUGGESTED_QUESTIONS

    session, _ = orchestrator.process_all_frames("FULL_PATROL", reset_existing=True)
    analyst = SecurityAnalyst(temp_db)
    for q in SUGGESTED_QUESTIONS:
        resp = analyst.ask(session["session_id"], q)
        assert resp.answer and len(resp.answer.strip()) > 10

    unknown = analyst.ask(session["session_id"], "Did a helicopter or submarine appear?")
    assert "does **not**" in unknown.answer.lower() or "insufficient" in unknown.answer.lower()
