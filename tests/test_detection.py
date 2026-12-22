"""Detection and frame interpretation tests."""

from __future__ import annotations

from src.database import Database
from src.frame_analyzer import analyze_frame
from src.simulation import SimulationOrchestrator


def test_vehicle_appearance_logged_correctly(temp_db: Database, orchestrator: SimulationOrchestrator) -> None:
    session, _ = orchestrator.process_all_frames("SCENARIO_A", reset_existing=True)
    objects = temp_db.get_tracked_objects(session["session_id"])
    vehicles = [o for o in objects if o["object_class"] == "vehicle"]
    assert any("blue pickup truck" in v["label"].lower() for v in vehicles)


def test_raw_text_fallback_extracts_vehicle() -> None:
    res = analyze_frame(
        frame_id="FRM-TEST-1",
        zone="Main Entrance Gate",
        description="Blue pickup truck with plate 7729 approaching main entrance gate.",
        observations=None,
    )
    assert not res.is_clear_scene
    assert len(res.detected_entities) == 1
    ent = res.detected_entities[0]
    assert ent.object_class == "vehicle"
    assert ent.subtype == "pickup_truck"
    assert ent.attributes["color"] == "blue"
    assert ent.attributes["plate_partial"] == "7729"


def test_clear_scene_yields_no_entities() -> None:
    res = analyze_frame(
        frame_id="FRM-CLEAR",
        zone="Perimeter Fencing",
        description="North perimeter fencing line inspected end-to-end. No breaches detected.",
        observations=[],
    )
    assert res.is_clear_scene is True
    assert res.detected_entities == []
    assert res.activity_labels == ["clear_patrol"]
