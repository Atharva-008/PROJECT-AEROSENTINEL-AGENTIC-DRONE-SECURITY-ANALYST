"""Persistent SQLite frame indexing and search query tests."""

from __future__ import annotations

from src.database import Database
from src.frame_indexer import FrameIndexer
from src.simulation import SimulationOrchestrator


def test_every_processed_frame_is_indexed(
    temp_db: Database, orchestrator: SimulationOrchestrator, indexer: FrameIndexer
) -> None:
    session, results = orchestrator.process_all_frames("FULL_PATROL", reset_existing=True)
    indexed = indexer.search(session["session_id"])
    assert len(results) == 30
    assert len(indexed) == 30


def test_frame_search_by_timestamp_and_keyword(
    temp_db: Database, orchestrator: SimulationOrchestrator, indexer: FrameIndexer
) -> None:
    session, _ = orchestrator.process_all_frames("FULL_PATROL", reset_existing=True)
    sid = session["session_id"]

    trucks = indexer.search(sid, query="pickup")
    assert [f["frame_id"] for f in trucks] == ["FRM-007", "FRM-011", "FRM-014"]

    midnight = indexer.search(
        sid,
        start_ts="2026-12-23T00:30:00Z",
        end_ts="2026-12-23T01:00:00Z",
    )
    assert [f["frame_id"] for f in midnight] == ["FRM-023", "FRM-024", "FRM-025", "FRM-026"]


def test_frame_search_by_object_id_and_alert_id(
    temp_db: Database, orchestrator: SimulationOrchestrator, indexer: FrameIndexer
) -> None:
    session, _ = orchestrator.process_all_frames("FULL_PATROL", reset_existing=True)
    sid = session["session_id"]

    pickup = next(o for o in temp_db.get_tracked_objects(sid) if "pickup" in o["subtype"])
    by_obj = indexer.search(sid, object_id=pickup["object_id"])
    assert len(by_obj) == 3

    intrusion_alert = next(
        a for a in temp_db.get_alerts(sid) if a["category"] == "RESTRICTED_ZONE_INTRUSION"
    )
    by_alert = indexer.search(sid, alert_id=intrusion_alert["alert_id"])
    assert {f["frame_id"] for f in by_alert} == {"FRM-027", "FRM-028"}
