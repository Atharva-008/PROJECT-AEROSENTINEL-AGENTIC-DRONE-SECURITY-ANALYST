"""Shared pytest fixtures creating isolated temporary SQLite databases."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.config import SecurityPolicy
from src.database import Database
from src.frame_indexer import FrameIndexer
from src.simulation import SimulationOrchestrator


@pytest.fixture()
def temp_db(tmp_path: Path) -> Database:
    return Database(db_path=tmp_path / "test_aerosentinel.db")


@pytest.fixture()
def policy() -> SecurityPolicy:
    return SecurityPolicy(
        loitering_threshold_sec=120,
        loitering_min_observations=3,
        after_hours_start_hour=22,
        after_hours_end_hour=6,
        max_altitude_m=120.0,
        min_altitude_m=10.0,
        max_speed_mps=18.0,
        min_battery_pct=20.0,
    )


@pytest.fixture()
def orchestrator(temp_db: Database, policy: SecurityPolicy) -> SimulationOrchestrator:
    return SimulationOrchestrator(temp_db, policy=policy)


@pytest.fixture()
def indexer(temp_db: Database) -> FrameIndexer:
    return FrameIndexer(temp_db)
