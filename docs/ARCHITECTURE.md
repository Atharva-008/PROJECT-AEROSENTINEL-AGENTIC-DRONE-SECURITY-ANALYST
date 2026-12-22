# AeroSentinel — System Architecture

## 1. End-to-End Pipeline

```mermaid
flowchart LR
    A["1. Simulated Frames & Telemetry<br/>(demo_scenarios.json)"] --> B["2. Timestamp Alignment<br/>(ingestion.py)"]
    B --> C["3. Telemetry Safety Check<br/>(telemetry_processor.py)"]
    B --> D["4. Frame Interpretation<br/>(frame_analyzer.py)"]
    D --> E["5. Cross-Frame Tracking<br/>(object_tracker.py)"]
    C --> F["6. Context Engine<br/>(context_engine.py)"]
    E --> F
    F --> G["7. Alert Engine + Dedup<br/>(alert_engine.py)"]
    G --> H["8. SQLite Frame Index<br/>(frame_indexer.py)"]
    H --> I["9. AI Security Analyst<br/>(ai_analyst.py)"]
    H --> J["Command UI<br/>(app.py)"]
    I --> J
```

## 2. Classification by Execution Mode

| Stage | Module | Mode | Responsibility |
|---|---|---|---|
| 1 | `data/demo_scenarios.json` | Simulated | Reproducible 30-frame patrol & Scenarios A–E |
| 2 | `src/ingestion.py` | Deterministic | Validates UTC timestamp skew (`<= 5s`) between frame and telemetry |
| 3 | `src/telemetry_processor.py` | Deterministic | Enforces geofence, no-fly boundary, altitude, speed, battery, RF limits |
| 4 | `src/frame_analyzer.py` | Deterministic | Extracts objects, colors, partial plates, authorization & activity labels |
| 5 | `src/object_tracker.py` | Deterministic | Assigns persistent `VEH-xxx` / `PER-xxx` IDs via descriptor matching |
| 6 | `src/context_engine.py` | Deterministic | Computes dwell durations, repeated counts, restricted-hour flags |
| 7 | `src/alert_engine.py` | Deterministic | Evaluates 5 rules with incident-key deduplication & evidence links |
| 8 | `src/frame_indexer.py` | Deterministic | Multi-criteria SQLite retrieval (text, zone, time, object, alert) |
| 9 | `src/ai_analyst.py` | AI-Assisted / Fallback | Evidence-first Q&A via optional Gemini API or deterministic local synthesizer |

## 3. SQLite Data Model

Eight normalized tables with `PRAGMA foreign_keys = ON` and targeted indexes:

- `monitoring_sessions` — Active/historical scenario session state & cursor
- `telemetry` — Time-series GPS, altitude, speed, heading, battery, signal & anomaly flags
- `frames` — Indexed frame records with JSON metadata & links to telemetry/tracks/events/alerts
- `tracked_objects` — Persistent session object registry & aggregated zones/activities
- `object_appearances` — Per-frame chronological appearance ledger (FK → `tracked_objects`, `frames`)
- `events` — Consolidated contextual events (`NEW_OBJECT`, `REPEATED_APPEARANCE`, `LOITERING_ACTIVITY`, etc.)
- `alerts` — Deduplicated security alerts keyed by `incident_key` with triage lifecycle (`OPEN` → `ACKNOWLEDGED` → `INVESTIGATING` → `RESOLVED`)
- `alert_evidence` — Many-to-many join linking each alert strictly to valid supporting `frames`
