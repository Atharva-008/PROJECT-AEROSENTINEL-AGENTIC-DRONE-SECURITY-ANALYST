# AeroSentinel — Agentic Drone Security Analyst

**Live Demo:** [project-aerosentinel-agentic-drone-security-analyst-my5pn46mpb.streamlit.app](https://project-aerosentinel-agentic-drone-security-analyst-my5pn46mpb.streamlit.app/)

> **Prototype Notice:** All video-frame descriptions and drone telemetry streams are **simulated** using a deterministic, reproducible dataset (`data/demo_scenarios.json`). No live drone or physical camera is connected.

AeroSentinel is an enterprise-style physical-AI security intelligence prototype built with Python, Streamlit, SQLite, Pandas, Plotly, and optional Google Gemini API integration. It demonstrates the full autonomous security monitoring pipeline:

```text
INPUT DATA → ALIGNED INGESTION → FRAME ANALYSIS → OBJECT TRACKING
→ CONTEXTUAL REASONING → ALERT GENERATION → FRAME INDEXING → AI SECURITY INSIGHTS
```

## Key Capabilities

- **Operations Command Center (`OVERVIEW`)** — Editorial dark-mode hero with wireframe CAD drone artwork, live SQLite-derived KPI strip, event timeline, telemetry altitude/battery chart, activity & zone distributions, critical alerts, and executive summary.
- **Live Operations (`LIVE OPERATIONS`)** — Step-by-step and autoplay simulated drone monitoring console with tactical SVG property map (7 zones + East Substation No-Fly Zone), live telemetry HUD, and timestamp-aligned event feed.
- **Event Intelligence (`EVENT INTELLIGENCE`)** — Persistent cross-frame object tracking (`VEH-xxx`, `PER-xxx`) demonstrating repeated vehicle appearance consolidation (blue pickup truck `7729` across Gate → Parking → Loading Area) with full appearance history inspector.
- **Security Alerts (`SECURITY ALERTS`)** — Deterministic 5-rule engine (Restricted Zone Intrusion, Person Loitering, After-Hours Activity, Repeated Vehicle Appearance, Telemetry Anomaly) with incident-key deduplication, SQLite-backed frame evidence linking, and working Acknowledge / Investigating / Resolve triage actions.
- **Frame Index (`FRAME INDEX`)** — Persistent SQLite repository searchable by keyword, zone, object class, activity, track ID, alert ID, and ISO timestamp range.
- **AI Security Analyst (`AI SECURITY ANALYST`)** — Retrieval-grounded conversational Q&A citing exact Frame IDs, Object IDs, Alert IDs, zones, and timestamps. Uses optional Google Gemini API when configured; falls back transparently to a deterministic local retrieval engine.
- **System Architecture (`SYSTEM ARCHITECTURE`)** — Visual 9-stage pipeline diagram, live SQLite table health counts, and an interactive runner for the real `pytest` test suite.

## Quick Start

### Linux / macOS

```bash
cd AeroSentinel
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # Optional: add GEMINI_API_KEY
streamlit run app.py
```

### Windows

Double-click or run `run_windows.bat` from the `AeroSentinel` folder. It automatically creates `.venv`, installs dependencies, copies `.env.example` to `.env` if absent, and launches Streamlit on `http://localhost:8501`.

## Running Automated Tests

```bash
.venv/bin/python -m pytest -v
```

Tests run against isolated temporary SQLite databases and verify detection, persistent tracking, loitering/after-hours/intrusion/telemetry alerts, alert deduplication, normal-activity suppression, frame indexing, timestamp & object search, and evidence integrity.

## Optional Gemini API Configuration

AeroSentinel works **100% locally without any API key**. To enable optional Gemini-assisted natural-language synthesis:

1. Copy `.env.example` to `.env` (or configure `.streamlit/secrets.toml` on Streamlit Community Cloud).
2. Set `GEMINI_API_KEY=your_api_key_here` and optionally `GEMINI_MODEL=gemini-2.5-flash`.
3. Never commit API keys to source control.

The UI transparently reports whether `GEMINI API` or `DETERMINISTIC LOCAL FALLBACK` is active.

## Deploying to Streamlit Community Cloud

1. Push the `AeroSentinel` directory to a GitHub repository.
2. Open Streamlit Community Cloud and create a new app pointing to `app.py`.
3. Python dependencies are installed automatically from `requirements.txt`.
4. (Optional) Add `GEMINI_API_KEY` inside App Settings → Secrets.

## Limitations & Responsible Design

- **Simulated inputs:** Frame descriptions and telemetry are synthetic JSON records; no live MAVLink/RTSP feed is connected.
- **Non-biometric tracking:** Cross-frame identity matching uses simulated text descriptors (vehicle color, type, markings, partial plate). It does **not** perform facial recognition or guarantee real-world visual re-identification.
- **Evidence-grounded responses:** The AI analyst queries SQLite before answering and explicitly states when available records do not establish an answer.

## Project Structure

```text
AeroSentinel/
├── app.py
├── requirements.txt
├── README.md
├── .env.example
├── run_windows.bat
├── .streamlit/config.toml
├── docs/ARCHITECTURE.md
├── src/
│   ├── config.py
│   ├── database.py
│   ├── telemetry_processor.py
│   ├── ingestion.py
│   ├── frame_analyzer.py
│   ├── object_tracker.py
│   ├── context_engine.py
│   ├── alert_engine.py
│   ├── frame_indexer.py
│   ├── ai_analyst.py
│   ├── simulation.py
│   └── ui_components.py
├── data/demo_scenarios.json
├── tests/
│   ├── conftest.py
│   ├── test_detection.py
│   ├── test_tracking.py
│   ├── test_alerts.py
│   ├── test_indexing.py
│   └── test_telemetry.py
└── assets/
    ├── styles.css
    └── images/hero_drone.jpg
```
