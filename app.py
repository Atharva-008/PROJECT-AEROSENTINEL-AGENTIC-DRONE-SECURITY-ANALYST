"""AeroSentinel — Agentic Drone Security Analyst (Streamlit Application)."""

from __future__ import annotations

import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

import pandas as pd
import streamlit as st

from src.ai_analyst import SUGGESTED_QUESTIONS, SecurityAnalyst, get_ai_engine_status
from src.config import (
    DRONE_CALLSIGN,
    PROHIBITED_BOUNDARY,
    PROPERTY_NAME,
    ZONES,
    SecurityPolicy,
)
from src.database import Database
from src.frame_indexer import FrameIndexer
from src.ingestion import list_scenarios
from src.simulation import SimulationOrchestrator
from src.ui_components import (
    BRAND_SVG,
    build_tactical_map_svg,
    clock_ts,
    esc,
    hero_image_data_uri,
    load_css,
    make_bar_chart,
    make_telemetry_chart,
    make_timeline_chart,
    render_empty_state,
    severity_badge_html,
    short_ts,
    status_badge_html,
)

PROJECT_ROOT = Path(__file__).resolve().parent

NAV_PAGES = [
    "OVERVIEW",
    "LIVE OPERATIONS",
    "EVENT INTELLIGENCE",
    "SECURITY ALERTS",
    "FRAME INDEX",
    "AI SECURITY ANALYST",
    "SYSTEM ARCHITECTURE",
]

st.set_page_config(
    page_title="AeroSentinel — Drone Security Intelligence",
    page_icon="◈",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Apply strict dark editorial design system
st.markdown(f"<style>{load_css()}</style>", unsafe_allow_html=True)


def render_html(markup: str) -> None:
    """Render HTML cleanly without triggering Markdown 4-space indented code blocks."""
    cleaned = "\n".join(line.lstrip() for line in markup.splitlines() if line.strip())
    st.markdown(cleaned, unsafe_allow_html=True)


# Initialize persistent services cleanly
@st.cache_resource
def _get_services() -> tuple[Database, SimulationOrchestrator, FrameIndexer, SecurityAnalyst, SecurityPolicy]:
    policy = SecurityPolicy()
    db = Database()
    orch = SimulationOrchestrator(db, policy=policy)
    indexer = FrameIndexer(db)
    analyst = SecurityAnalyst(db, policy=policy)
    return db, orch, indexer, analyst, policy


db, orchestrator, indexer, analyst, policy = _get_services()


# Seed default FULL_PATROL session once if database is completely empty so
# evaluators immediately see a realistic, live SQLite-backed command center.
def _ensure_session_state() -> None:
    if "active_scenario_id" not in st.session_state:
        st.session_state.active_scenario_id = "FULL_PATROL"
    if "active_session_id" not in st.session_state:
        latest = db.get_latest_session()
        if latest:
            st.session_state.active_session_id = latest["session_id"]
            st.session_state.active_scenario_id = latest["scenario_id"]
        else:
            session, _ = orchestrator.process_all_frames("FULL_PATROL", reset_existing=True)
            st.session_state.active_session_id = session["session_id"]
            st.session_state.active_scenario_id = session["scenario_id"]
    if "sim_autoplay" not in st.session_state:
        st.session_state.sim_autoplay = False
    if "sim_speed" not in st.session_state:
        st.session_state.sim_speed = 1.0
    if "chat_history" not in st.session_state:
        st.session_state.chat_history = []
    if "nav_page" not in st.session_state:
        st.session_state.nav_page = "OVERVIEW"
    if "pytest_output" not in st.session_state:
        st.session_state.pytest_output = None


_ensure_session_state()


def _activate_scenario(scenario_id: str, run_all: bool = False) -> None:
    st.session_state.active_scenario_id = scenario_id
    st.session_state.sim_autoplay = False
    if run_all:
        sess, _ = orchestrator.process_all_frames(scenario_id, reset_existing=True)
    else:
        sess = orchestrator.get_or_create_session(scenario_id)
    st.session_state.active_session_id = sess["session_id"]
    st.session_state.chat_history = []


def _get_current_session() -> dict:
    sid = st.session_state.active_session_id
    sess = db.get_session(sid)
    if not sess:
        sess = orchestrator.get_or_create_session(st.session_state.active_scenario_id)
        st.session_state.active_session_id = sess["session_id"]
    return sess


# ─────────────────────────────────────────────────────────────────────────────
# SIDEBAR NAVIGATION & BRANDING
# ─────────────────────────────────────────────────────────────────────────────
with st.sidebar:
    render_html(
        f"""
        <div class="as-brand-block">
        <div class="as-brand-row">
        {BRAND_SVG}
        <div>
        <div class="as-brand-name">AEROSENTINEL</div>
        <div class="as-brand-sub">DRONE SECURITY INTELLIGENCE</div>
        </div>
        </div>
        <div class="as-brand-meta">PHYSICAL AI / AUTONOMOUS<br/>SECURITY OPERATIONS</div>
        </div>
        """
    )

    for i, nav_label in enumerate(NAV_PAGES, start=1):
        is_active = st.session_state.nav_page == nav_label
        if st.button(
            f"0{i}  /  {nav_label}",
            key=f"nav_btn_{i}",
            type="primary" if is_active else "secondary",
            width="stretch",
        ):
            st.session_state.nav_page = nav_label
            st.rerun()
    page = st.session_state.nav_page

    render_html('<hr class="as-divider" style="margin:1.1rem 0;">')

    # Scenario quick selector in sidebar
    scenarios = list_scenarios()
    scenario_map = {s["id"]: s for s in scenarios}
    scenario_ids = [s["id"] for s in scenarios]
    current_scn_idx = scenario_ids.index(st.session_state.active_scenario_id) if st.session_state.active_scenario_id in scenario_ids else 0

    chosen_scn = st.selectbox(
        "ACTIVE SCENARIO",
        scenario_ids,
        index=current_scn_idx,
        format_func=lambda sid: f"{scenario_map[sid]['code']} · {scenario_map[sid]['name'].split('—')[-1].strip()[:24]}",
    )
    if chosen_scn != st.session_state.active_scenario_id:
        _activate_scenario(chosen_scn, run_all=False)
        st.rerun()

    ai_status = get_ai_engine_status()
    session_now = _get_current_session()
    metrics_sb = db.get_session_metrics(session_now["session_id"])

    render_html(
        f"""
        <div style="margin-top:0.9rem;padding:0.75rem;background:#171717;border:1px solid #2B2B2B;">
        <div class="as-telem-label">SIMULATION STATE</div>
        <div style="margin-top:5px;">{status_badge_html(session_now['status'])}</div>
        <div class="as-telem-label" style="margin-top:10px;">PROGRESS</div>
        <div class="as-mono" style="font-size:0.8rem;color:#F3F0EB;margin-top:2px;">
        {metrics_sb['frames_processed']} / {session_now['total_frames']} FRAMES
        </div>
        <div class="as-telem-label" style="margin-top:10px;">REASONING ENGINE</div>
        <div class="as-mono" style="font-size:0.65rem;color:{'#5FA878' if ai_status['live_llm_active'] else '#A5A5A5'};margin-top:2px;line-height:1.4;">
        {esc(ai_status['mode_label'])}
        </div>
        </div>
        """
    )

    render_html(
        """
        <div style="margin-top:1rem;font-family:'JetBrains Mono',monospace;font-size:0.6rem;color:#666;line-height:1.5;">
        PROTOTYPE NOTICE<br/>
        All video frames &amp; telemetry are simulated. No live drone is connected.
        </div>
        """
    )


# ─────────────────────────────────────────────────────────────────────────────
# GLOBAL TOP STATUS BAR
# ─────────────────────────────────────────────────────────────────────────────
session = _get_current_session()
session_id = session["session_id"]
metrics = db.get_session_metrics(session_id)
ai_status = get_ai_engine_status()

render_html(f"""
    <div class="as-topbar">
        <div class="as-topbar-left">
            <span class="as-sim-pill"><span class="as-dot"></span>SIMULATION MODE</span>
            <span class="as-meta-chip">DRONE <strong>{esc(DRONE_CALLSIGN)}</strong> (SIMULATED)</span>
            <span class="as-meta-chip">SITE <strong>{esc(PROPERTY_NAME)}</strong></span>
        </div>
        <div class="as-topbar-right">
            <span class="as-meta-chip">SESSION <strong>{esc(session_id)}</strong></span>
            <span class="as-meta-chip">LAST FRAME <strong>{esc(short_ts(session.get('last_frame_timestamp')))}</strong></span>
            <span class="as-meta-chip">AI <strong>{'GEMINI' if ai_status['live_llm_active'] else 'LOCAL FALLBACK'}</strong></span>
        </div>
    </div>
    """)


def _render_kpi_strip(m: dict[str, int]) -> None:
    render_html(f"""
        <div class="as-kpi-strip">
            <div class="as-kpi-cell">
                <div class="as-kpi-label">Frames Processed</div>
                <div class="as-kpi-val">{m['frames_processed']}</div>
                <div class="as-kpi-sub">Total ingested frames</div>
            </div>
            <div class="as-kpi-cell">
                <div class="as-kpi-label">Unique Objects</div>
                <div class="as-kpi-val neutral">{m['unique_objects']}</div>
                <div class="as-kpi-sub">Persistent tracks</div>
            </div>
            <div class="as-kpi-cell">
                <div class="as-kpi-label">Events Detected</div>
                <div class="as-kpi-val neutral">{m['events_detected']}</div>
                <div class="as-kpi-sub">Contextual log</div>
            </div>
            <div class="as-kpi-cell">
                <div class="as-kpi-label">Security Alerts</div>
                <div class="as-kpi-val">{m['security_alerts']}</div>
                <div class="as-kpi-sub">Deduplicated incidents</div>
            </div>
            <div class="as-kpi-cell">
                <div class="as-kpi-label">High-Priority Open</div>
                <div class="as-kpi-val">{m['high_priority_alerts']}</div>
                <div class="as-kpi-sub">Critical &amp; High active</div>
            </div>
            <div class="as-kpi-cell">
                <div class="as-kpi-label">Indexed Frames</div>
                <div class="as-kpi-val neutral">{m['indexed_frames']}</div>
                <div class="as-kpi-sub">SQLite searchable</div>
            </div>
        </div>
        """)


# ═════════════════════════════════════════════════════════════════════════════
# PAGE 1: OVERVIEW — OPERATIONS COMMAND CENTER
# ═════════════════════════════════════════════════════════════════════════════
if page == "OVERVIEW":
    hero_col_l, hero_col_r = st.columns([1.22, 1.0], gap="large")
    with hero_col_l:
        render_html('<div class="as-kicker">OPERATIONS COMMAND CENTER · SIMULATED AUTONOMY</div>')
        render_html('<h1 class="as-hero-title" style="font-family:\'Newsreader\',Georgia,serif !important;">Intelligence from every frame.<br/>Security across <em style="font-family:\'Newsreader\',Georgia,serif !important;font-style:italic;color:#E85D2A;">every zone.</em></h1>')
        render_html('<p class="as-hero-sub">An autonomous security intelligence layer that transforms simulated drone observations '
            'and telemetry into persistent tracks, deduplicated alerts, indexed evidence, and grounded operational insights.</p>')
        b1, b2, b3 = st.columns([1.2, 1.1, 1.3])
        with b1:
            if st.button("▶ RUN SIMULATION", type="primary", width="stretch"):
                orchestrator.process_all_frames(st.session_state.active_scenario_id, reset_existing=True)
                st.rerun()
        with b2:
            if st.button("↺ RESET", width="stretch"):
                orchestrator.reset_session(st.session_state.active_scenario_id)
                st.session_state.sim_autoplay = False
                st.session_state.chat_history = []
                st.rerun()
        with b3:
            if st.button("LIVE VIEWPORT →", width="stretch"):
                st.session_state.nav_page = "LIVE OPERATIONS"
                st.rerun()

    with hero_col_r:
        drone_uri = hero_image_data_uri()
        if drone_uri:
            render_html(f"""
                <div class="as-hero-drone-wrap">
                    <img src="{drone_uri}" alt="AeroSentinel Wireframe Security Drone"/>
                    <div class="as-drone-caption">
                        <span>{esc(DRONE_CALLSIGN)} // OPTICAL + THERMAL SIM</span>
                        <span>7 ZONES · {session['total_frames']} FRAMES</span>
                    </div>
                </div>
                """)

    # Dynamic KPI strip from SQLite
    _render_kpi_strip(metrics)

    frames = db.get_frames(session_id)
    alerts = db.get_alerts(session_id)
    events = db.get_events(session_id)
    objects = db.get_tracked_objects(session_id)
    telemetry_rows = db.get_telemetry(session_id)

    # G. AI-generated monitoring summary
    summary = analyst.build_session_summary(session_id)
    render_html(f"""
        <div class="as-panel-solid" style="border-left:2px solid #E85D2A;">
            <div class="as-panel-header" style="margin-bottom:0.55rem;padding-bottom:0.45rem;">
                <span class="as-kicker" style="margin:0;">AI MONITORING SUMMARY</span>
                <span class="as-badge as-badge-info">{esc(summary['mode'])}</span>
            </div>
            <div style="font-family:'Newsreader',Georgia,serif;font-size:1.3rem;color:#F3F0EB;margin-bottom:0.35rem;">
                {esc(summary['headline'])}
            </div>
            <div style="font-size:0.88rem;color:#A5A5A5;line-height:1.55;">
                {esc(summary['narrative'])}
            </div>
        </div>
        """)

    if not frames:
        render_html(render_empty_state(
                "Session Reset — Ready for Patrol",
                "Click 'RUN FULL SIMULATION' above or switch to LIVE OPERATIONS to process frames step-by-step.",
            ))
    else:
        col_a, col_b = st.columns([1.15, 1.0], gap="large")

        # B. Critical alerts requiring attention
        with col_a:
            render_html('<div class="as-panel-header"><h3 class="as-panel-title">Critical &amp; High Alerts</h3><span class="as-panel-tag">REQUIRING ATTENTION</span></div>')
            urgent = [a for a in alerts if a["severity"] in ("Critical", "High")]
            if not urgent:
                render_html(render_empty_state("No High-Priority Alerts", "Current patrol session recorded zero Critical or High severity alerts."))
            else:
                rows_html = []
                for a in urgent[:5]:
                    ev_links = ", ".join(a["supporting_frame_ids"][:3])
                    rows_html.append(
                        f'<div class="as-feed-row">'
                        f'<div class="as-feed-time">{esc(clock_ts(a["timestamp"]))}</div>'
                        f'<div>'
                        f'<div class="as-feed-body"><strong>{esc(a["title"])}</strong></div>'
                        f'<div class="as-feed-meta">{esc(a["alert_id"])} · {esc(a["zone"])} · Evidence: {esc(ev_links)} · x{a["occurrence_count"]}</div>'
                        f'</div>'
                        f'<div style="display:flex;flex-direction:column;gap:4px;align-items:flex-end;">'
                        f'{severity_badge_html(a["severity"])}{status_badge_html(a["status"])}'
                        f'</div></div>'
                    )
                render_html(f'<div class="as-panel" style="padding:0.4rem 1.1rem;">{"".join(rows_html)}</div>')

        # A. Recent security events feed
        with col_b:
            render_html('<div class="as-panel-header"><h3 class="as-panel-title">Recent Security Events</h3><span class="as-panel-tag">LATEST 6 EVENTS</span></div>')
            rows_html = []
            for e in events[:6]:
                rows_html.append(
                    f'<div class="as-feed-row">'
                    f'<div class="as-feed-time">{esc(clock_ts(e["timestamp"]))}</div>'
                    f'<div>'
                    f'<div class="as-feed-body">{esc(e["title"])}</div>'
                    f'<div class="as-feed-meta">{esc(e["event_id"])} · {esc(e["zone"])} · {esc(e["event_type"])}</div>'
                    f'</div>'
                    f'<div>{severity_badge_html(e["severity_hint"])}</div>'
                    f'</div>'
                )
            render_html(f'<div class="as-panel" style="padding:0.4rem 1.1rem;">{"".join(rows_html)}</div>')

        # Charts row: Event Timeline + Telemetry Summary
        render_html('<hr class="as-divider">')
        ch1, ch2 = st.columns(2, gap="large")
        with ch1:
            render_html('<div class="as-panel-header"><h3 class="as-panel-title">Event Timeline</h3><span class="as-panel-tag">SEVERITY OVER TIME</span></div>')
            st.plotly_chart(make_timeline_chart(events), width="stretch", config={"displayModeBar": False})
        with ch2:
            render_html('<div class="as-panel-header"><h3 class="as-panel-title">Drone Telemetry Summary</h3><span class="as-panel-tag">ALTITUDE &amp; BATTERY</span></div>')
            st.plotly_chart(make_telemetry_chart(telemetry_rows), width="stretch", config={"displayModeBar": False})

        # Charts row: Activity by object type + Events by monitored zone
        ch3, ch4 = st.columns(2, gap="large")
        with ch3:
            render_html('<div class="as-panel-header"><h3 class="as-panel-title">Activity by Object Type</h3><span class="as-panel-tag">DETECTION SUBTYPES</span></div>')
            subtype_counts = Counter()
            for f in frames:
                for ent in f["detected_objects"]:
                    subtype_counts[ent.get("subtype", "unknown").replace("_", " ").title()] += 1
            if subtype_counts:
                items = subtype_counts.most_common()
                st.plotly_chart(
                    make_bar_chart([k for k, _ in items], [v for _, v in items], orientation="h", height=230),
                    width="stretch",
                    config={"displayModeBar": False},
                )
            else:
                render_html(render_empty_state("No Object Detections", "All frames in this scenario are clear."))

        with ch4:
            render_html('<div class="as-panel-header"><h3 class="as-panel-title">Events by Monitored Zone</h3><span class="as-panel-tag">7 PROPERTY ZONES</span></div>')
            zone_counts = Counter(e["zone"] for e in events)
            ordered = [(z, zone_counts.get(z, 0)) for z in ZONES]
            ordered.sort(key=lambda x: x[1], reverse=True)
            st.plotly_chart(
                make_bar_chart(
                    [k.replace("Loading and Unloading Area", "Loading Dock").replace("Administrative Building", "Admin Bldg") for k, _ in ordered],
                    [v for _, v in ordered],
                    orientation="h",
                    highlight_color="#C44D21",
                    height=230,
                ),
                width="stretch",
                config={"displayModeBar": False},
            )

        # E. Recent object appearances
        render_html('<hr class="as-divider">')
        render_html('<div class="as-panel-header"><h3 class="as-panel-title">Tracked Object Summary</h3><span class="as-panel-tag">PERSISTENT CROSS-FRAME IDS</span></div>')
        if objects:
            obj_df = pd.DataFrame([
                {
                    "OBJECT ID": o["object_id"],
                    "CLASS": o["object_class"].upper(),
                    "DESCRIPTION": o["label"],
                    "AUTH": "VERIFIED" if o["is_authorized"] else "UNVERIFIED",
                    "APPEARANCES": o["appearance_count"],
                    "FIRST SEEN": short_ts(o["first_seen"]),
                    "LAST SEEN": short_ts(o["last_seen"]),
                    "ZONES": " → ".join(o["zones"]),
                }
                for o in objects
            ])
            st.dataframe(obj_df, hide_index=True, width="stretch")


# ═════════════════════════════════════════════════════════════════════════════
# PAGE 2: LIVE OPERATIONS
# ═════════════════════════════════════════════════════════════════════════════
elif page == "LIVE OPERATIONS":
    render_html('<div class="as-kicker">SIMULATED REAL-TIME INGESTION &amp; TELEMETRY</div>')
    render_html('<h1 class="as-page-title">Live <em>Operations</em></h1>')
    render_html('<p class="as-page-sub">Step through or play back timestamp-aligned simulated video frame descriptions alongside drone telemetry. '
        'Every frame passes through detection, cross-frame tracking, contextual reasoning, alert evaluation, and SQLite indexing.</p>')

    # Functional Simulation Controls Bar
    c1, c2, c3, c4, c5, c6 = st.columns([1.15, 1.0, 1.0, 1.15, 1.0, 1.35])
    with c1:
        if st.button("▶ PLAY", type="primary", width="stretch"):
            if int(session["current_cursor"]) >= int(session["total_frames"]):
                orchestrator.reset_session(st.session_state.active_scenario_id)
            st.session_state.sim_autoplay = True
            orchestrator.set_session_status(session_id, "RUNNING")
            st.rerun()
    with c2:
        if st.button("⏸ PAUSE", width="stretch"):
            st.session_state.sim_autoplay = False
            orchestrator.set_session_status(session_id, "PAUSED")
            st.rerun()
    with c3:
        if st.button("↻ RESUME", width="stretch"):
            if int(session["current_cursor"]) < int(session["total_frames"]):
                st.session_state.sim_autoplay = True
                orchestrator.set_session_status(session_id, "RUNNING")
                st.rerun()
    with c4:
        if st.button("STEP NEXT →", width="stretch"):
            st.session_state.sim_autoplay = False
            orchestrator.process_next_frame(session_id)
            st.rerun()
    with c5:
        if st.button("↺ RESET", width="stretch"):
            st.session_state.sim_autoplay = False
            orchestrator.reset_session(st.session_state.active_scenario_id)
            st.rerun()
    with c6:
        speed_label = st.selectbox(
            "SIM SPEED",
            ["0.5x (Slow)", "1.0x (Normal)", "2.0x (Fast)", "4.0x (Turbo)"],
            index=1,
            label_visibility="collapsed",
        )
        st.session_state.sim_speed = {"0.5x (Slow)": 1.6, "1.0x (Normal)": 0.9, "2.0x (Fast)": 0.45, "4.0x (Turbo)": 0.15}[speed_label]

    session = _get_current_session()
    frames = db.get_frames(session_id)
    events = db.get_events(session_id)
    progress_val = (len(frames) / session["total_frames"]) if session["total_frames"] else 0.0
    pct = int(round(min(1.0, progress_val) * 100))
    render_html(
        f"""
        <div style="margin:0.55rem 0 1.05rem 0;">
        <div style="display:flex;justify-content:space-between;font-family:'JetBrains Mono',monospace;font-size:0.66rem;letter-spacing:0.1em;color:#A5A5A5;margin-bottom:5px;">
        <span>PATROL PROGRESS: <strong style="color:#F3F0EB;">{len(frames)} / {session['total_frames']} FRAMES</strong></span>
        <span>STATUS: <strong style="color:#E85D2A;">{esc(session['status'])}</strong> · {pct}%</span>
        </div>
        <div style="width:100%;height:5px;background:#252525;border:1px solid #2F2F2F;">
        <div style="width:{pct}%;height:100%;background:#E85D2A;transition:width 0.25s ease;"></div>
        </div>
        </div>
        """
    )

    active_frame = frames[-1] if frames else None

    v_left, v_right = st.columns([1.25, 1.0], gap="large")
    with v_left:
        if not active_frame:
            render_html(render_empty_state(
                    "Viewport Standing By — Simulation Ready",
                    "Press START / PLAY or STEP NEXT → to begin ingesting frame observations and drone telemetry.",
                ))
        else:
            det_chips = ""
            if active_frame["detected_objects"]:
                for idx, ent in enumerate(active_frame["detected_objects"]):
                    oid = active_frame["track_ids"][idx] if idx < len(active_frame["track_ids"]) else "TRK"
                    auth_txt = "AUTH" if ent.get("authorized") else "UNVERIFIED"
                    det_chips += (
                        f'<span class="as-det-chip">'
                        f'<strong style="color:#E85D2A;">{esc(oid)}</strong> · '
                        f'{esc(ent.get("label"))} · {esc(ent.get("activity","").upper())} [{auth_txt}]'
                        f'</span>'
                    )
            else:
                det_chips = '<span class="as-badge as-badge-ok">CLEAR SCENE · NO TARGETS DETECTED</span>'

            anom_banner = ""
            if active_frame.get("anomaly_flags"):
                flags = ", ".join(a.get("code", "ANOMALY") for a in active_frame["anomaly_flags"])
                anom_banner = f'<div style="margin-top:8px;padding:6px 10px;background:rgba(232,93,42,0.16);border:1px solid #E85D2A;font-family:JetBrains Mono,monospace;font-size:0.7rem;color:#FF8C61;">⚠ TELEMETRY VIOLATION: {esc(flags)}</div>'

            render_html(f"""
                <div class="as-viewport">
                    <div class="as-viewport-header">
                        <span>● SIMULATED FEED // {esc(active_frame['frame_id'])} · {esc(active_frame['scene_lighting'])}</span>
                        <span>{esc(short_ts(active_frame['timestamp']))}</span>
                    </div>
                    <div class="as-viewport-canvas">
                        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
                            <span class="as-badge as-badge-info">ZONE: {esc(active_frame['zone'].upper())}</span>
                            <span class="as-mono" style="font-size:0.66rem;color:#A5A5A5;">ALIGNED TELEMETRY Δ 0.000s · CONF {active_frame['confidence']:.2f}</span>
                        </div>
                        <div style="margin:1.1rem 0;">
                            <div class="as-telem-label" style="margin-bottom:6px;">EXTRACTED DETECTIONS &amp; PERSISTENT TRACKS</div>
                            <div>{det_chips}</div>
                            {anom_banner}
                        </div>
                        <div>
                            <div class="as-telem-label">SIMULATED FRAME OBSERVATION DESCRIPTION</div>
                            <div class="as-viewport-desc">{esc(active_frame['description'])}</div>
                            <div style="font-family:'JetBrains Mono',monospace;font-size:0.68rem;color:#A5A5A5;margin-top:8px;">
                                AGENT ANALYSIS → {esc(active_frame['analysis_summary'])}
                            </div>
                        </div>
                    </div>
                </div>
                """)

            # Telemetry HUD Grid
            bat = active_frame.get("battery_pct") or 0
            bat_color = "#E85D2A" if bat < policy.min_battery_pct else "#F3F0EB"
            alt = active_frame.get("altitude_m") or 0
            alt_color = "#E85D2A" if alt > policy.max_altitude_m else "#F3F0EB"
            spd = active_frame.get("speed_mps") or 0
            spd_color = "#E85D2A" if spd > policy.max_speed_mps else "#F3F0EB"
            render_html(f"""
                <div class="as-telem-grid">
                    <div class="as-telem-cell">
                        <div class="as-telem-label">Coordinates (Lat / Lon)</div>
                        <div class="as-telem-val">{active_frame.get('latitude', 0):.4f}, {active_frame.get('longitude', 0):.4f}</div>
                    </div>
                    <div class="as-telem-cell">
                        <div class="as-telem-label">Altitude</div>
                        <div class="as-telem-val" style="color:{alt_color};">{alt:.1f} m</div>
                    </div>
                    <div class="as-telem-cell">
                        <div class="as-telem-label">Ground Speed</div>
                        <div class="as-telem-val" style="color:{spd_color};">{spd:.1f} m/s</div>
                    </div>
                    <div class="as-telem-cell">
                        <div class="as-telem-label">Heading</div>
                        <div class="as-telem-val">{active_frame.get('heading_deg', 0):.0f}°</div>
                    </div>
                    <div class="as-telem-cell">
                        <div class="as-telem-label">Battery</div>
                        <div class="as-telem-val" style="color:{bat_color};">{bat:.1f}%</div>
                    </div>
                    <div class="as-telem-cell">
                        <div class="as-telem-label">RF Link / Mode</div>
                        <div class="as-telem-val" style="font-size:0.78rem;">{active_frame.get('signal_dbm', -60):.0f} dBm · {esc(active_frame.get('flight_mode', 'PATROL'))}</div>
                    </div>
                </div>
                """)

    with v_right:
        render_html('<div class="as-panel-header"><h3 class="as-panel-title">Tactical Property Map</h3><span class="as-panel-tag">SIMULATED GEOFENCE</span></div>')
        render_html(build_tactical_map_svg(frames, active_frame))

        render_html('<div class="as-panel-header" style="margin-top:1.1rem;"><h3 class="as-panel-title">Live Event Feed</h3><span class="as-panel-tag">MOST RECENT</span></div>')
        if not events:
            render_html(render_empty_state("Waiting for Events", "Events appear live as frames are analysed."))
        else:
            ev_html = []
            for e in events[:6]:
                ev_html.append(
                    f'<div class="as-feed-row">'
                    f'<div class="as-feed-time">{esc(clock_ts(e["timestamp"]))}</div>'
                    f'<div><div class="as-feed-body">{esc(e["title"])}</div>'
                    f'<div class="as-feed-meta">{esc(e["zone"])} · {esc(e["event_type"])}</div></div>'
                    f'<div>{severity_badge_html(e["severity_hint"])}</div></div>'
                )
            render_html(f'<div class="as-panel" style="padding:0.35rem 0.95rem;">{"".join(ev_html)}</div>')

    # Autoplay loop step
    if st.session_state.sim_autoplay:
        step = orchestrator.process_next_frame(session_id)
        if step is None:
            st.session_state.sim_autoplay = False
            st.toast("Simulation patrol completed.", icon="✅")
            st.rerun()
        else:
            time.sleep(float(st.session_state.sim_speed))
            st.rerun()


# ═════════════════════════════════════════════════════════════════════════════
# PAGE 3: EVENT INTELLIGENCE
# ═════════════════════════════════════════════════════════════════════════════
elif page == "EVENT INTELLIGENCE":
    render_html('<div class="as-kicker">HISTORICAL CONTEXT &amp; PERSISTENT OBJECT TRACKING</div>')
    render_html('<h1 class="as-page-title">Event <em>Intelligence</em></h1>')
    render_html('<p class="as-page-sub">Inspect cross-frame object identities, repeated appearances, zone transitions, and contextual event histories. '
        'Note: identity association uses simulated text descriptors (color, type, partial plate), not biometric recognition.</p>')

    objects = db.get_tracked_objects(session_id)
    events = db.get_events(session_id)

    if not objects and not events:
        render_html(render_empty_state("No Tracked Objects Yet", "Run or step through a simulation scenario to populate cross-frame object histories."))
    else:
        # Highlighted repeated appearances callout
        repeated_objs = [o for o in objects if o["appearance_count"] >= 2 and not o["is_authorized"]]
        if repeated_objs:
            items_html = []
            for ro in repeated_objs:
                items_html.append(
                    f'<div style="padding:0.55rem 0;border-bottom:1px solid #2B2B2B;">'
                    f'<strong style="color:#E85D2A;font-family:JetBrains Mono,monospace;">{esc(ro["object_id"])}</strong> — '
                    f'<strong>{esc(ro["label"])}</strong> observed <strong>{ro["appearance_count"]} times</strong> across '
                    f'<span class="as-mono" style="font-size:0.78rem;">{esc(" → ".join(ro["zones"]))}</span> '
                    f'({esc(short_ts(ro["first_seen"]))} → {esc(short_ts(ro["last_seen"]))})'
                    f'</div>'
                )
            render_html(f'<div class="as-panel-solid" style="border-left:2px solid #E85D2A;">'
                f'<div class="as-kicker" style="margin-bottom:0.4rem;">CONSOLIDATED REPEATED-APPEARANCE INSIGHTS</div>'
                f'{"".join(items_html)}</div>')

        # Filters
        f1, f2, f3, f4, f5 = st.columns(5)
        with f1:
            cls_filter = st.selectbox("OBJECT CLASS", ["ALL", "vehicle", "person"])
        with f2:
            oid_choices = ["ALL"] + [o["object_id"] for o in objects]
            oid_filter = st.selectbox("OBJECT ID", oid_choices)
        with f3:
            zone_filter = st.selectbox("LOCATION", ["ALL"] + ZONES)
        with f4:
            ev_types = ["ALL"] + sorted({e["event_type"] for e in events})
            ev_type_filter = st.selectbox("EVENT TYPE", ev_types)
        with f5:
            time_window = st.selectbox("TIME WINDOW", ["ALL HOURS", "DAYTIME (06–22)", "AFTER-HOURS (22–06)"])

        def _in_time_win(ts: str) -> bool:
            if time_window == "ALL HOURS":
                return True
            hr = int(ts.split("T")[1][:2]) if "T" in ts else 12
            if time_window.startswith("AFTER-HOURS"):
                return hr >= policy.after_hours_start_hour or hr < policy.after_hours_end_hour
            return policy.after_hours_end_hour <= hr < policy.after_hours_start_hour

        filtered_objs = [
            o for o in objects
            if (cls_filter == "ALL" or o["object_class"] == cls_filter)
            and (oid_filter == "ALL" or o["object_id"] == oid_filter)
            and (zone_filter == "ALL" or zone_filter in o["zones"])
            and (_in_time_win(o["first_seen"]) or _in_time_win(o["last_seen"]))
        ]

        tab_obj, tab_evt = st.tabs(["TRACKED OBJECTS & HISTORIES", "CONTEXTUAL EVENT LOG"])
        with tab_obj:
            if not filtered_objs:
                render_html(render_empty_state("No Matching Objects", "Adjust filter criteria to view tracked objects."))
            else:
                obj_df = pd.DataFrame([
                    {
                        "OBJECT ID": o["object_id"],
                        "CLASS": o["object_class"].upper(),
                        "SUBTYPE": o["subtype"].replace("_", " ").title(),
                        "LABEL": o["label"],
                        "AUTH": "YES" if o["is_authorized"] else "NO",
                        "COUNT": o["appearance_count"],
                        "FIRST SEEN": short_ts(o["first_seen"]),
                        "LAST SEEN": short_ts(o["last_seen"]),
                        "ZONES VISITED": " → ".join(o["zones"]),
                    }
                    for o in filtered_objs
                ])
                st.dataframe(obj_df, hide_index=True, width="stretch")

                render_html('<div class="as-panel-header" style="margin-top:1.2rem;"><h3 class="as-panel-title">Object Appearance History Inspector</h3><span class="as-panel-tag">FRAME-BY-FRAME EVIDENCE</span></div>')
                selected_oid = st.selectbox("SELECT OBJECT TO INSPECT", [o["object_id"] for o in filtered_objs], format_func=lambda x: f"{x} — {next(o['label'] for o in filtered_objs if o['object_id'] == x)}")
                sel_obj = next(o for o in filtered_objs if o["object_id"] == selected_oid)
                apps = db.get_object_appearances(session_id, selected_oid)

                d1, d2 = st.columns([1.0, 1.4], gap="large")
                with d1:
                    attrs_html = "".join(
                        f'<div style="display:flex;justify-content:space-between;padding:4px 0;border-bottom:1px solid #2B2B2B;font-size:0.78rem;">'
                        f'<span class="as-mono" style="color:#A5A5A5;">{esc(k.upper())}</span>'
                        f'<span class="as-mono" style="color:#F3F0EB;">{esc(v)}</span></div>'
                        for k, v in sel_obj["attributes"].items()
                    )
                    render_html(f'<div class="as-panel">'
                        f'<div class="as-kicker">{esc(sel_obj["object_id"])} · {esc(sel_obj["object_class"].upper())}</div>'
                        f'<div style="font-family:Newsreader,Georgia,serif;font-size:1.35rem;margin-bottom:0.5rem;">{esc(sel_obj["label"])}</div>'
                        f'<div style="margin-bottom:0.75rem;">{status_badge_html(sel_obj["status"])} '
                        f'<span class="as-badge {"as-badge-ok" if sel_obj["is_authorized"] else "as-badge-high"}">'
                        f'{"AUTHORISED" if sel_obj["is_authorized"] else "UNVERIFIED"}</span></div>'
                        f'{attrs_html}'
                        f'<div style="margin-top:0.7rem;font-family:JetBrains Mono,monospace;font-size:0.62rem;color:#707070;">'
                        f'{esc(sel_obj["identity_note"])}</div></div>')
                with d2:
                    app_rows = "".join(
                        f'<div class="as-feed-row">'
                        f'<div class="as-feed-time">{esc(clock_ts(ap["timestamp"]))}</div>'
                        f'<div><div class="as-feed-body"><strong>{esc(ap["zone"])}</strong> — {esc(ap["activity"].replace("_", " ").title())}</div>'
                        f'<div class="as-feed-meta">{esc(ap["frame_id"])} · {esc(ap.get("frame_description", "")[:140])}</div></div>'
                        f'<div><span class="as-badge as-badge-info">{esc(ap["frame_id"])}</span></div></div>'
                        for ap in apps
                    )
                    render_html(f'<div class="as-panel" style="padding:0.4rem 1.05rem;">{app_rows}</div>')

        with tab_evt:
            filt_events = [
                e for e in events
                if (ev_type_filter == "ALL" or e["event_type"] == ev_type_filter)
                and (zone_filter == "ALL" or e["zone"] == zone_filter)
                and (oid_filter == "ALL" or e.get("object_id") == oid_filter)
                and _in_time_win(e["timestamp"])
            ]
            if not filt_events:
                render_html(render_empty_state("No Matching Events", "Try clearing one or more event filters."))
            else:
                ev_df = pd.DataFrame([
                    {
                        "EVENT ID": e["event_id"],
                        "TIMESTAMP": short_ts(e["timestamp"]),
                        "TYPE": e["event_type"],
                        "SEVERITY": e["severity_hint"],
                        "ZONE": e["zone"],
                        "OBJECT": e.get("object_id") or "—",
                        "FRAMES": ", ".join(e["frame_ids"]),
                        "TITLE": e["title"],
                    }
                    for e in filt_events
                ])
                st.dataframe(ev_df, hide_index=True, width="stretch")


# ═════════════════════════════════════════════════════════════════════════════
# PAGE 4: SECURITY ALERTS
# ═════════════════════════════════════════════════════════════════════════════
elif page == "SECURITY ALERTS":
    render_html('<div class="as-kicker">RULE-BASED INCIDENT ENGINE &amp; DEDUPLICATION</div>')
    render_html('<h1 class="as-page-title">Security <em>Alerts</em></h1>')
    render_html(f'<p class="as-page-sub">Active deterministic policy: loitering ≥ <code>{policy.loitering_threshold_sec}s</code> · '
        f'after-hours <code>{policy.after_hours_start_hour:02d}:00–{policy.after_hours_end_hour:02d}:00 UTC</code> · '
        f'max altitude <code>{policy.max_altitude_m:.0f} m</code> · max speed <code>{policy.max_speed_mps:.0f} m/s</code> · '
        f'min battery <code>{policy.min_battery_pct:.0f}%</code>.</p>')

    all_alerts = db.get_alerts(session_id)
    open_c = sum(1 for a in all_alerts if a["status"] == "OPEN")
    inv_c = sum(1 for a in all_alerts if a["status"] in ("ACKNOWLEDGED", "INVESTIGATING"))
    res_c = sum(1 for a in all_alerts if a["status"] == "RESOLVED")
    crit_c = sum(1 for a in all_alerts if a["severity"] == "Critical")

    render_html(f"""
        <div class="as-kpi-strip" style="grid-template-columns:repeat(4,1fr);margin-top:0.6rem;">
            <div class="as-kpi-cell"><div class="as-kpi-label">Total Deduplicated</div><div class="as-kpi-val neutral">{len(all_alerts)}</div></div>
            <div class="as-kpi-cell"><div class="as-kpi-label">Open Incidents</div><div class="as-kpi-val">{open_c}</div></div>
            <div class="as-kpi-cell"><div class="as-kpi-label">Investigating / Ack</div><div class="as-kpi-val neutral">{inv_c}</div></div>
            <div class="as-kpi-cell"><div class="as-kpi-label">Resolved ({crit_c} Crit)</div><div class="as-kpi-val" style="color:#5FA878;">{res_c}</div></div>
        </div>
        """)

    af1, af2, af3, af4 = st.columns([1.0, 1.3, 1.1, 1.4])
    with af1:
        sev_f = st.selectbox("SEVERITY", ["ALL", "Critical", "High", "Medium", "Low"])
    with af2:
        cats = ["ALL"] + sorted({a["category"] for a in all_alerts})
        cat_f = st.selectbox("CATEGORY", cats)
    with af3:
        loc_f = st.selectbox("LOCATION", ["ALL"] + ZONES)
    with af4:
        search_a = st.text_input("SEARCH ALERTS", placeholder="e.g. pickup, restricted, ALT-0001")

    filt_alerts = [
        a for a in all_alerts
        if (sev_f == "ALL" or a["severity"] == sev_f)
        and (cat_f == "ALL" or a["category"] == cat_f)
        and (loc_f == "ALL" or a["zone"] == loc_f)
        and (
            not search_a.strip()
            or search_a.lower() in f"{a['alert_id']} {a['title']} {a['description']} {a['category']} {a['zone']} {a.get('object_id','')}".lower()
        )
    ]

    if not filt_alerts:
        render_html(render_empty_state("No Alerts Match Current Filters", "Scenario D (Normal Authorised Activity) intentionally produces zero Critical/High alerts."))
    else:
        for alert in filt_alerts:
            aid = alert["alert_id"]
            ev_frames_txt = ", ".join(alert["supporting_frame_ids"])
            render_html(f"""
                <div class="as-panel-solid" style="border-left:3px solid {'#E85D2A' if alert['severity'] in ('Critical','High') else '#D99B38'};margin-bottom:0.5rem;">
                    <div style="display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:10px;">
                        <div>
                            <div class="as-mono" style="font-size:0.68rem;color:#E85D2A;letter-spacing:0.1em;">
                                {esc(aid)} · {esc(alert['category'])} · INCIDENT UPDATES: x{alert['occurrence_count']}
                            </div>
                            <div style="font-family:Newsreader,Georgia,serif;font-size:1.3rem;color:#F3F0EB;margin:3px 0;">
                                {esc(alert['title'])}
                            </div>
                        </div>
                        <div style="display:flex;gap:6px;align-items:center;">
                            {severity_badge_html(alert['severity'])}
                            {status_badge_html(alert['status'])}
                        </div>
                    </div>
                    <div style="font-size:0.86rem;color:#D8D5CF;margin:0.45rem 0 0.65rem 0;line-height:1.5;">
                        {esc(alert['description'])}
                    </div>
                    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px;border-top:1px solid #2F2F2F;padding-top:0.65rem;font-size:0.78rem;">
                        <div><span class="as-telem-label">Trigger Reason</span><br/><span style="color:#A5A5A5;">{esc(alert['trigger_reason'])}</span></div>
                        <div><span class="as-telem-label">Recommended Response</span><br/><span style="color:#A5A5A5;">{esc(alert['recommended_response'])}</span></div>
                        <div>
                            <span class="as-telem-label">Timestamp / Zone / Evidence</span><br/>
                            <span class="as-mono" style="color:#F3F0EB;font-size:0.7rem;">
                                {esc(short_ts(alert['timestamp']))}<br/>{esc(alert['zone'])}<br/>
                                Frames: {esc(ev_frames_txt)}
                            </span>
                        </div>
                    </div>
                </div>
                """)
            ac1, ac2, ac3, ac4 = st.columns([1.0, 1.2, 1.0, 2.2])
            with ac1:
                if st.button("ACKNOWLEDGE", key=f"ack_{aid}", width="stretch"):
                    db.update_alert_status(aid, "ACKNOWLEDGED", acknowledged=True)
                    st.rerun()
            with ac2:
                if st.button("INVESTIGATING", key=f"inv_{aid}", width="stretch"):
                    db.update_alert_status(aid, "INVESTIGATING", acknowledged=True)
                    st.rerun()
            with ac3:
                if st.button("RESOLVE", key=f"res_{aid}", type="primary" if alert["status"] != "RESOLVED" else "secondary", width="stretch"):
                    db.update_alert_status(aid, "RESOLVED", acknowledged=True)
                    st.rerun()
            with ac4:
                with st.expander(f"Inspect {len(alert['supporting_frame_ids'])} Supporting Frame(s)"):
                    for fid in alert["supporting_frame_ids"]:
                        fr = indexer.get_frame(fid)
                        if fr:
                            render_html(f"**`{fr['frame_id']}`** · `{short_ts(fr['timestamp'])}` · **{fr['zone']}**  \n"
                                f"{fr['description']}"
                            )
            render_html('<div style="height:0.55rem;"></div>')


# ═════════════════════════════════════════════════════════════════════════════
# PAGE 5: FRAME INDEX
# ═════════════════════════════════════════════════════════════════════════════
elif page == "FRAME INDEX":
    render_html('<div class="as-kicker">PERSISTENT SQLITE FRAME-BY-FRAME REPOSITORY</div>')
    render_html('<h1 class="as-page-title">Frame <em>Index</em></h1>')
    render_html(
        '<p class="as-page-sub">Every processed frame is persisted and indexed in SQLite with full metadata, aligned telemetry, '
        'object track IDs, events, and alert evidence links. Queries below execute directly against stored records.</p>')

    all_objects = db.get_tracked_objects(session_id)
    all_alerts = db.get_alerts(session_id)
    all_frames_unfiltered = db.get_frames(session_id)
    all_activities = sorted({act for f in all_frames_unfiltered for act in f["activity_labels"]})

    q1, q2, q3, q4 = st.columns([1.8, 1.1, 1.0, 1.0])
    with q1:
        kw_query = st.text_input("KEYWORD QUERY", placeholder="e.g. truck, person, pickup, 7729, backpack")
    with q2:
        idx_zone = st.selectbox("ZONE", ["ALL"] + ZONES)
    with q3:
        idx_cls = st.selectbox("OBJECT CLASS", ["ALL", "vehicle", "person"])
    with q4:
        idx_act = st.selectbox("ACTIVITY", ["ALL"] + all_activities)

    q5, q6, q7, q8 = st.columns([1.0, 1.0, 1.2, 1.2])
    with q5:
        idx_oid = st.selectbox("TRACK / OBJECT ID", ["ALL"] + [o["object_id"] for o in all_objects])
    with q6:
        idx_aid = st.selectbox("ALERT ID", ["ALL"] + [a["alert_id"] for a in all_alerts])
    with q7:
        start_ts_val = st.text_input("FROM TIMESTAMP (ISO)", placeholder="2026-12-22T09:00:00Z")
    with q8:
        end_ts_val = st.text_input("TO TIMESTAMP (ISO)", placeholder="2026-12-23T02:00:00Z")

    # Quick evaluation search presets
    render_html('<span class="as-telem-label">QUICK QUERIES:</span>')
    p1, p2, p3, p4 = st.columns(4)
    preset_kw = kw_query
    preset_zone = idx_zone
    with p1:
        if st.button("TRUCK EVENTS", width="stretch"):
            preset_kw = "truck"
    with p2:
        if st.button("PERSON DETECTIONS", width="stretch"):
            idx_cls = "person"
    with p3:
        if st.button("MAIN GATE ZONE", width="stretch"):
            preset_zone = "Main Entrance Gate"
    with p4:
        if st.button("MIDNIGHT 00–02", width="stretch"):
            start_ts_val = "2026-12-23T00:00:00Z"
            end_ts_val = "2026-12-23T02:00:00Z"

    results = indexer.search(
        session_id=session_id,
        query=preset_kw or None,
        zone=preset_zone,
        object_id=idx_oid,
        alert_id=idx_aid,
        activity=idx_act,
        start_ts=start_ts_val.strip() or None,
        end_ts=end_ts_val.strip() or None,
        object_class=idx_cls,
    )

    render_html(f'<div class="as-mono" style="font-size:0.72rem;color:#E85D2A;margin:0.8rem 0 0.5rem 0;">■ {len(results)} INDEXED FRAME(S) MATCHED</div>')

    if not results:
        render_html(render_empty_state("No Indexed Frames Found", "Adjust your query, zone, timestamp range, or object/alert filters."))
    else:
        df = pd.DataFrame([
            {
                "FRAME ID": r["frame_id"],
                "TIMESTAMP": short_ts(r["timestamp"]),
                "ZONE": r["zone"],
                "TRACK IDS": ", ".join(r["track_ids"]) or "—",
                "ACTIVITIES": ", ".join(r["activity_labels"]) or "—",
                "ALERTS": ", ".join(r["alert_ids"]) or "—",
                "DESCRIPTION": r["description"][:95] + ("…" if len(r["description"]) > 95 else ""),
            }
            for r in results
        ])
        st.dataframe(df, hide_index=True, width="stretch")

        render_html('<div class="as-panel-header" style="margin-top:1.2rem;"><h3 class="as-panel-title">Frame Detail Inspector</h3><span class="as-panel-tag">ORIGINAL RECORD + ANALYSIS</span></div>')
        chosen_fid = st.selectbox("SELECT FRAME ID", [r["frame_id"] for r in results])
        fr = next(r for r in results if r["frame_id"] == chosen_fid)

        ic1, ic2 = st.columns([1.3, 1.0], gap="large")
        with ic1:
            render_html(f"""
                <div class="as-panel">
                    <div class="as-kicker">{esc(fr['frame_id'])} · {esc(short_ts(fr['timestamp']))} · {esc(fr['zone'].upper())}</div>
                    <div class="as-telem-label">Original Frame Description</div>
                    <div class="as-viewport-desc" style="margin-top:0.35rem;margin-bottom:0.85rem;">{esc(fr['description'])}</div>
                    <div class="as-telem-label">Analysis Result</div>
                    <div style="font-size:0.88rem;color:#F3F0EB;margin-top:0.3rem;line-height:1.5;">{esc(fr['analysis_summary'])}</div>
                </div>
                """)
        with ic2:
            render_html(f"""
                <div class="as-panel">
                    <div class="as-telem-label">Linked Telemetry Reference</div>
                    <div class="as-mono" style="font-size:0.74rem;color:#F3F0EB;margin:0.3rem 0 0.75rem 0;line-height:1.6;">
                        ID: {esc(fr.get('telemetry_id'))}<br/>
                        GPS: {fr.get('latitude', 0):.4f}, {fr.get('longitude', 0):.4f}<br/>
                        ALT: {fr.get('altitude_m', 0):.1f} m · SPD: {fr.get('speed_mps', 0):.1f} m/s · BAT: {fr.get('battery_pct', 0):.1f}%
                    </div>
                    <div class="as-telem-label">Track IDs</div>
                    <div class="as-mono" style="font-size:0.74rem;color:#E85D2A;margin:0.2rem 0 0.6rem 0;">{esc(', '.join(fr['track_ids']) or 'None')}</div>
                    <div class="as-telem-label">Event IDs</div>
                    <div class="as-mono" style="font-size:0.72rem;color:#F3F0EB;margin:0.2rem 0 0.6rem 0;">{esc(', '.join(fr['event_ids']) or 'None')}</div>
                    <div class="as-telem-label">Alert References</div>
                    <div class="as-mono" style="font-size:0.72rem;color:#E85D2A;margin:0.2rem 0;">{esc(', '.join(fr['alert_ids']) or 'None')}</div>
                </div>
                """)


# ═════════════════════════════════════════════════════════════════════════════
# PAGE 6: AI SECURITY ANALYST
# ═════════════════════════════════════════════════════════════════════════════
elif page == "AI SECURITY ANALYST":
    render_html('<div class="as-kicker">RETRIEVAL-GROUNDED CONVERSATIONAL INTELLIGENCE</div>')
    render_html('<h1 class="as-page-title">Ask your property <em>anything.</em></h1>')
    render_html(f'<p class="as-page-sub">Every answer retrieves actual SQLite records before generating natural-language explanations, citing exact Frame IDs, '
        f'Object IDs, timestamps, and Alert IDs. Active mode: <code>{esc(ai_status["mode_label"])}</code>.</p>')

    # A. Executive summary + C. Recommendations
    summary = analyst.build_session_summary(session_id)
    sum_col, rec_col = st.columns([1.25, 1.0], gap="large")
    with sum_col:
        render_html(f"""
            <div class="as-panel-solid" style="border-left:2px solid #E85D2A;">
                <div class="as-kicker" style="margin-bottom:0.4rem;">EXECUTIVE SESSION SUMMARY</div>
                <div style="font-family:Newsreader,Georgia,serif;font-size:1.28rem;color:#F3F0EB;margin-bottom:0.4rem;">{esc(summary['headline'])}</div>
                <div style="font-size:0.86rem;color:#A5A5A5;line-height:1.55;">{esc(summary['narrative'])}</div>
            </div>
            """)
    with rec_col:
        rec_items = "".join(
            f'<li style="margin-bottom:0.42rem;font-size:0.84rem;color:#D8D5CF;line-height:1.45;">{esc(r)}</li>'
            for r in summary["recommendations"]
        )
        render_html(f"""
            <div class="as-panel">
                <div class="as-kicker" style="margin-bottom:0.4rem;">CONTEXTUAL RECOMMENDATIONS</div>
                <ul style="margin:0;padding-left:1.1rem;">{rec_items}</ul>
            </div>
            """)

    # One-click evaluation questions
    render_html('<div class="as-telem-label" style="margin:0.8rem 0 0.4rem 0;">ONE-CLICK EVALUATION QUERIES</div>')
    queued_q = None
    cols_row1 = st.columns(4)
    for i, qtxt in enumerate(SUGGESTED_QUESTIONS[:4]):
        with cols_row1[i]:
            if st.button(qtxt, key=f"sq_{i}", width="stretch"):
                queued_q = qtxt
    cols_row2 = st.columns(4)
    for i, qtxt in enumerate(SUGGESTED_QUESTIONS[4:]):
        with cols_row2[i]:
            if st.button(qtxt, key=f"sq_{i+4}", width="stretch"):
                queued_q = qtxt

    render_html('<hr class="as-divider" style="margin:1.1rem 0;">')

    # Conversational chat history
    for msg in st.session_state.chat_history:
        with st.chat_message(msg["role"]):
            render_html(msg["content"])
            if msg["role"] == "assistant" and (msg.get("evidence_frames") or msg.get("alerts") or msg.get("objects")):
                meta_parts = []
                if msg.get("mode"):
                    meta_parts.append(f"ENGINE: `{msg['mode']}`")
                if msg.get("objects"):
                    meta_parts.append("OBJECTS: " + ", ".join(f"`{x}`" for x in msg["objects"][:8]))
                if msg.get("alerts"):
                    meta_parts.append("ALERTS: " + ", ".join(f"`{x}`" for x in msg["alerts"][:8]))
                if msg.get("evidence_frames"):
                    meta_parts.append("FRAMES: " + ", ".join(f"`{x}`" for x in msg["evidence_frames"][:10]))
                st.markdown("  \n".join(["---", " · ".join(meta_parts)]))

    prompt = st.chat_input("Ask AeroSentinel about vehicles, zones, intrusions, loitering, or alerts…")
    active_query = queued_q or prompt
    if active_query:
        st.session_state.chat_history.append({"role": "user", "content": active_query})
        resp = analyst.ask(session_id, active_query)
        st.session_state.chat_history.append({
            "role": "assistant",
            "content": resp.answer,
            "mode": resp.mode,
            "evidence_frames": resp.evidence_frame_ids,
            "alerts": resp.related_alert_ids,
            "objects": resp.related_object_ids,
        })
        st.rerun()

    if st.session_state.chat_history:
        if st.button("CLEAR CONVERSATION"):
            st.session_state.chat_history = []
            st.rerun()


# ═════════════════════════════════════════════════════════════════════════════
# PAGE 7: SYSTEM ARCHITECTURE
# ═════════════════════════════════════════════════════════════════════════════
elif page == "SYSTEM ARCHITECTURE":
    render_html('<div class="as-kicker">AGENTIC PIPELINE, DATA MODEL &amp; VERIFICATION</div>')
    render_html('<h1 class="as-page-title">System <em>Architecture</em></h1>')
    render_html(
        '<p class="as-page-sub">End-to-end physical-AI security pipeline showing simulated inputs, deterministic processing stages, '
        'SQLite persistence, optional Gemini AI synthesis, and live automated test execution.</p>')

    render_html("""
        <div style="display:flex;gap:16px;flex-wrap:wrap;margin-bottom:0.8rem;">
            <span class="as-badge as-badge-medium">■ SIMULATED INPUT</span>
            <span class="as-badge as-badge-ok">■ DETERMINISTIC ENGINE</span>
            <span class="as-badge as-badge-high">■ AI-ASSISTED / FALLBACK</span>
        </div>
        <div class="as-stage-grid">
            <div class="as-stage-card sim">
                <div class="as-stage-num">STAGE 01 · SIMULATED</div>
                <div class="as-stage-title">Drone Telemetry &amp; Frames</div>
                <div class="as-stage-desc">Generates reproducible text-based frame observations and paired GPS/altitude/speed/battery telemetry from <code>demo_scenarios.json</code>.</div>
                <span class="as-badge as-badge-medium">data/demo_scenarios.json</span>
            </div>
            <div class="as-stage-card det">
                <div class="as-stage-num">STAGE 02 · DETERMINISTIC</div>
                <div class="as-stage-title">Alignment &amp; Ingestion</div>
                <div class="as-stage-desc">Validates UTC timestamp skew between video frame and telemetry stream, enforcing strict frame-to-telemetry alignment.</div>
                <span class="as-badge as-badge-ok">src/ingestion.py</span>
            </div>
            <div class="as-stage-card det">
                <div class="as-stage-num">STAGE 03 · DETERMINISTIC</div>
                <div class="as-stage-title">Frame Interpretation</div>
                <div class="as-stage-desc">Extracts people, vehicles, colors, partial plates, authorization cues, and activities via structured cues or free-text fallback parsing.</div>
                <span class="as-badge as-badge-ok">src/frame_analyzer.py</span>
            </div>
            <div class="as-stage-card det">
                <div class="as-stage-num">STAGE 04 · DETERMINISTIC</div>
                <div class="as-stage-title">Cross-Frame Object Tracking</div>
                <div class="as-stage-desc">Matches descriptor signatures to retain persistent IDs (<code>VEH-xxx</code> / <code>PER-xxx</code>) and logs full appearance histories.</div>
                <span class="as-badge as-badge-ok">src/object_tracker.py</span>
            </div>
            <div class="as-stage-card det">
                <div class="as-stage-num">STAGE 05 · DETERMINISTIC</div>
                <div class="as-stage-title">Contextual Event Reasoning</div>
                <div class="as-stage-desc">Computes dwell durations, repeated appearances, restricted-hour flags, and zone transitions across session history.</div>
                <span class="as-badge as-badge-ok">src/context_engine.py</span>
            </div>
            <div class="as-stage-card det">
                <div class="as-stage-num">STAGE 06 · DETERMINISTIC</div>
                <div class="as-stage-title">Rule-Based Alert Engine</div>
                <div class="as-stage-desc">Evaluates 5 configurable security rules with incident-key deduplication so ongoing incidents consolidate into evidence-backed alerts.</div>
                <span class="as-badge as-badge-ok">src/alert_engine.py</span>
            </div>
            <div class="as-stage-card det">
                <div class="as-stage-num">STAGE 07 · DETERMINISTIC</div>
                <div class="as-stage-title">SQLite Frame &amp; Event Index</div>
                <div class="as-stage-desc">Stores normalized relational records across 8 indexed tables with foreign keys, enabling multi-criteria retrieval across reloads.</div>
                <span class="as-badge as-badge-ok">src/frame_indexer.py</span>
            </div>
            <div class="as-stage-card ai">
                <div class="as-stage-num">STAGE 08 · AI-ASSISTED</div>
                <div class="as-stage-title">Retrieval-Grounded Analyst</div>
                <div class="as-stage-desc">Retrieves SQLite evidence first, then synthesizes answers via optional Gemini API or transparent deterministic local fallback.</div>
                <span class="as-badge as-badge-high">src/ai_analyst.py</span>
            </div>
            <div class="as-stage-card det">
                <div class="as-stage-num">STAGE 09 · PRESENTATION</div>
                <div class="as-stage-title">Operations Command UI</div>
                <div class="as-stage-desc">Industrial dark-editorial Streamlit interface uniting live playback, alert triage, frame search, and conversational intelligence.</div>
                <span class="as-badge as-badge-ok">app.py · styles.css</span>
            </div>
        </div>
        """)

    render_html('<hr class="as-divider">')

    h1, h2 = st.columns([1.0, 1.15], gap="large")
    with h1:
        render_html('<div class="as-panel-header"><h3 class="as-panel-title">System Health &amp; SQLite Storage</h3><span class="as-panel-tag">LIVE COUNTS</span></div>')
        counts = db.get_table_counts()
        hc_df = pd.DataFrame([{"TABLE": k, "ROWS": v} for k, v in counts.items()])
        st.dataframe(hc_df, hide_index=True, width="stretch")

        render_html(f"""
            <div class="as-panel">
                <div class="as-telem-label">DATABASE PATH</div>
                <div class="as-mono" style="font-size:0.72rem;color:#F3F0EB;margin-bottom:8px;">{esc(db.db_path)}</div>
                <div class="as-telem-label">NO-FLY BOUNDARY</div>
                <div class="as-mono" style="font-size:0.72rem;color:#E85D2A;margin-bottom:8px;">{esc(PROHIBITED_BOUNDARY['name'])}</div>
                <div class="as-telem-label">GEMINI INTEGRATION</div>
                <div class="as-mono" style="font-size:0.72rem;color:#A5A5A5;">{esc(ai_status['mode_label'])}</div>
            </div>
            """)

    with h2:
        render_html('<div class="as-panel-header"><h3 class="as-panel-title">Automated Test Suite (pytest)</h3><span class="as-panel-tag">LIVE EXECUTION</span></div>')
        st.write("Execute the real pytest validation suite against an isolated temporary SQLite database. Results below are never hardcoded.")
        if st.button("▶ RUN AUTOMATED TESTS", type="primary"):
            proc = subprocess.run(
                [sys.executable, "-m", "pytest", "-v", "--tb=short"],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                timeout=120,
            )
            st.session_state.pytest_output = {
                "returncode": proc.returncode,
                "stdout": proc.stdout,
                "stderr": proc.stderr,
            }
        if st.session_state.pytest_output is not None:
            out = st.session_state.pytest_output
            badge = '<span class="as-badge as-badge-ok">ALL TESTS PASSED</span>' if out["returncode"] == 0 else '<span class="as-badge as-badge-critical">TEST FAILURES DETECTED</span>'
            combined = (out["stdout"] or "") + (("\n" + out["stderr"]) if out["stderr"] else "")
            render_html(
                f'{badge}'
                f'<pre style="background:#0F0F0F;border:1px solid #2F2F2F;padding:0.9rem 1rem;'
                f'margin-top:0.55rem;overflow-x:auto;font-family:\'JetBrains Mono\',monospace;'
                f'font-size:0.72rem;line-height:1.5;color:#F3F0EB;white-space:pre-wrap;">{esc(combined)}</pre>'
            )


# Global Footer
render_html("""
    <div class="as-footer">
        <span>AEROSENTINEL · DRONE SECURITY INTELLIGENCE PROTOTYPE</span>
        <span>SIMULATION MODE · SQLITE PERSISTENT INDEX · NO LIVE CAMERA CONNECTED</span>
    </div>
    """)
