"""Reusable visual components, SVG tactical maps, and Plotly editorial charts."""

from __future__ import annotations

import base64
import html
from pathlib import Path
from typing import Any

import pandas as pd
import plotly.graph_objects as go

from src.config import ASSETS_DIR, PROHIBITED_BOUNDARY, PROPERTY_BOUNDS, ZONE_MAP_COORDS

BRAND_SVG = """
<svg class="as-brand-mark" viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
  <rect x="2" y="2" width="28" height="28" stroke="#383838" stroke-width="1"/>
  <path d="M2 9V2H9M23 2H30V9M30 23V30H23M9 30H2V23" stroke="#E85D2A" stroke-width="1.6"/>
  <circle cx="16" cy="16" r="5" stroke="#F3F0EB" stroke-width="1.3"/>
  <circle cx="16" cy="16" r="1.8" fill="#E85D2A"/>
  <line x1="16" y1="6" x2="16" y2="10" stroke="#A5A5A5" stroke-width="1"/>
  <line x1="16" y1="22" x2="16" y2="26" stroke="#A5A5A5" stroke-width="1"/>
  <line x1="6" y1="16" x2="10" y2="16" stroke="#A5A5A5" stroke-width="1"/>
  <line x1="22" y1="16" x2="26" y2="16" stroke="#A5A5A5" stroke-width="1"/>
</svg>
"""

ACCENT = "#E85D2A"
TEXT_PRIMARY = "#F3F0EB"
TEXT_SECONDARY = "#A5A5A5"
TEXT_MUTED = "#707070"
BORDER = "#2F2F2F"
BG_DARK = "#171717"
BG_PANEL = "#202020"


def load_css() -> str:
    css_path = ASSETS_DIR / "styles.css"
    return css_path.read_text(encoding="utf-8") if css_path.exists() else ""


def hero_image_data_uri() -> str | None:
    img_path: Path = ASSETS_DIR / "images" / "hero_drone.jpg"
    if not img_path.exists():
        return None
    b64 = base64.b64encode(img_path.read_bytes()).decode("ascii")
    return f"data:image/jpeg;base64,{b64}"


def esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""))


def short_ts(ts: str | None) -> str:
    if not ts:
        return "—"
    return ts.replace("T", " ").replace("Z", " UTC")


def clock_ts(ts: str | None) -> str:
    if not ts:
        return "--:--:--"
    if "T" in ts:
        return ts.split("T", 1)[1].replace("Z", "")
    return ts


def severity_badge_html(severity: str) -> str:
    s = (severity or "LOW").lower()
    cls = {
        "critical": "as-badge-critical",
        "high": "as-badge-high",
        "medium": "as-badge-medium",
        "low": "as-badge-low",
        "info": "as-badge-info",
    }.get(s, "as-badge-info")
    return f'<span class="as-badge {cls}">{esc(severity)}</span>'


def status_badge_html(status: str) -> str:
    s = (status or "OPEN").upper()
    cls = {
        "OPEN": "as-badge-critical",
        "ACKNOWLEDGED": "as-badge-medium",
        "INVESTIGATING": "as-badge-high",
        "RESOLVED": "as-badge-ok",
        "ACTIVE": "as-badge-info",
        "REPEATED": "as-badge-high",
        "COMPLETED": "as-badge-ok",
        "RUNNING": "as-badge-high",
        "PAUSED": "as-badge-medium",
        "READY": "as-badge-info",
    }.get(s, "as-badge-info")
    return f'<span class="as-badge {cls}">{esc(s)}</span>'


def _latlon_to_svg(lat: float, lon: float, width: float = 520.0, height: float = 290.0) -> tuple[float, float]:
    pb = PROPERTY_BOUNDS
    x_norm = (lon - pb["lon_min"]) / (pb["lon_max"] - pb["lon_min"])
    y_norm = 1.0 - ((lat - pb["lat_min"]) / (pb["lat_max"] - pb["lat_min"]))
    x = max(12.0, min(width - 12.0, 24.0 + x_norm * (width - 48.0)))
    y = max(12.0, min(height - 12.0, 20.0 + y_norm * (height - 40.0)))
    return round(x, 1), round(y, 1)


def build_tactical_map_svg(
    frames: list[dict[str, Any]],
    active_frame: dict[str, Any] | None = None,
) -> str:
    """Render an industrial SVG schematic of the 7 zones, no-fly boundary, and drone path."""
    w, h = 560, 300
    parts = [
        f'<svg viewBox="0 0 {w} {h}" width="100%" style="display:block;background:#0F0F0F;border:1px solid #2F2F2F;" xmlns="http://www.w3.org/2000/svg">',
        # Subtle grid
        '<defs><pattern id="asGrid" width="28" height="28" patternUnits="userSpaceOnUse">'
        '<path d="M 28 0 L 0 0 0 28" fill="none" stroke="rgba(243,240,235,0.045)" stroke-width="0.7"/>'
        '</pattern></defs>',
        f'<rect width="{w}" height="{h}" fill="url(#asGrid)"/>',
        # Outer property perimeter
        '<rect x="18" y="16" width="524" height="268" fill="none" stroke="#424242" stroke-width="1" stroke-dasharray="5,4"/>',
    ]

    # Prohibited No-Fly Zone rectangle
    nf = PROHIBITED_BOUNDARY
    x1, y1 = _latlon_to_svg(nf["lat_max"], nf["lon_min"], w, h)
    x2, y2 = _latlon_to_svg(nf["lat_min"], nf["lon_max"], w, h)
    parts.append(
        f'<rect x="{x1}" y="{y1}" width="{max(10, x2-x1)}" height="{max(10, y2-y1)}" '
        f'fill="rgba(232,93,42,0.12)" stroke="#E85D2A" stroke-width="1" stroke-dasharray="4,3"/>'
        f'<text x="{x1+4}" y="{y1+12}" fill="#E85D2A" font-family="JetBrains Mono, monospace" font-size="8" letter-spacing="0.08em">NO-FLY ZONE</text>'
    )

    active_zone = active_frame["zone"] if active_frame else None
    for zname, box in ZONE_MAP_COORDS.items():
        zx = box["x"] * w / 100.0
        zy = box["y"] * h / 100.0
        zw = box["w"] * w / 100.0
        zh = box["h"] * h / 100.0
        is_active = zname == active_zone
        is_restricted = zname == "Restricted Zone"
        fill = (
            "rgba(232,93,42,0.22)"
            if is_active
            else ("rgba(232,93,42,0.08)" if is_restricted else "rgba(37,37,37,0.72)")
        )
        stroke = "#E85D2A" if is_active else ("#A54E30" if is_restricted else "#383838")
        parts.append(
            f'<rect x="{zx:.1f}" y="{zy:.1f}" width="{zw:.1f}" height="{zh:.1f}" '
            f'fill="{fill}" stroke="{stroke}" stroke-width="{"1.5" if is_active else "1"}"/>'
        )
        label_short = zname.replace("Loading and Unloading Area", "Loading Dock").replace("Administrative Building", "Admin Bldg").replace("Main Entrance Gate", "Main Gate").replace("Perimeter Fencing", "Perimeter Fence")
        parts.append(
            f'<text x="{zx+6:.1f}" y="{zy+14:.1f}" fill="{"#F3F0EB" if is_active else "#A5A5A5"}" '
            f'font-family="JetBrains Mono, monospace" font-size="8.5" letter-spacing="0.04em">{esc(label_short.upper())}</text>'
        )

    # Drone flight path polyline
    pts = []
    for f in frames:
        lat = f.get("latitude")
        lon = f.get("longitude")
        if lat is not None and lon is not None:
            px, py = _latlon_to_svg(float(lat), float(lon), w, h)
            pts.append(f"{px},{py}")
    if len(pts) >= 2:
        parts.append(
            f'<polyline points="{" ".join(pts)}" fill="none" stroke="rgba(243,240,235,0.42)" stroke-width="1.2" stroke-dasharray="3,3"/>'
        )

    # Active drone marker
    if active_frame and active_frame.get("latitude") is not None:
        dx, dy = _latlon_to_svg(float(active_frame["latitude"]), float(active_frame["longitude"]), w, h)
        has_anom = bool(active_frame.get("anomaly_flags"))
        ring_color = "#E85D2A" if has_anom else "#F3F0EB"
        parts.append(
            f'<circle cx="{dx}" cy="{dy}" r="14" fill="rgba(232,93,42,0.16)" stroke="#E85D2A" stroke-width="1"/>'
            f'<circle cx="{dx}" cy="{dy}" r="4.5" fill="{ring_color}" stroke="#111111" stroke-width="1.2"/>'
            f'<text x="{min(w-95, dx+10)}" y="{max(16, dy-8)}" fill="#F3F0EB" '
            f'font-family="JetBrains Mono, monospace" font-size="8.5">DRONE {esc(active_frame["frame_id"])}</text>'
        )

    parts.append("</svg>")
    return "".join(parts)


def make_bar_chart(
    labels: list[str],
    values: list[int | float],
    orientation: str = "v",
    highlight_color: str = ACCENT,
    height: int = 250,
) -> go.Figure:
    fig = go.Figure()
    if orientation == "h":
        fig.add_trace(
            go.Bar(
                y=labels,
                x=values,
                orientation="h",
                marker=dict(color=highlight_color, line=dict(width=0)),
                hovertemplate="%{y}: <b>%{x}</b><extra></extra>",
            )
        )
        fig.update_yaxes(autorange="reversed", showgrid=False, tickfont=dict(family="JetBrains Mono", size=10, color=TEXT_SECONDARY))
        fig.update_xaxes(showgrid=True, gridcolor=BORDER, zeroline=False, tickfont=dict(family="JetBrains Mono", size=10, color=TEXT_MUTED))
    else:
        fig.add_trace(
            go.Bar(
                x=labels,
                y=values,
                marker=dict(color=highlight_color, line=dict(width=0)),
                hovertemplate="%{x}: <b>%{y}</b><extra></extra>",
            )
        )
        fig.update_xaxes(showgrid=False, tickfont=dict(family="JetBrains Mono", size=10, color=TEXT_SECONDARY))
        fig.update_yaxes(showgrid=True, gridcolor=BORDER, zeroline=False, tickfont=dict(family="JetBrains Mono", size=10, color=TEXT_MUTED))

    fig.update_layout(
        height=height,
        margin=dict(l=12, r=12, t=12, b=16),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="JetBrains Mono", color=TEXT_SECONDARY),
        bargap=0.38,
    )
    return fig


def make_telemetry_chart(telemetry_rows: list[dict[str, Any]], height: int = 230) -> go.Figure:
    df = pd.DataFrame(telemetry_rows)
    fig = go.Figure()
    if not df.empty:
        df["t"] = df["timestamp"].apply(clock_ts)
        fig.add_trace(
            go.Scatter(
                x=df["t"],
                y=df["altitude_m"],
                name="Altitude (m)",
                mode="lines+markers",
                line=dict(color=ACCENT, width=2),
                marker=dict(size=5, color=ACCENT),
            )
        )
        fig.add_trace(
            go.Scatter(
                x=df["t"],
                y=df["battery_pct"],
                name="Battery (%)",
                mode="lines",
                line=dict(color="#A5A5A5", width=1.6, dash="dot"),
            )
        )
        # 120 m altitude safety limit
        fig.add_hline(
            y=120,
            line_dash="dash",
            line_color="rgba(232,93,42,0.55)",
            annotation_text="MAX ALT 120M",
            annotation_font=dict(family="JetBrains Mono", size=9, color=ACCENT),
        )
    fig.update_layout(
        height=height,
        margin=dict(l=10, r=10, t=14, b=16),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="JetBrains Mono", size=10, color=TEXT_SECONDARY),
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1, font=dict(size=10)),
        xaxis=dict(showgrid=False, tickfont=dict(size=9, color=TEXT_MUTED)),
        yaxis=dict(showgrid=True, gridcolor=BORDER, zeroline=False, tickfont=dict(size=9, color=TEXT_MUTED)),
    )
    return fig


def make_timeline_chart(events: list[dict[str, Any]], height: int = 230) -> go.Figure:
    fig = go.Figure()
    if events:
        sev_map = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "INFO": 0}
        color_map = {"Critical": "#E85D2A", "High": "#F28B50", "Medium": "#D99B38", "Low": "#5FA878", "INFO": "#707070"}
        df = pd.DataFrame(events).sort_values("timestamp")
        df["y"] = df["severity_hint"].map(sev_map).fillna(0)
        df["color"] = df["severity_hint"].map(color_map).fillna("#707070")
        df["clock"] = df["timestamp"].apply(clock_ts)
        fig.add_trace(
            go.Scatter(
                x=df["clock"],
                y=df["y"],
                mode="markers",
                marker=dict(size=10, color=df["color"], symbol="square", line=dict(color="#111111", width=1)),
                text=df["title"],
                customdata=df[["zone", "event_type"]].values,
                hovertemplate="<b>%{text}</b><br>%{x} · %{customdata[0]}<br>%{customdata[1]}<extra></extra>",
            )
        )
    fig.update_layout(
        height=height,
        margin=dict(l=12, r=12, t=12, b=16),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="JetBrains Mono", size=10, color=TEXT_SECONDARY),
        xaxis=dict(showgrid=False, tickfont=dict(size=9, color=TEXT_MUTED)),
        yaxis=dict(
            showgrid=True,
            gridcolor=BORDER,
            tickvals=[0, 1, 2, 3, 4],
            ticktext=["INFO", "LOW", "MED", "HIGH", "CRIT"],
            tickfont=dict(size=9, color=TEXT_MUTED),
        ),
    )
    return fig


def render_empty_state(title: str, subtitle: str) -> str:
    return (
        f'<div class="as-empty">'
        f'<div class="as-empty-title">{esc(title)}</div>'
        f'<div class="as-empty-sub">{esc(subtitle)}</div>'
        f'</div>'
    )
