"""Retrieval-grounded AI Security Analyst.

Always queries SQLite records BEFORE generating any answer. Uses optional
Google Gemini API (google-genai SDK) when GEMINI_API_KEY is configured;
otherwise falls back transparently to a deterministic retrieval synthesizer
without ever claiming a live LLM connection.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from src.config import SecurityPolicy, get_gemini_config
from src.context_engine import is_after_hours
from src.database import Database


SUGGESTED_QUESTIONS = [
    "How many vehicles entered today?",
    "Was anyone detected near the main gate after midnight?",
    "Which objects appeared more than once?",
    "What happened in the warehouse?",
    "Show me all suspicious events.",
    "Was there any restricted-zone intrusion?",
    "Summarise the monitoring session.",
    "Which alerts are still unresolved?",
]


@dataclass
class AnalystResponse:
    answer: str
    mode: str  # "GEMINI_API" | "LOCAL_FALLBACK"
    model_name: str
    evidence_frame_ids: list[str] = field(default_factory=list)
    related_alert_ids: list[str] = field(default_factory=list)
    related_object_ids: list[str] = field(default_factory=list)
    follow_up_questions: list[str] = field(default_factory=list)


def get_ai_engine_status() -> dict[str, Any]:
    """Report honest runtime status of optional Gemini integration."""
    api_key, model = get_gemini_config()
    sdk_available = False
    try:
        import google.genai  # noqa: F401
        sdk_available = True
    except Exception:
        sdk_available = False

    active = bool(api_key and sdk_available)
    return {
        "gemini_configured": bool(api_key),
        "sdk_installed": sdk_available,
        "live_llm_active": active,
        "mode_label": f"GEMINI API ({model})" if active else "DETERMINISTIC LOCAL FALLBACK",
        "model": model if active else "local-retrieval-v1",
    }


def _short_ts(ts: str | None) -> str:
    if not ts:
        return "—"
    return ts.replace("T", " ").replace("Z", " UTC")


def _extract_relevant_context(db: Database, session_id: str, question: str) -> dict[str, Any]:
    """Retrieve matching frames, objects, events, and alerts from SQLite."""
    metrics = db.get_session_metrics(session_id)
    frames = db.get_frames(session_id)
    objects = db.get_tracked_objects(session_id)
    events = db.get_events(session_id)
    alerts = db.get_alerts(session_id)

    q = question.lower()
    matched_frames = []
    stopwords = {
        "what", "when", "where", "which", "were", "there", "that", "this", "these",
        "those", "have", "been", "with", "from", "about", "into", "over", "under",
        "after", "before", "during", "appear", "appeared", "appears", "show", "tell",
        "many", "much", "does", "didn", "anyone", "anything", "today", "still",
        "more", "than", "once", "happened", "detected", "near", "color", "zone",
        "frame", "frames", "event", "events", "alert", "alerts", "session",
    }
    keywords = [w for w in re.findall(r"[a-z0-9]+", q) if len(w) > 3 and w not in stopwords]
    for f in frames:
        hay = " ".join([
            f["frame_id"],
            f["zone"],
            f["description"],
            f["analysis_summary"],
            " ".join(f["activity_labels"]),
            " ".join(f["track_ids"]),
        ]).lower()
        if keywords and any(re.search(rf"\b{re.escape(kw)}\b", hay) for kw in keywords):
            matched_frames.append(f)

    return {
        "metrics": metrics,
        "frames": frames,
        "matched_frames": matched_frames[:15],
        "objects": objects,
        "events": events,
        "alerts": alerts,
    }


class SecurityAnalyst:
    """Grounded conversational analyst backed by SQLite evidence retrieval."""

    def __init__(self, db: Database, policy: SecurityPolicy | None = None) -> None:
        self.db = db
        self.policy = policy or SecurityPolicy()

    def build_session_summary(self, session_id: str) -> dict[str, Any]:
        """Generate a factual executive summary and recommendations from stored session data."""
        metrics = self.db.get_session_metrics(session_id)
        objects = self.db.get_tracked_objects(session_id)
        alerts = self.db.get_alerts(session_id)
        frames = self.db.get_frames(session_id)
        status = get_ai_engine_status()

        if metrics["frames_processed"] == 0:
            return {
                "headline": "No monitoring frames have been processed yet.",
                "narrative": "Start or step through the simulation on Live Operations or click 'Start Simulation' on Overview to generate grounded intelligence.",
                "recommendations": ["Launch the Full 24-Hour Security Patrol scenario to populate telemetry, tracks, alerts, and indexed frames."],
                "mode": status["mode_label"],
            }

        repeated = [o for o in objects if o["appearance_count"] >= 2 and o["object_class"] == "vehicle" and not o["is_authorized"]]
        critical_alerts = [a for a in alerts if a["severity"] == "Critical"]
        high_alerts = [a for a in alerts if a["severity"] == "High"]
        open_alerts = [a for a in alerts if a["status"] != "RESOLVED"]

        first_ts = _short_ts(frames[0]["timestamp"]) if frames else "—"
        last_ts = _short_ts(frames[-1]["timestamp"]) if frames else "—"

        headline = (
            f"{metrics['frames_processed']} frames analysed ({first_ts} → {last_ts}) — "
            f"{len(open_alerts)} unresolved alert(s), {len(critical_alerts)} critical."
        )
        parts = [
            f"Tracked {metrics['unique_objects']} unique object(s) across {len({f['zone'] for f in frames})} monitored zone(s), "
            f"logging {metrics['events_detected']} contextual event(s) and {metrics['security_alerts']} deduplicated alert(s)."
        ]
        if repeated:
            rep_desc = ", ".join(f"{r['label']} ({r['object_id']}, {r['appearance_count']}x)" for r in repeated)
            parts.append(f"Repeated unverified vehicle pattern detected: {rep_desc}.")
        if critical_alerts:
            parts.append(f"Highest-severity incident: {critical_alerts[0]['title']} at {critical_alerts[0]['zone']} ({_short_ts(critical_alerts[0]['timestamp'])}).")
        elif high_alerts:
            parts.append(f"Notable high-priority incident: {high_alerts[0]['title']} at {high_alerts[0]['zone']}.")

        recs = []
        if any(a["category"] == "RESTRICTED_ZONE_INTRUSION" and a["status"] != "RESOLVED" for a in alerts):
            recs.append("Prioritise physical inspection of the Restricted Zone northeast fence gap and lock backup generator enclosures.")
        if any(a["category"] == "PERSON_LOITERING" and a["status"] != "RESOLVED" for a in alerts):
            recs.append("Review Main Entrance Gate access control logs between 00:40 and 00:47 UTC and check perimeter camera angles.")
        if any(a["category"] == "REPEATED_VEHICLE_APPEARANCE" and a["status"] != "RESOLVED" for a in alerts):
            recs.append("Add partial plate 7729 (blue pickup truck) to the gate visitor watchlist until driver authorisation is confirmed.")
        if any(a["category"] == "TELEMETRY_ANOMALY" for a in alerts):
            recs.append("Tighten automated geofence buffer around the East Substation No-Fly Zone and verify battery swap thresholds.")
        if not recs:
            recs.append("No unresolved high-risk incidents detected. Continue standard autonomous patrol schedule.")

        return {
            "headline": headline,
            "narrative": " ".join(parts),
            "recommendations": recs,
            "mode": status["mode_label"],
        }

    def ask(self, session_id: str, question: str) -> AnalystResponse:
        """Answer a natural-language security question grounded strictly in SQLite data."""
        ctx = _extract_relevant_context(self.db, session_id, question)
        status = get_ai_engine_status()

        if ctx["metrics"]["frames_processed"] == 0:
            return AnalystResponse(
                answer="No monitoring data is currently stored for this session. Available records do not establish an answer — run or step through the simulation first.",
                mode="LOCAL_FALLBACK",
                model_name="local-retrieval-v1",
                follow_up_questions=SUGGESTED_QUESTIONS[:3],
            )

        # Build deterministic fallback answer first (also acts as verified grounding anchor)
        fallback = self._deterministic_answer(question, ctx, session_id)

        if status["live_llm_active"]:
            api_key, model = get_gemini_config()
            if api_key:
                try:
                    llm_answer = self._call_gemini(api_key, model, question, ctx)
                    if llm_answer:
                        return AnalystResponse(
                            answer=llm_answer,
                            mode="GEMINI_API",
                            model_name=model,
                            evidence_frame_ids=fallback.evidence_frame_ids,
                            related_alert_ids=fallback.related_alert_ids,
                            related_object_ids=fallback.related_object_ids,
                            follow_up_questions=fallback.follow_up_questions,
                        )
                except Exception:
                    # Graceful transparent downgrade when remote call fails
                    fallback.answer = (
                        "_Live Gemini call unavailable; showing deterministic retrieval result._\n\n"
                        + fallback.answer
                    )

        return fallback

    def _call_gemini(self, api_key: str, model: str, question: str, ctx: dict[str, Any]) -> str | None:
        from google import genai
        from google.genai import types

        # Provide compact grounded JSON strictly from SQLite records
        payload = {
            "metrics": ctx["metrics"],
            "tracked_objects": [
                {
                    "object_id": o["object_id"],
                    "class": o["object_class"],
                    "label": o["label"],
                    "authorized": o["is_authorized"],
                    "appearances": o["appearance_count"],
                    "first_seen": o["first_seen"],
                    "last_seen": o["last_seen"],
                    "zones": o["zones"],
                }
                for o in ctx["objects"]
            ],
            "alerts": [
                {
                    "alert_id": a["alert_id"],
                    "category": a["category"],
                    "severity": a["severity"],
                    "status": a["status"],
                    "zone": a["zone"],
                    "timestamp": a["timestamp"],
                    "object_id": a["object_id"],
                    "description": a["description"],
                    "frames": a["supporting_frame_ids"],
                }
                for a in ctx["alerts"]
            ],
            "relevant_frames": [
                {
                    "frame_id": f["frame_id"],
                    "timestamp": f["timestamp"],
                    "zone": f["zone"],
                    "description": f["description"],
                    "track_ids": f["track_ids"],
                    "alert_ids": f["alert_ids"],
                }
                for f in (ctx["matched_frames"] or ctx["frames"][:12])
            ],
        }

        system_instruction = (
            "You are AeroSentinel, a precise Drone Security Analyst. "
            "Answer strictly using the provided SQLite JSON evidence. "
            "Always cite exact Frame IDs (FRM-xxx), Object IDs (VEH-xxx/PER-xxx), Alert IDs (ALT-xxxx), "
            "zones, and UTC timestamps when present. "
            "NEVER invent events, objects, people, vehicles, or timestamps. "
            "If the data does not establish the answer, state that explicitly."
        )

        client = genai.Client(api_key=api_key)
        response = client.models.generate_content(
            model=model,
            contents=f"EVIDENCE JSON:\n{json.dumps(payload, indent=2)}\n\nQUESTION: {question}",
            config=types.GenerateContentConfig(
                system_instruction=system_instruction,
                temperature=0.1,
            ),
        )
        return response.text.strip() if response and response.text else None

    def _deterministic_answer(
        self,
        question: str,
        ctx: dict[str, Any],
        session_id: str = "",
    ) -> AnalystResponse:
        q = question.lower()
        frames = ctx["frames"]
        objects = ctx["objects"]
        events = ctx["events"]
        alerts = ctx["alerts"]
        metrics = ctx["metrics"]

        def apps_for_frames(predicate: Any) -> list[dict[str, Any]]:
            return [f for f in frames if predicate(f)]

        # 1. Vehicles entered / vehicle count
        if "vehicle" in q and any(w in q for w in ("how many", "count", "enter", "today", "list")):
            vehicles = [o for o in objects if o["object_class"] == "vehicle"]
            if not vehicles:
                return AnalystResponse(
                    answer="No vehicles were recorded in the available monitoring data.",
                    mode="LOCAL_FALLBACK",
                    model_name="local-retrieval-v1",
                    follow_up_questions=["Which objects appeared more than once?", "Summarise the monitoring session."],
                )
            lines = [f"**{len(vehicles)} unique vehicle(s)** were tracked across the current monitoring session:\n"]
            ev_frames: list[str] = []
            obj_ids: list[str] = []
            for v in vehicles:
                obj_ids.append(v["object_id"])
                auth_tag = "Authorised" if v["is_authorized"] else "Unverified"
                lines.append(
                    f"- **`{v['object_id']}` — {v['label']}** ({auth_tag}): observed **{v['appearance_count']} time(s)** "
                    f"from `{_short_ts(v['first_seen'])}` to `{_short_ts(v['last_seen'])}` across {', '.join(v['zones'])}."
                )
            for f in frames:
                if any(oid in f["track_ids"] for oid in obj_ids):
                    ev_frames.append(f["frame_id"])
            return AnalystResponse(
                answer="\n".join(lines),
                mode="LOCAL_FALLBACK",
                model_name="local-retrieval-v1",
                evidence_frame_ids=sorted(set(ev_frames)),
                related_object_ids=obj_ids,
                follow_up_questions=["Which objects appeared more than once?", "Show me all suspicious events."],
            )

        # 2. Main gate after midnight / after-hours
        if ("main gate" in q or "gate" in q) and any(w in q for w in ("midnight", "night", "after hours", "after-hours", "anyone")):
            hits = apps_for_frames(
                lambda f: "main entrance gate" in f["zone"].lower()
                and is_after_hours(f["timestamp"], self.policy)
                and any(e.get("object_class") == "person" for e in f["detected_objects"])
            )
            if not hits:
                return AnalystResponse(
                    answer="The available monitoring data does **not** record any person near the Main Entrance Gate during restricted after-hours.",
                    mode="LOCAL_FALLBACK",
                    model_name="local-retrieval-v1",
                )
            fids = [h["frame_id"] for h in hits]
            oids = sorted({oid for h in hits for oid in h["track_ids"]})
            aids = sorted({a["alert_id"] for a in alerts if set(a["supporting_frame_ids"]) & set(fids)})
            lines = [
                f"**Yes.** A person was detected near the **Main Entrance Gate** during restricted midnight hours across **{len(hits)} consecutive frame(s)** "
                f"(`{_short_ts(hits[0]['timestamp'])}` → `{_short_ts(hits[-1]['timestamp'])}`):\n"
            ]
            for h in hits:
                lines.append(f"- `{h['frame_id']}` (`{_short_ts(h['timestamp'])}`): {h['description']}")
            if aids:
                lines.append(f"\nLinked security alert(s): {', '.join(f'`{a}`' for a in aids)}.")
            return AnalystResponse(
                answer="\n".join(lines),
                mode="LOCAL_FALLBACK",
                model_name="local-retrieval-v1",
                evidence_frame_ids=fids,
                related_alert_ids=aids,
                related_object_ids=oids,
                follow_up_questions=["Was there any restricted-zone intrusion?", "Which alerts are still unresolved?"],
            )

        # 3. Repeated objects
        if any(w in q for w in ("more than once", "repeated", "twice", "multiple times", "again")):
            rep = [o for o in objects if o["appearance_count"] > 1]
            if not rep:
                return AnalystResponse(
                    answer="No tracked object appeared more than once in the processed monitoring records.",
                    mode="LOCAL_FALLBACK",
                    model_name="local-retrieval-v1",
                )
            lines = [f"**{len(rep)} tracked object(s)** appeared multiple times in this session:\n"]
            oids = []
            ev_fids = []
            for o in rep:
                oids.append(o["object_id"])
                status_tag = "Authorised" if o["is_authorized"] else "Unverified"
                lines.append(
                    f"- **`{o['object_id']}` — {o['label']}** ({status_tag}): **{o['appearance_count']} appearances** "
                    f"| Zones: {' → '.join(o['zones'])} | Span: `{_short_ts(o['first_seen'])}` → `{_short_ts(o['last_seen'])}`"
                )
            for f in frames:
                if any(oid in f["track_ids"] for oid in oids):
                    ev_fids.append(f["frame_id"])
            aids = [a["alert_id"] for a in alerts if a["object_id"] in oids]
            lines.append("\n_Note: Repeated-object matching uses simulated text descriptors (color, type, partial plate), not biometric identification._")
            return AnalystResponse(
                answer="\n".join(lines),
                mode="LOCAL_FALLBACK",
                model_name="local-retrieval-v1",
                evidence_frame_ids=sorted(set(ev_fids)),
                related_alert_ids=sorted(set(aids)),
                related_object_ids=oids,
                follow_up_questions=["Show me all suspicious events.", "How many vehicles entered today?"],
            )

        # 4. Warehouse activity
        if "warehouse" in q:
            wh = apps_for_frames(lambda f: "warehouse" in f["zone"].lower())
            if not wh:
                return AnalystResponse(
                    answer="No monitoring frames cover the Warehouse zone in this session.",
                    mode="LOCAL_FALLBACK",
                    model_name="local-retrieval-v1",
                )
            fids = [f["frame_id"] for f in wh]
            oids = sorted({oid for f in wh for oid in f["track_ids"]})
            aids = sorted({a["alert_id"] for a in alerts if a["zone"].lower() == "warehouse"})
            lines = [f"Recorded **{len(wh)} observation frame(s)** in the **Warehouse** zone:\n"]
            for f in wh:
                lines.append(f"- `{f['frame_id']}` (`{_short_ts(f['timestamp'])}`): {f['description']}")
            if not aids:
                lines.append("\nNo security alerts were triggered inside the Warehouse during this session.")
            return AnalystResponse(
                answer="\n".join(lines),
                mode="LOCAL_FALLBACK",
                model_name="local-retrieval-v1",
                evidence_frame_ids=fids,
                related_alert_ids=aids,
                related_object_ids=oids,
                follow_up_questions=["Was there any restricted-zone intrusion?", "Summarise the monitoring session."],
            )

        # 5. Restricted-zone intrusion
        if "restricted" in q or "intrusion" in q or "trespass" in q:
            intrusions = [a for a in alerts if a["category"] == "RESTRICTED_ZONE_INTRUSION"]
            if not intrusions:
                return AnalystResponse(
                    answer="No restricted-zone intrusions are recorded in the current monitoring session.",
                    mode="LOCAL_FALLBACK",
                    model_name="local-retrieval-v1",
                )
            lines = [f"**Yes — {len(intrusions)} restricted-zone intrusion alert(s)** detected:\n"]
            fids: list[str] = []
            oids: list[str] = []
            for a in intrusions:
                fids.extend(a["supporting_frame_ids"])
                if a["object_id"]:
                    oids.append(a["object_id"])
                lines.append(
                    f"- **`{a['alert_id']}` [{a['severity']}]** — {a['title']} at `{_short_ts(a['timestamp'])}` "
                    f"(Status: `{a['status']}`). Frames: {', '.join(f'`{fid}`' for fid in a['supporting_frame_ids'])}.\n"
                    f"  _{a['description']}_"
                )
            return AnalystResponse(
                answer="\n".join(lines),
                mode="LOCAL_FALLBACK",
                model_name="local-retrieval-v1",
                evidence_frame_ids=sorted(set(fids)),
                related_alert_ids=[a["alert_id"] for a in intrusions],
                related_object_ids=sorted(set(oids)),
                follow_up_questions=["Which alerts are still unresolved?", "Summarise the monitoring session."],
            )

        # 6. Unresolved alerts
        if "unresolved" in q or ("open" in q and "alert" in q):
            open_al = [a for a in alerts if a["status"] != "RESOLVED"]
            if not open_al:
                return AnalystResponse(
                    answer="All recorded security alerts are currently marked **RESOLVED**.",
                    mode="LOCAL_FALLBACK",
                    model_name="local-retrieval-v1",
                )
            lines = [f"**{len(open_al)} alert(s)** remain unresolved:\n"]
            fids = []
            for a in open_al:
                fids.extend(a["supporting_frame_ids"])
                lines.append(
                    f"- **`{a['alert_id']}` [{a['severity']} / {a['status']}]** — {a['title']} in {a['zone']} "
                    f"(`{_short_ts(a['timestamp'])}`). Evidence: {', '.join(a['supporting_frame_ids'])}."
                )
            return AnalystResponse(
                answer="\n".join(lines),
                mode="LOCAL_FALLBACK",
                model_name="local-retrieval-v1",
                evidence_frame_ids=sorted(set(fids)),
                related_alert_ids=[a["alert_id"] for a in open_al],
                related_object_ids=sorted({a["object_id"] for a in open_al if a["object_id"]}),
                follow_up_questions=["Summarise the monitoring session.", "Show me all suspicious events."],
            )

        # 7. Suspicious events / alerts overview
        if "suspicious" in q or "anomal" in q or "threat" in q:
            sus_alerts = [a for a in alerts if a["severity"] in ("Critical", "High", "Medium")]
            if not sus_alerts:
                return AnalystResponse(
                    answer="No suspicious or medium-to-critical security alerts are present in the stored data.",
                    mode="LOCAL_FALLBACK",
                    model_name="local-retrieval-v1",
                )
            lines = [f"Identified **{len(sus_alerts)} suspicious/security alert(s)** (deduplicated):\n"]
            fids = []
            for a in sus_alerts:
                fids.extend(a["supporting_frame_ids"])
                lines.append(
                    f"- **`{a['alert_id']}` [{a['severity']}]** `{a['category']}` — {a['zone']} (`{_short_ts(a['timestamp'])}`): "
                    f"{a['description']} Evidence: {', '.join(f'`{x}`' for x in a['supporting_frame_ids'])}."
                )
            return AnalystResponse(
                answer="\n".join(lines),
                mode="LOCAL_FALLBACK",
                model_name="local-retrieval-v1",
                evidence_frame_ids=sorted(set(fids)),
                related_alert_ids=[a["alert_id"] for a in sus_alerts],
                related_object_ids=sorted({a["object_id"] for a in sus_alerts if a["object_id"]}),
                follow_up_questions=["Which alerts are still unresolved?", "Was anyone detected near the main gate after midnight?"],
            )

        # 8. Session summary
        if any(w in q for w in ("summarise", "summarize", "summary", "overview", "report")):
            summary = self.build_session_summary(session_id)
            rec_lines = "\n".join(f"- {r}" for r in summary["recommendations"])
            return AnalystResponse(
                answer=(
                    f"**{summary['headline']}**\n\n"
                    f"{summary['narrative']}\n\n"
                    f"**Recommended Actions:**\n{rec_lines}"
                ),
                mode="LOCAL_FALLBACK",
                model_name="local-retrieval-v1",
                evidence_frame_ids=[f["frame_id"] for f in frames[-6:]],
                related_alert_ids=[a["alert_id"] for a in alerts],
                related_object_ids=[o["object_id"] for o in objects],
                follow_up_questions=["Which alerts are still unresolved?", "Which objects appeared more than once?"],
            )

        # 9. General retrieval match or honest insufficient-evidence reply
        matched = ctx["matched_frames"]
        if matched:
            lines = [f"Found **{len(matched)} indexed frame(s)** matching your query:\n"]
            for f in matched[:6]:
                lines.append(f"- `{f['frame_id']}` (`{_short_ts(f['timestamp'])}`, {f['zone']}): {f['description']}")
            return AnalystResponse(
                answer="\n".join(lines),
                mode="LOCAL_FALLBACK",
                model_name="local-retrieval-v1",
                evidence_frame_ids=[f["frame_id"] for f in matched[:6]],
                related_object_ids=sorted({oid for f in matched[:6] for oid in f["track_ids"]}),
                follow_up_questions=SUGGESTED_QUESTIONS[:3],
            )

        return AnalystResponse(
            answer=(
                f"The available monitoring data ({metrics['frames_processed']} indexed frame(s)) "
                "does **not** contain sufficient evidence to answer that question reliably. "
                "Try asking about vehicles, the Main Entrance Gate after midnight, the Warehouse, "
                "the Restricted Zone, repeated objects, or unresolved alerts."
            ),
            mode="LOCAL_FALLBACK",
            model_name="local-retrieval-v1",
            follow_up_questions=SUGGESTED_QUESTIONS[:4],
        )
