"""Deterministic frame interpretation and object/activity extraction.

Supports both structured simulated observations and free-text fallback parsing
so raw frame descriptions can always be analyzed reproducibly without an API key.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict
from typing import Any


VEHICLE_COLORS = ("blue", "white", "silver", "black", "red", "green", "yellow", "grey", "gray")
VEHICLE_TYPES = (
    ("pickup truck", "pickup_truck"),
    ("utility truck", "utility_truck"),
    ("delivery van", "van"),
    ("truck", "truck"),
    ("van", "van"),
    ("sedan", "sedan"),
    ("car", "car"),
    ("suv", "suv"),
    ("forklift", "forklift"),
)


@dataclass
class DetectedEntity:
    object_class: str  # "person" | "vehicle"
    subtype: str
    label: str
    signature_key: str
    activity: str
    authorized: bool
    confidence: float = 0.92
    attributes: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FrameAnalysisResult:
    frame_id: str
    zone: str
    detected_entities: list[DetectedEntity]
    activity_labels: list[str]
    analysis_summary: str
    confidence: float
    is_clear_scene: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "frame_id": self.frame_id,
            "zone": self.zone,
            "detected_entities": [e.to_dict() for e in self.detected_entities],
            "activity_labels": list(self.activity_labels),
            "analysis_summary": self.analysis_summary,
            "confidence": self.confidence,
            "is_clear_scene": self.is_clear_scene,
        }


def _extract_from_text_fallback(description: str, zone: str) -> list[DetectedEntity]:
    """Heuristic keyword extraction for raw text descriptions without structured hints."""
    text = description.lower()
    entities: list[DetectedEntity] = []
    authorized = any(tok in text for tok in ("authorised", "authorized", "verified", "scheduled", "employee"))

    plate_match = re.search(r"\b(\d{4})\b", text)
    plate = plate_match.group(1) if plate_match else ""

    for phrase, subtype in VEHICLE_TYPES:
        if phrase in text:
            color = next((c for c in VEHICLE_COLORS if re.search(rf"\b{c}\b", text)), "unknown")
            label_parts = [color.capitalize() if color != "unknown" else "Unidentified", phrase.title()]
            if plate:
                label_parts.append(f"({plate})")
            sig = f"vehicle:{subtype}:{color}:{plate or 'generic'}"
            activity = "parked" if "parked" in text else "moving"
            if "approaching" in text or "entering" in text:
                activity = "entering"
            elif "leaving" in text or "departing" in text or "exiting" in text:
                activity = "departing"
            elif "loading" in text or "unloading" in text:
                activity = "loading"
            entities.append(
                DetectedEntity(
                    object_class="vehicle",
                    subtype=subtype,
                    label=" ".join(label_parts),
                    signature_key=sig,
                    activity=activity,
                    authorized=authorized,
                    confidence=0.84,
                    attributes={"color": color, "vehicle_type": phrase, "plate_partial": plate},
                )
            )
            break

    person_terms = ("person", "individual", "intruder", "worker", "officer", "guard", "pedestrian")
    if any(re.search(rf"\b{t}\b", text) for t in person_terms):
        if "intruder" in text or zone == "Restricted Zone":
            subtype = "intruder"
            activity = "intrusion"
        elif "loiter" in text or "lingering" in text or "pacing" in text:
            subtype = "unknown_person"
            activity = "loitering"
        elif "officer" in text or "guard" in text:
            subtype = "guard"
            activity = "stationed_duty"
        elif "worker" in text:
            subtype = "worker"
            activity = "routine_work"
        else:
            subtype = "unknown_person"
            activity = "walking"
        label = "Authorised Personnel" if authorized else ("Unauthorised Intruder" if subtype == "intruder" else "Unidentified Person")
        entities.append(
            DetectedEntity(
                object_class="person",
                subtype=subtype,
                label=label,
                signature_key=f"person:{subtype}:text-{zone.lower().replace(' ', '-')}",
                activity=activity,
                authorized=authorized,
                confidence=0.82,
                attributes={"badge_status": "verified" if authorized else "unverified"},
            )
        )

    return entities


def analyze_frame(
    frame_id: str,
    zone: str,
    description: str,
    observations: list[dict[str, Any]] | None = None,
) -> FrameAnalysisResult:
    """Analyze a single drone frame deterministically into structured entities and labels."""
    entities: list[DetectedEntity] = []

    if observations:
        for obs in observations:
            entities.append(
                DetectedEntity(
                    object_class=str(obs["object_class"]).lower(),
                    subtype=str(obs.get("subtype", obs["object_class"])).lower(),
                    label=str(obs.get("label", obs["object_class"].title())),
                    signature_key=str(obs["signature_key"]).lower(),
                    activity=str(obs.get("activity", "observed")).lower(),
                    authorized=bool(obs.get("authorized", False)),
                    confidence=float(obs.get("confidence", 0.93)),
                    attributes=dict(obs.get("attributes", {})),
                )
            )
    elif description and not any(
        clear_tok in description.lower()
        for clear_tok in ("no breaches", "no motion", "no open doors", "no pedestrians", "empty", "clear sweep")
    ):
        entities = _extract_from_text_fallback(description, zone)

    activities = sorted({e.activity for e in entities}) if entities else ["clear_patrol"]
    is_clear = len(entities) == 0

    if is_clear:
        summary = f"Clear observation at {zone}. No people or vehicles detected in frame."
        avg_conf = 0.96
    else:
        parts = [f"{e.label} ({e.activity.replace('_', ' ')}, {'authorised' if e.authorized else 'unverified'})" for e in entities]
        summary = f"Detected {len(entities)} object(s) in {zone}: " + "; ".join(parts) + "."
        avg_conf = round(sum(e.confidence for e in entities) / len(entities), 3)

    return FrameAnalysisResult(
        frame_id=frame_id,
        zone=zone,
        detected_entities=entities,
        activity_labels=activities,
        analysis_summary=summary,
        confidence=avg_conf,
        is_clear_scene=is_clear,
    )
