"""Deterministic behavioral analysis of observed or synthetic activity."""

from collections.abc import Iterable, Mapping
from itertools import islice
from typing import Any

from phantomnet.core.audit import write_audit_event

MAX_EVENTS = 500
MAX_EVENT_TYPE_LENGTH = 64

_ACTIVITY_RULES = {
    "reconnaissance": {
        "event_types": {"directory_listing", "service_discovery", "port_scan", "system_enumeration"},
        "severity": "low",
    },
    "credential_discovery": {
        "event_types": {"credential_file_access", "secret_search", "key_discovery"},
        "severity": "high",
    },
    "privilege_escalation": {
        "event_types": {"privilege_escalation_attempt", "permission_change_attempt", "sudo_attempt"},
        "severity": "high",
    },
    "data_access": {
        "event_types": {"sensitive_file_access", "database_enumeration", "bulk_data_access"},
        "severity": "medium",
    },
    "ransomware_like": {
        "event_types": {"mass_file_modification", "mass_file_deletion", "encryption_behavior"},
        "severity": "critical",
    },
}

_SKILL_WEIGHTS = {
    "reconnaissance": 1,
    "credential_discovery": 2,
    "privilege_escalation": 2,
    "data_access": 2,
    "ransomware_like": 3,
}


class BehavioralAnalysisError(ValueError):
    """Raised when behavioral-analysis input is invalid."""


def normalize_behavior_events(
    events: Iterable[Mapping[str, Any]],
) -> list[dict[str, str]]:
    """Validate and normalize a bounded batch without retaining raw payloads."""
    if isinstance(events, (str, bytes)):
        raise BehavioralAnalysisError("events must be an iterable of mappings")

    try:
        iterator = iter(events)
        bounded_events = list(islice(iterator, MAX_EVENTS + 1))
    except TypeError as exc:
        raise BehavioralAnalysisError(
            "events must be an iterable of mappings"
        ) from exc

    if len(bounded_events) > MAX_EVENTS:
        raise BehavioralAnalysisError("event batch exceeds maximum size")

    normalized = []
    for index, event in enumerate(bounded_events):
        if not isinstance(event, Mapping):
            raise BehavioralAnalysisError(f"event {index} must be a mapping")

        event_type = event.get("event_type")
        if (
            not isinstance(event_type, str)
            or not event_type.strip()
            or len(event_type) > MAX_EVENT_TYPE_LENGTH
        ):
            raise BehavioralAnalysisError(
                f"event {index} must have a valid event_type"
            )

        normalized.append({"event_type": event_type.strip().lower()})

    return normalized


def analyze_behavior(
    events: Iterable[Mapping[str, Any]],
    *,
    log_path: str = "data/logs/audit.jsonl",
) -> dict[str, Any]:
    """Classify observed event patterns without executing or retaining payloads.

    Only event_type is inspected. Raw commands, file contents, credentials,
    and other event fields are deliberately ignored.
    """
    normalized = normalize_behavior_events(events)

    matched = []
    indicators = []
    categories = set()

    for event in normalized:
        event_type = event["event_type"]
        for category, rule in _ACTIVITY_RULES.items():
            if event_type in rule["event_types"]:
                categories.add(category)
                indicators.append(event_type)
                matched.append({
                    "category": category,
                    "event_type": event_type,
                    "severity": rule["severity"],
                })
                break

    score = sum(_SKILL_WEIGHTS[category] for category in categories)
    if score >= 6:
        skill_level = "advanced"
    elif score >= 3:
        skill_level = "intermediate"
    else:
        skill_level = "beginner"

    if not categories:
        intent = "undetermined"
        confidence = "low"
    elif len(categories) >= 2:
        intent = "multi_stage_intrusion"
        confidence = "high"
    elif "ransomware_like" in categories:
        intent = "possible_ransomware_activity"
        confidence = "medium"
    elif "credential_discovery" in categories:
        intent = "possible_credential_compromise"
        confidence = "medium"
    elif "privilege_escalation" in categories:
        intent = "possible_privilege_escalation"
        confidence = "medium"
    elif "data_access" in categories:
        intent = "possible_data_access"
        confidence = "medium"
    else:
        intent = "possible_reconnaissance"
        confidence = "low"

    result = {
        "events_analyzed": len(normalized),
        "matched_events": len(matched),
        "activity_categories": sorted(categories),
        "skill_estimate": skill_level,
        "intent_assessment": intent,
        "confidence": confidence,
        "indicators": sorted(set(indicators)),
        "evidence": matched,
        "execution_performed": False,
    }

    write_audit_event(
        "behavioral_analysis",
        {
            "events_analyzed": result["events_analyzed"],
            "matched_events": result["matched_events"],
            "activity_categories": result["activity_categories"],
            "skill_estimate": result["skill_estimate"],
            "intent_assessment": result["intent_assessment"],
            "confidence": result["confidence"],
            "indicator_count": len(result["indicators"]),
            "execution_performed": False,
        },
        log_path=log_path,
    )

    return result
