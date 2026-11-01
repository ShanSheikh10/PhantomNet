"""Bounded, redacted event stream for the optional PhantomNet dashboard."""

from collections import deque
from threading import Lock
from typing import Any, Mapping

MAX_EVENTS = 500
_lock = Lock()
_events = deque(maxlen=MAX_EVENTS)
_next_id = 1

# Only explicitly supported event types and fields are exposed.
_ALLOWED_ACTIONS = {"observe", "simulate", "log"}
_ALLOWED_TABLES = {"employees", "systems"}


def _safe_event(source: Mapping[str, Any]) -> dict[str, Any] | None:
    event_type = source.get("event_type")
    details = source.get("details")
    timestamp = source.get("timestamp")

    if not isinstance(event_type, str) or not isinstance(details, dict):
        return None
    if not isinstance(timestamp, str) or len(timestamp) > 64:
        return None

    item = {
        "timestamp": timestamp,
        "event_type": event_type,
        "status": "recorded",
        "summary": "Structured audit event",
        "mode": "lab",
    }

    if event_type == "safety_decision":
        action = details.get("action")
        allowed = details.get("allowed")
        if action not in _ALLOWED_ACTIONS or type(allowed) is not bool:
            return None
        item.update(
            status="allowed" if allowed else "denied",
            summary="Safety authorization decision",
            action=action,
        )
    elif event_type == "llm_generation":
        action, status = details.get("action"), details.get("status")
        if action not in _ALLOWED_ACTIONS or status not in {"succeeded", "failed"}:
            return None
        item.update(status=status, summary="LLM generation outcome", action=action)
    elif event_type == "sql_honeypot":
        operation, status = details.get("operation"), details.get("status")
        if operation not in {"select", "unsupported"}:
            return None
        if status not in {"succeeded", "rejected", "failed"}:
            return None
        item.update(status=status, summary="Synthetic SQL honeypot operation")
        item["operation"] = operation
    elif event_type == "sql_generation_cache":
        table, status = details.get("table"), details.get("status")
        if table not in _ALLOWED_TABLES or status not in {"hit", "miss"}:
            return None
        item.update(status=status, summary="Synthetic SQL cache event", table=table)
    elif event_type == "behavioral_analysis":
        categories = details.get("activity_categories")
        skill = details.get("skill_estimate")
        intent = details.get("intent_assessment")
        confidence = details.get("confidence")
        counts = (
            details.get("events_analyzed"),
            details.get("matched_events"),
            details.get("indicator_count"),
        )
        if (
            not isinstance(categories, list)
            or any(
                not isinstance(category, str)
                or category not in {
                    "reconnaissance",
                    "credential_discovery",
                    "privilege_escalation",
                    "data_access",
                    "ransomware_like",
                }
                for category in categories
            )
            or skill not in {"beginner", "intermediate", "advanced"}
            or not isinstance(intent, str)
            or intent not in {
                "undetermined",
                "multi_stage_intrusion",
                "possible_ransomware_activity",
                "possible_credential_compromise",
                "possible_privilege_escalation",
                "possible_data_access",
                "possible_reconnaissance",
            }
            or confidence not in {"low", "medium", "high"}
            or any(type(value) is not int or value < 0 for value in counts)
            or details.get("execution_performed") is not False
        ):
            return None
        item.update(
            status="completed",
            summary="Behavioral analysis completed",
            mode="analysis_only",
            analysis={
                "events_analyzed": counts[0],
                "matched_events": counts[1],
                "activity_categories": list(categories),
                "skill_estimate": skill,
                "intent_assessment": intent,
                "confidence": confidence,
                "indicator_count": counts[2],
            },
        )
    elif event_type == "sandbox_routing_decision":
        if (
            details.get("decision") != "sandbox_candidate"
            or details.get("mode") != "simulation_only"
            or details.get("reason") != "repeated_connection_alert"
        ):
            return None
        item.update(
            status="candidate",
            summary="Simulated sandbox routing candidate",
            mode="simulation_only",
        )
    elif event_type == "sandbox_routing_run":
        if details.get("mode") != "simulation_only":
            return None
        counts = {}
        for key in ("events_processed", "alerts_detected", "sandbox_candidates"):
            value = details.get(key)
            if type(value) is not int or value < 0:
                return None
            counts[key] = value
        item.update(
            status="completed",
            summary="Simulation-only routing run",
            mode="simulation_only",
            counts=counts,
        )
    else:
        # Unknown audit event types are deliberately not broadcast.
        return None

    return item


def publish_audit_event(source: Mapping[str, Any]) -> None:
    """Publish an allowlisted, redacted event without retaining source details."""
    global _next_id
    safe = _safe_event(source)
    if safe is None:
        return
    with _lock:
        safe["id"] = _next_id
        _next_id += 1
        _events.append(safe)


def snapshot_events(limit: int = 100) -> list[dict[str, Any]]:
    """Return copied events, newest last, with a bounded result size."""
    if type(limit) is not int or not 1 <= limit <= MAX_EVENTS:
        raise ValueError(f"limit must be between 1 and {MAX_EVENTS}")
    with _lock:
        return [dict(event) for event in list(_events)[-limit:]]


def events_after(event_id: int, limit: int = 100) -> list[dict[str, Any]]:
    """Return retained events with IDs greater than the supplied cursor."""
    if type(event_id) is not int or event_id < 0:
        raise ValueError("event_id must be a non-negative integer")
    if type(limit) is not int or not 1 <= limit <= MAX_EVENTS:
        raise ValueError(f"limit must be between 1 and {MAX_EVENTS}")
    with _lock:
        return [
            dict(event) for event in _events
            if event["id"] > event_id
        ][:limit]


def reset_events() -> None:
    """Clear the in-memory stream for isolated tests and demos."""
    global _next_id
    with _lock:
        _events.clear()
        _next_id = 1
