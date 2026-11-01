"""Audit integration for synthetic network-event detection."""

from pathlib import Path
from typing import Any, Iterable, Mapping

from phantomnet.core.audit import write_audit_event
from phantomnet.analysis.behavior import analyze_behavior, normalize_behavior_events
from phantomnet.network.detector import detect_repeated_connections
from phantomnet.network.event_normalizer import normalize_network_event
from phantomnet.network.routing import simulate_sandbox_routing



def process_and_route_network_events(
    events: Iterable[Mapping[str, Any]],
    *,
    threshold: int = 5,
    window_seconds: int = 60,
    log_path: str | Path = "data/logs/audit.jsonl",
    behavior_events: Iterable[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Normalize synthetic events, audit detection, and simulate routing.

    The complete batch is validated before any audit writes occur.
    Routing produces simulation-only candidates and never redirects traffic.
    """
    normalized_events = [normalize_network_event(event) for event in events]

    normalized_behavior_events = None
    if behavior_events is not None:
        normalized_behavior_events = normalize_behavior_events(behavior_events)

    alerts = process_network_events(
        normalized_events,
        threshold=threshold,
        window_seconds=window_seconds,
        log_path=log_path,
    )
    routing_decisions = simulate_sandbox_routing(
        normalized_events,
        threshold=threshold,
        window_seconds=window_seconds,
        log_path=log_path,
    )

    behavior_result = None
    if normalized_behavior_events is not None:
        behavior_result = analyze_behavior(
            normalized_behavior_events,
            log_path=log_path,
        )

    return {
        "events_processed": len(normalized_events),
        "alerts": alerts,
        "routing_decisions": routing_decisions,
        "behavior_analysis": behavior_result,
        "mode": "simulation_only",
    }


def process_network_events(
    events: Iterable[Mapping[str, Any]],
    *,
    threshold: int = 5,
    window_seconds: int = 60,
    log_path: str | Path = "data/logs/audit.jsonl",
) -> list[dict[str, Any]]:
    """Detect repeated connections and record results in the audit log.

    Processes caller-supplied events only. It performs no network access.
    All events are validated by the detector before any audit records are
    written. Returns the generated alerts.
    """
    event_batch = list(events)

    alerts = detect_repeated_connections(
        event_batch,
        threshold=threshold,
        window_seconds=window_seconds,
    )

    for alert in alerts:
        write_audit_event(
            "network_detection_alert",
            alert,
            log_path=log_path,
        )

    write_audit_event(
        "network_detection_run",
        {
            "input_event_count": len(event_batch),
            "alert_count": len(alerts),
            "threshold": threshold,
            "window_seconds": window_seconds,
        },
        log_path=log_path,
    )

    return alerts
