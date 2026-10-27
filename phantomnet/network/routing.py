"""Simulation-only routing decisions for synthetic network events.

This module never opens sockets, changes firewall rules, or redirects traffic.
It converts validated repeated-connection alerts into auditable candidates.
"""

from pathlib import Path
from typing import Any, Iterable, Mapping

from phantomnet.core.audit import write_audit_event
import time

from phantomnet.core.telemetry import try_increment, try_observe_duration
from phantomnet.network.detector import detect_repeated_connections


def simulate_sandbox_routing(
    events: Iterable[Mapping[str, Any]],
    *,
    threshold: int = 5,
    window_seconds: int = 60,
    log_path: str | Path = "logs/audit.jsonl",
) -> list[dict[str, Any]]:
    """Return sandbox candidates for detected repeated connections only.

    Events are validated by the existing detector before any routing decision
    is created. A candidate is a simulation result, not a traffic redirect.
    Audit errors propagate to the caller; decisions are never returned as
    successful when their audit writes fail.
    """
    routing_started = time.monotonic()
    event_batch = list(events)
    alerts = detect_repeated_connections(
        event_batch,
        threshold=threshold,
        window_seconds=window_seconds,
    )

    decisions = [
        {
            "decision": "sandbox_candidate",
            "reason": "repeated_connection_alert",
            "mode": "simulation_only",
            "alert": alert,
        }
        for alert in alerts
    ]

    for decision in decisions:
        write_audit_event(
            "sandbox_routing_decision",
            {
                "decision": decision["decision"],
                "reason": decision["reason"],
                "mode": decision["mode"],
                "alert": decision["alert"],
            },
            log_path,
        )

    write_audit_event(
        "sandbox_routing_run",
        {
            "mode": "simulation_only",
            "events_processed": len(event_batch),
            "alerts_detected": len(alerts),
            "sandbox_candidates": len(decisions),
        },
        log_path,
    )
    try_increment("network_routing_runs")
    try_increment("network_routing_candidates", len(decisions))
    try_observe_duration(
        "network_routing_duration_seconds",
        time.monotonic() - routing_started,
    )
    return decisions
