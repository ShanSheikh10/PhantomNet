"""Audit integration for synthetic network-event detection."""

from pathlib import Path
from typing import Any, Iterable, Mapping

from phantomnet.core.audit import write_audit_event
from phantomnet.network.detector import detect_repeated_connections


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
