"""Deterministic detection rules for normalized network events."""

from collections import defaultdict
from datetime import datetime
from typing import Any, Iterable, Mapping

from phantomnet.network.event_normalizer import normalize_network_event


def detect_repeated_connections(
    events: Iterable[Mapping[str, Any]],
    *,
    threshold: int = 5,
    window_seconds: int = 60,
) -> list[dict[str, Any]]:
    """Detect repeated connection attempts in a rolling time window.

    Only events with event_type="connection_attempt" are considered.
    Events are grouped by source IP, destination IP, destination port,
    and protocol. One alert at most is emitted per group, for its first
    qualifying window.

    The function consumes supplied event data only; it performs no
    network access and writes no files.
    """
    if isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < 2:
        raise ValueError("threshold must be an integer greater than or equal to 2")

    if (
        isinstance(window_seconds, bool)
        or not isinstance(window_seconds, int)
        or window_seconds <= 0
    ):
        raise ValueError("window_seconds must be a positive integer")

    groups: dict[tuple[str, str, int, str], list[dict[str, Any]]] = defaultdict(list)

    for event in events:
        normalized = normalize_network_event(event)

        if normalized["event_type"] != "connection_attempt":
            continue

        if normalized["protocol"] not in {"TCP", "UDP"}:
            continue

        key = (
            normalized["source_ip"],
            normalized["destination_ip"],
            normalized["destination_port"],
            normalized["protocol"],
        )
        groups[key].append(normalized)

    alerts = []

    for (source_ip, destination_ip, destination_port, protocol), group in sorted(groups.items()):
        ordered = sorted(group, key=lambda item: item["timestamp"])
        timestamps = [
            datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00"))
            for item in ordered
        ]

        left = 0
        for right, current_time in enumerate(timestamps):
            while (current_time - timestamps[left]).total_seconds() > window_seconds:
                left += 1

            count = right - left + 1
            if count >= threshold:
                alerts.append(
                    {
                        "rule": "repeated_connection_attempts",
                        "severity": "medium",
                        "source_ip": source_ip,
                        "destination_ip": destination_ip,
                        "destination_port": destination_port,
                        "protocol": protocol,
                        "attempt_count": count,
                        "window_seconds": window_seconds,
                        "first_seen": ordered[left]["timestamp"],
                        "last_seen": ordered[right]["timestamp"],
                    }
                )
                break

    return alerts
