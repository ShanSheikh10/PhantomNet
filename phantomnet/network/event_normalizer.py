"""Validate and normalize synthetic network events without live capture."""

from datetime import datetime, timezone
from ipaddress import ip_address
from typing import Any, Mapping


REQUIRED_FIELDS = {
    "timestamp",
    "source_ip",
    "destination_ip",
    "protocol",
    "event_type",
}
OPTIONAL_FIELDS = {"source_port", "destination_port"}
ALLOWED_PROTOCOLS = {"TCP", "UDP", "ICMP", "ICMPV6"}
MAX_EVENT_TYPE_LENGTH = 100


def normalize_network_event(event: Mapping[str, Any]) -> dict[str, Any]:
    """Validate an event and return a canonical representation.

    Input must be a mapping containing the required fields and, for TCP/UDP,
    valid source and destination ports. Timestamps must include a timezone.
    This function performs no network access and writes no audit events.
    """
    if not isinstance(event, Mapping):
        raise ValueError("event must be a mapping")

    keys = set(event)
    missing = REQUIRED_FIELDS - keys
    unknown = keys - REQUIRED_FIELDS - OPTIONAL_FIELDS

    if missing:
        raise ValueError(f"missing required fields: {sorted(missing)}")
    if unknown:
        raise ValueError(f"unexpected fields: {sorted(unknown)}")

    timestamp = event["timestamp"]
    if not isinstance(timestamp, str):
        raise ValueError("timestamp must be an ISO 8601 string")

    try:
        parsed_timestamp = datetime.fromisoformat(
            timestamp.strip().replace("Z", "+00:00")
        )
    except (ValueError, OverflowError) as exc:
        raise ValueError("timestamp must be a valid ISO 8601 value") from exc

    if parsed_timestamp.tzinfo is None or parsed_timestamp.utcoffset() is None:
        raise ValueError("timestamp must include a timezone")

    normalized_timestamp = (
        parsed_timestamp.astimezone(timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )

    normalized_ips = {}
    for field in ("source_ip", "destination_ip"):
        value = event[field]
        if not isinstance(value, str):
            raise ValueError(f"{field} must be a string")
        try:
            normalized_ips[field] = str(ip_address(value))
        except ValueError as exc:
            raise ValueError(f"{field} must be a valid IP address") from exc

    protocol = event["protocol"]
    if not isinstance(protocol, str):
        raise ValueError("protocol must be a string")
    protocol = protocol.upper()
    if protocol not in ALLOWED_PROTOCOLS:
        raise ValueError("unsupported protocol")

    event_type = event["event_type"]
    if (
        not isinstance(event_type, str)
        or not event_type.strip()
        or len(event_type) > MAX_EVENT_TYPE_LENGTH
    ):
        raise ValueError("event_type must be a non-empty string of at most 100 characters")

    ports = {}
    port_fields = ("source_port", "destination_port")

    if protocol in {"TCP", "UDP"}:
        missing_ports = [field for field in port_fields if field not in event]
        if missing_ports:
            raise ValueError(f"missing required fields: {sorted(missing_ports)}")

    for field in port_fields:
        value = event.get(field)

        if protocol in {"TCP", "UDP"}:
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{field} must be an integer for {protocol}")
            if not 0 <= value <= 65535:
                raise ValueError(f"{field} must be between 0 and 65535")
            ports[field] = value
        else:
            if value is not None:
                raise ValueError(f"{field} is not applicable to {protocol}")
            ports[field] = None

    return {
        "timestamp": normalized_timestamp,
        "source_ip": normalized_ips["source_ip"],
        "destination_ip": normalized_ips["destination_ip"],
        "source_port": ports["source_port"],
        "destination_port": ports["destination_port"],
        "protocol": protocol,
        "event_type": event_type.strip(),
    }
