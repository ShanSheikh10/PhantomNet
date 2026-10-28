import json

import pytest

from phantomnet.core.audit import write_audit_event
from phantomnet.core.event_stream import (
    MAX_EVENTS,
    events_after,
    publish_audit_event,
    reset_events,
    snapshot_events,
)


@pytest.fixture(autouse=True)
def clear_events():
    reset_events()
    yield
    reset_events()


def test_audit_publication_exposes_only_allowlisted_fields(tmp_path):
    secret = "sensitive-query-literal"
    write_audit_event(
        "sql_honeypot",
        {"operation": "select", "status": "succeeded", "query": secret},
        tmp_path / "audit.jsonl",
    )

    events = snapshot_events()
    assert len(events) == 1
    serialized = json.dumps(events[0])
    assert secret not in serialized
    assert "query" not in events[0]
    assert events[0]["summary"] == "Synthetic SQL honeypot operation"


def test_unknown_event_types_are_not_published():
    publish_audit_event({
        "timestamp": "2026-01-01T00:00:00+00:00",
        "event_type": "arbitrary_event",
        "details": {"secret": "do not expose"},
    })
    assert snapshot_events() == []


def test_safety_event_is_redacted_and_validated():
    publish_audit_event({
        "timestamp": "2026-01-01T00:00:00+00:00",
        "event_type": "safety_decision",
        "details": {
            "action": "simulate",
            "allowed": False,
            "reason": "private detail must not be exposed",
        },
    })
    event = snapshot_events()[0]
    assert event["status"] == "denied"
    assert event["action"] == "simulate"
    assert "reason" not in event


def test_simulated_routing_event_does_not_expose_alert_payload():
    publish_audit_event({
        "timestamp": "2026-01-01T00:00:00+00:00",
        "event_type": "sandbox_routing_decision",
        "details": {
            "decision": "sandbox_candidate",
            "reason": "repeated_connection_alert",
            "mode": "simulation_only",
            "alert": {"source_ip": "192.0.2.10"},
        },
    })
    event = snapshot_events()[0]
    assert event["mode"] == "simulation_only"
    assert "alert" not in event
    assert "192.0.2.10" not in json.dumps(event)


def test_event_buffer_is_bounded_and_cursor_is_supported():
    for index in range(MAX_EVENTS + 10):
        publish_audit_event({
            "timestamp": "2026-01-01T00:00:00+00:00",
            "event_type": "llm_generation",
            "details": {"action": "simulate", "status": "succeeded"},
        })

    events = snapshot_events(MAX_EVENTS)
    assert len(events) == MAX_EVENTS
    assert events[0]["id"] == 11
    assert len(events_after(510)) == 0
    assert [event["id"] for event in events_after(509)] == [510]


@pytest.mark.parametrize("limit", [0, -1, MAX_EVENTS + 1, True])
def test_invalid_snapshot_limit_is_rejected(limit):
    with pytest.raises(ValueError):
        snapshot_events(limit)
