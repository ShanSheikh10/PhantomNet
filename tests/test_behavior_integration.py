"""Integration tests for behavioral analysis, network monitoring, and dashboard events."""

import json

import pytest

from phantomnet.core.event_stream import reset_events, snapshot_events
from phantomnet.network.monitor import process_and_route_network_events


def _network_event():
    return {
        "event_type": "connection_attempt",
        "timestamp": "2026-10-31T10:00:00+00:00",
        "source_ip": "192.0.2.10",
        "destination_ip": "198.51.100.20",
        "protocol": "TCP",
        "source_port": 49152,
        "destination_port": 22,
    }


def test_network_workflow_runs_without_behavior_analysis(tmp_path):
    result = process_and_route_network_events(
        [_network_event()],
        log_path=tmp_path / "audit.jsonl",
    )

    assert result["events_processed"] == 1
    assert result["behavior_analysis"] is None
    assert result["mode"] == "simulation_only"


def test_network_workflow_returns_separate_behavior_analysis(tmp_path):
    result = process_and_route_network_events(
        [_network_event()],
        behavior_events=[
            {"event_type": "secret_search"},
            {"event_type": "sudo_attempt"},
        ],
        log_path=tmp_path / "audit.jsonl",
    )

    analysis = result["behavior_analysis"]
    assert result["events_processed"] == 1
    assert analysis["events_analyzed"] == 2
    assert analysis["activity_categories"] == [
        "credential_discovery",
        "privilege_escalation",
    ]
    assert analysis["intent_assessment"] == "multi_stage_intrusion"
    assert analysis["execution_performed"] is False
    assert result["mode"] == "simulation_only"


def test_behavior_analysis_is_published_as_redacted_dashboard_event(tmp_path):
    reset_events()
    try:
        process_and_route_network_events(
            [_network_event()],
            behavior_events=[
                {
                    "event_type": "secret_search",
                    "command": "cat /private/credentials",
                    "secret": "must-not-be-published",
                },
            ],
            log_path=tmp_path / "audit.jsonl",
        )

        events = snapshot_events()
        behavior_events = [
            event for event in events
            if event["event_type"] == "behavioral_analysis"
        ]

        assert len(behavior_events) == 1
        event = behavior_events[0]
        assert event["summary"] == "Behavioral analysis completed"
        assert event["mode"] == "analysis_only"
        assert event["analysis"]["activity_categories"] == [
            "credential_discovery"
        ]

        serialized = json.dumps(event)
        assert "cat /private/credentials" not in serialized
        assert "must-not-be-published" not in serialized
        assert "secret_search" not in serialized
    finally:
        reset_events()


def test_malformed_behavior_events_fail_without_raw_payload_leakage(tmp_path):
    reset_events()
    audit_path = tmp_path / "audit.jsonl"
    secret = "sensitive-command-payload"

    with pytest.raises(ValueError):
        process_and_route_network_events(
            [_network_event()],
            behavior_events=[
                {
                    "event_type": "",
                    "command": secret,
                }
            ],
            log_path=audit_path,
        )

    assert not audit_path.exists()
    assert not any(
        event["event_type"] == "behavioral_analysis"
        for event in snapshot_events()
    )
    reset_events()
