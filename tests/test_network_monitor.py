"""Tests for synthetic network detection and audit integration."""

import json

import pytest

from phantomnet.network.monitor import process_network_events


def make_event(second: int) -> dict:
    return {
        "timestamp": f"2026-10-15T10:30:{second:02d}Z",
        "source_ip": "192.168.1.10",
        "destination_ip": "192.168.1.20",
        "source_port": 40000 + second,
        "destination_port": 443,
        "protocol": "TCP",
        "event_type": "connection_attempt",
    }


def read_audit_records(path):
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
    ]


def test_detected_alert_is_written_to_audit_log(tmp_path):
    log_path = tmp_path / "audit.jsonl"
    events = [make_event(second) for second in range(5)]

    alerts = process_network_events(
        events,
        threshold=5,
        window_seconds=60,
        log_path=log_path,
    )

    records = read_audit_records(log_path)
    alert_records = [
        record for record in records
        if record["event_type"] == "network_detection_alert"
    ]
    run_records = [
        record for record in records
        if record["event_type"] == "network_detection_run"
    ]

    assert len(alerts) == 1
    assert len(alert_records) == 1
    assert alert_records[0]["details"] == alerts[0]
    assert len(run_records) == 1
    assert run_records[0]["details"] == {
        "input_event_count": 5,
        "alert_count": 1,
        "threshold": 5,
        "window_seconds": 60,
    }


def test_no_alert_writes_only_run_summary(tmp_path):
    log_path = tmp_path / "audit.jsonl"

    alerts = process_network_events(
        [make_event(1), make_event(2)],
        threshold=5,
        log_path=log_path,
    )

    records = read_audit_records(log_path)

    assert alerts == []
    assert len(records) == 1
    assert records[0]["event_type"] == "network_detection_run"
    assert records[0]["details"]["input_event_count"] == 2
    assert records[0]["details"]["alert_count"] == 0


def test_empty_batch_writes_zero_count_summary(tmp_path):
    log_path = tmp_path / "audit.jsonl"

    assert process_network_events([], log_path=log_path) == []

    records = read_audit_records(log_path)
    assert len(records) == 1
    assert records[0]["details"]["input_event_count"] == 0
    assert records[0]["details"]["alert_count"] == 0


def test_malformed_batch_is_rejected_before_audit_writes(tmp_path):
    log_path = tmp_path / "audit.jsonl"
    events = [make_event(1), {"event_type": "connection_attempt"}]

    with pytest.raises(ValueError):
        process_network_events(events, log_path=log_path)

    assert not log_path.exists()


def test_accepts_generator_input(tmp_path):
    log_path = tmp_path / "audit.jsonl"
    events = (make_event(second) for second in range(3))

    alerts = process_network_events(
        events,
        threshold=3,
        log_path=log_path,
    )

    assert len(alerts) == 1
    records = read_audit_records(log_path)
    assert records[-1]["details"]["input_event_count"] == 3


def test_invalid_threshold_does_not_write_audit_records(tmp_path):
    log_path = tmp_path / "audit.jsonl"

    with pytest.raises(ValueError):
        process_network_events(
            [make_event(1)],
            threshold=1,
            log_path=log_path,
        )

    assert not log_path.exists()



def test_integrated_workflow_normalizes_detects_and_routes(tmp_path):
    from phantomnet.network.monitor import process_and_route_network_events

    log_path = tmp_path / "integrated-audit.jsonl"
    events = [make_event(second) for second in range(5)]

    result = process_and_route_network_events(
        events,
        threshold=5,
        window_seconds=60,
        log_path=log_path,
    )

    records = read_audit_records(log_path)
    event_types = [record["event_type"] for record in records]

    assert result["events_processed"] == 5
    assert len(result["alerts"]) == 1
    assert len(result["routing_decisions"]) == 1
    assert result["routing_decisions"][0]["mode"] == "simulation_only"
    assert result["mode"] == "simulation_only"
    assert event_types.count("network_detection_alert") == 1
    assert event_types.count("network_detection_run") == 1
    assert event_types.count("sandbox_routing_decision") == 1
    assert event_types.count("sandbox_routing_run") == 1
    assert all(record["event_type"] != "network_detection_alert"
               or record["timestamp"] for record in records)


def test_integrated_workflow_rejects_invalid_batch_before_audit(tmp_path):
    from phantomnet.network.monitor import process_and_route_network_events

    log_path = tmp_path / "invalid-integrated-audit.jsonl"
    events = [make_event(1), {"event_type": "connection_attempt"}]

    with pytest.raises(ValueError):
        process_and_route_network_events(events, log_path=log_path)

    assert not log_path.exists()
