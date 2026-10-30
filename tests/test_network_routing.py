from pathlib import Path

import pytest

import phantomnet.network.routing as routing


def sample_events():
    return [
        {
            "timestamp": "2026-10-26T10:00:00+00:00",
            "source_ip": "192.0.2.10",
            "destination_ip": "198.51.100.20",
            "protocol": "TCP",
            "event_type": "connection_attempt",
            "source_port": 41000,
            "destination_port": 5432,
        },
        {
            "timestamp": "2026-10-26T10:00:05+00:00",
            "source_ip": "192.0.2.10",
            "destination_ip": "198.51.100.20",
            "protocol": "TCP",
            "event_type": "connection_attempt",
            "source_port": 41001,
            "destination_port": 5432,
        },
    ]


def test_repeated_connection_produces_audited_simulation_candidate(monkeypatch, tmp_path):
    audit_events = []
    monkeypatch.setattr(
        routing,
        "write_audit_event",
        lambda event_type, payload, log_path: audit_events.append(
            (event_type, payload, log_path)
        ),
    )

    decisions = routing.simulate_sandbox_routing(
        sample_events(),
        threshold=2,
        window_seconds=60,
        log_path=tmp_path / "audit.jsonl",
    )

    assert len(decisions) == 1
    assert decisions[0]["decision"] == "sandbox_candidate"
    assert decisions[0]["reason"] == "repeated_connection_alert"
    assert decisions[0]["mode"] == "simulation_only"
    assert [event[0] for event in audit_events] == [
        "sandbox_routing_decision",
        "sandbox_routing_run",
    ]
    assert audit_events[-1][1]["sandbox_candidates"] == 1
    assert audit_events[-1][1]["events_processed"] == 2


def test_no_alerts_produces_no_candidates(monkeypatch):
    audit_events = []
    monkeypatch.setattr(
        routing,
        "write_audit_event",
        lambda event_type, payload, log_path: audit_events.append(
            (event_type, payload)
        ),
    )

    decisions = routing.simulate_sandbox_routing([])

    assert decisions == []
    assert [event[0] for event in audit_events] == ["sandbox_routing_run"]
    assert audit_events[0][1]["sandbox_candidates"] == 0


def test_audit_failure_prevents_successful_return(monkeypatch):
    def fail_audit(*args, **kwargs):
        raise OSError("simulated audit failure")

    monkeypatch.setattr(routing, "write_audit_event", fail_audit)

    with pytest.raises(OSError, match="simulated audit failure"):
        routing.simulate_sandbox_routing(
            sample_events(),
            threshold=2,
            window_seconds=60,
        )


def test_routing_records_run_candidate_and_duration_telemetry(monkeypatch):
    increments = []
    durations = []

    monkeypatch.setattr(routing, "write_audit_event", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        routing,
        "try_increment",
        lambda metric, amount=1: increments.append((metric, amount)),
    )
    monkeypatch.setattr(
        routing,
        "try_observe_duration",
        lambda metric, seconds: durations.append((metric, seconds)),
    )

    decisions = routing.simulate_sandbox_routing(
        sample_events(),
        threshold=2,
        window_seconds=60,
    )

    assert len(decisions) == 1
    assert ("network_routing_runs", 1) in increments
    assert ("network_routing_candidates", 1) in increments
    assert len(durations) == 1
    assert durations[0][0] == "network_routing_duration_seconds"
    assert durations[0][1] >= 0
