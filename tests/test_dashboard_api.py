from fastapi.testclient import TestClient

from phantomnet.api.dashboard import app
from phantomnet.core.event_stream import publish_audit_event, reset_events
from phantomnet.core.telemetry import snapshot


def setup_function():
    reset_events()


def teardown_function():
    reset_events()


def test_status_reports_simulation_only_and_no_live_capture():
    response = TestClient(app).get("/api/status")
    assert response.status_code == 200
    payload = response.json()
    assert payload["service"] == "phantomnet-dashboard"
    assert payload["network_mode"] == "simulation_only"
    assert payload["live_attacker_capture"] is False


def test_telemetry_endpoint_returns_aggregate_metrics_only():
    response = TestClient(app).get("/api/telemetry")
    assert response.status_code == 200
    payload = response.json()
    assert "counters" in payload
    assert "durations" in payload
    assert "llm_generation_succeeded" in payload["counters"]


def test_events_endpoint_returns_redacted_events():
    publish_audit_event({
        "timestamp": "2026-01-01T00:00:00+00:00",
        "event_type": "llm_generation",
        "details": {
            "action": "simulate",
            "status": "succeeded",
            "prompt": "confidential prompt",
        },
    })
    response = TestClient(app).get("/api/events")
    assert response.status_code == 200
    events = response.json()["events"]
    assert len(events) == 1
    assert events[0]["summary"] == "LLM generation outcome"
    assert "prompt" not in events[0]


def test_events_endpoint_rejects_out_of_range_limit():
    response = TestClient(app).get("/api/events?limit=501")
    assert response.status_code == 422


def test_websocket_streams_redacted_events():
    publish_audit_event({
        "timestamp": "2026-01-01T00:00:00+00:00",
        "event_type": "sql_honeypot",
        "details": {
            "operation": "select",
            "status": "succeeded",
            "query": "SELECT confidential_column FROM employees",
        },
    })
    with TestClient(app).websocket_connect("/ws/events") as websocket:
        event = websocket.receive_json()
        assert event["event_type"] == "sql_honeypot"
        assert event["summary"] == "Synthetic SQL honeypot operation"
        assert "query" not in event
        assert "confidential_column" not in str(event)

def make_disabled_lab_config(tmp_path):
    config_path = tmp_path / "lab.toml"
    config_path.write_text(
        '[lab]\nenabled = false\nname = "dashboard-test"\n'
        '[policy]\nallowed_actions = ["observe", "simulate", "log"]\n'
        'require_configured_target = true\n'
        '[audit]\nenabled = true\nlog_path = "audit.jsonl"\n',
        encoding="utf-8",
    )
    return config_path


def test_safety_denial_demo_records_audited_denial(tmp_path, monkeypatch):
    import json
    import phantomnet.api.dashboard as dashboard
    import phantomnet.core.guard as guard

    config_path = make_disabled_lab_config(tmp_path)
    monkeypatch.setattr(dashboard, "DEFAULT_CONFIG", config_path)
    monkeypatch.setattr(guard, "PROJECT_ROOT", tmp_path)

    response = TestClient(
        app,
        client=("127.0.0.1", 50000),
    ).post("/api/demo/safety-denial")

    assert response.status_code == 200
    assert response.json() == {"recorded": True, "decision": "denied"}

    records = [
        json.loads(line)
        for line in (tmp_path / "audit.jsonl").read_text().splitlines()
    ]
    assert len(records) == 1
    assert records[0]["event_type"] == "safety_decision"
    assert records[0]["details"]["allowed"] is False


def test_safety_denial_demo_reports_audit_failure(tmp_path, monkeypatch):
    import phantomnet.api.dashboard as dashboard
    import phantomnet.core.guard as guard

    config_path = make_disabled_lab_config(tmp_path)
    monkeypatch.setattr(dashboard, "DEFAULT_CONFIG", config_path)
    monkeypatch.setattr(guard, "PROJECT_ROOT", tmp_path)

    def fail_audit(*args, **kwargs):
        raise OSError("Simulated audit failure")

    monkeypatch.setattr(guard, "write_audit_event", fail_audit)

    response = TestClient(
        app,
        client=("127.0.0.1", 50001),
    ).post("/api/demo/safety-denial")

    assert response.status_code == 500
    assert response.json()["detail"] == "Safety decision could not be recorded"
