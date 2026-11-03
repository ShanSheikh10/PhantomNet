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




def test_behavioral_analysis_demo_returns_aggregate_result(tmp_path, monkeypatch):
    import phantomnet.api.dashboard as dashboard

    config_path = make_disabled_lab_config(tmp_path)
    monkeypatch.setattr(dashboard, "DEFAULT_CONFIG", config_path)

    captured = {}

    def fake_workflow(events, *, behavior_events):
        captured["network_events"] = events
        captured["behavior_events"] = behavior_events
        return {
            "events_processed": 1,
            "alerts": [],
            "routing_decisions": [],
            "behavior_analysis": {
                "events_analyzed": 5,
                "matched_events": 5,
                "activity_categories": [
                    "credential_discovery",
                    "data_access",
                    "privilege_escalation",
                    "reconnaissance",
                ],
                "skill_estimate": "advanced",
                "intent_assessment": "multi_stage_intrusion",
                "confidence": "high",
                "indicators": [
                    "secret_search",
                    "RAW_COMMAND_SENTINEL_7f31",
                    "SECRET_VALUE_SENTINEL_9a42",
                    "192.0.2.10",
                    "198.51.100.20",
                ],
                "evidence": [{
                    "event_type": "secret_search",
                    "command": "RAW_COMMAND_SENTINEL_7f31",
                    "secret": "SECRET_VALUE_SENTINEL_9a42",
                    "source_ip": "192.0.2.10",
                    "destination_ip": "198.51.100.20",
                }],
                "execution_performed": False,
            },
            "mode": "simulation_only",
        }

    monkeypatch.setattr(
        dashboard,
        "process_and_route_network_events",
        fake_workflow,
    )

    response = TestClient(
        app,
        client=("127.0.0.1", 50000),
    ).post("/api/demo/behavioral-analysis")

    assert response.status_code == 200
    payload = response.json()
    assert payload["recorded"] is True
    assert payload["source"] == "synthetic_demo"
    assert payload["events_analyzed"] == 5
    assert payload["matched_events"] == 5
    assert payload["skill_estimate"] == "advanced"
    assert payload["intent_assessment"] == "multi_stage_intrusion"
    assert payload["confidence"] == "high"
    assert payload["execution_performed"] is False
    assert payload["mode"] == "simulation_only"
    assert "indicators" not in payload
    assert "evidence" not in payload

    for sensitive_marker in (
        "RAW_COMMAND_SENTINEL_7f31",
        "SECRET_VALUE_SENTINEL_9a42",
        "192.0.2.10",
        "198.51.100.20",
    ):
        assert sensitive_marker not in response.text

    assert len(captured["network_events"]) == 1
    assert len(captured["behavior_events"]) == 5


def test_behavioral_analysis_demo_rejects_non_loopback_client(monkeypatch):
    import phantomnet.api.dashboard as dashboard

    monkeypatch.setattr(
        dashboard,
        "process_and_route_network_events",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("Workflow must not run for remote clients")
        ),
    )

    response = TestClient(
        app,
        client=("192.0.2.50", 50000),
    ).post("/api/demo/behavioral-analysis")

    assert response.status_code == 403
    assert response.json()["detail"] == "Localhost only"


def test_behavioral_analysis_demo_rejects_enabled_lab(monkeypatch):
    import phantomnet.api.dashboard as dashboard

    monkeypatch.setattr(
        dashboard,
        "load_lab_config",
        lambda path: {"lab": {"enabled": True}},
    )
    monkeypatch.setattr(
        dashboard,
        "process_and_route_network_events",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("Workflow must not run when lab mode is enabled")
        ),
    )

    response = TestClient(
        app,
        client=("127.0.0.1", 50000),
    ).post("/api/demo/behavioral-analysis")

    assert response.status_code == 409
    assert "lab mode is disabled" in response.json()["detail"]


def test_behavioral_analysis_demo_reports_audit_failure(monkeypatch):
    import phantomnet.api.dashboard as dashboard

    monkeypatch.setattr(
        dashboard,
        "load_lab_config",
        lambda path: {"lab": {"enabled": False}},
    )

    def fail_workflow(*args, **kwargs):
        raise OSError("Simulated audit failure")

    monkeypatch.setattr(
        dashboard,
        "process_and_route_network_events",
        fail_workflow,
    )

    response = TestClient(
        app,
        client=("127.0.0.1", 50000),
    ).post("/api/demo/behavioral-analysis")

    assert response.status_code == 500
    assert response.json()["detail"] == (
        "Behavioral-analysis demo could not be recorded"
    )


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
