import json
from pathlib import Path

import pytest

from phantomnet.deception.sql_honeypot import (
    InvalidSQLQueryError,
    SQLGenerationError,
    SQLHoneypot,
)


def make_honeypot(tmp_path, *, dynamic_rows=True):
    config = tmp_path / "lab.toml"
    audit = tmp_path / "audit.jsonl"
    config.write_text(
        '[lab]\nenabled = true\nname = "phantomnet-dynamic-sql-test"\n\n'
        '[policy]\nallowed_actions = ["observe", "simulate", "log"]\n'
        'require_configured_target = true\n\n'
        '[audit]\nenabled = true\n'
        f'log_path = "{audit}"\n',
        encoding="utf-8",
    )
    return SQLHoneypot(
        config_path=config,
        log_path=audit,
        dynamic_rows=dynamic_rows,
    ), audit


def read_events(path):
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
    ]


def test_dynamic_sql_returns_validated_generated_rows(tmp_path, monkeypatch):
    service, audit = make_honeypot(tmp_path)
    generated_rows = {
        "rows": [
            {
                "id": 301,
                "hostname": "decoy-app-01",
                "environment": "staging",
                "status": "healthy",
            },
            {
                "id": 302,
                "hostname": "decoy-cache-01",
                "environment": "lab",
                "status": "monitored",
            },
        ]
    }
    prompts = []

    def fake_generation(prompt, **kwargs):
        prompts.append(prompt)
        assert kwargs["action"] == "simulate"
        return json.dumps(generated_rows)

    monkeypatch.setattr(
        "phantomnet.deception.sql_honeypot.generate_deception_response",
        fake_generation,
    )

    result = service.execute(
        "SELECT hostname FROM systems",
        target_is_configured=True,
    )

    assert result["rows"] == [
        {"hostname": "decoy-app-01"},
        {"hostname": "decoy-cache-01"},
    ]
    assert result["row_count"] == 2
    assert prompts and "hostname" in prompts[0]
    assert "SELECT hostname FROM systems" not in prompts[0]
    assert read_events(audit)[-1]["details"]["status"] == "succeeded"


@pytest.mark.parametrize(
    "payload",
    [
        '{"unexpected": []}',
        '{"rows": [{"id": 1, "hostname": "x", "environment": "lab"}]}',
        '{"rows": [{"id": true, "hostname": "x", "environment": "lab", "status": "ok"}]}',
        '{"rows": [{"id": 1, "hostname": "", "environment": "lab", "status": "ok"}]}',
        '{"rows": [{"id": 1, "hostname": "x", "environment": "lab", "status": "ok"},'
        '{"id": 1, "hostname": "y", "environment": "lab", "status": "ok"}]}',
        'not JSON',
    ],
)
def test_dynamic_sql_rejects_invalid_generated_rows(tmp_path, monkeypatch, payload):
    service, audit = make_honeypot(tmp_path)
    monkeypatch.setattr(
        "phantomnet.deception.sql_honeypot.generate_deception_response",
        lambda *args, **kwargs: payload,
    )

    with pytest.raises(SQLGenerationError):
        service.execute(
            "SELECT hostname FROM systems",
            target_is_configured=True,
        )

    assert any(
        event["details"].get("status") == "failed"
        for event in read_events(audit)
        if event["event_type"] == "sql_honeypot"
    )


def test_dynamic_sql_rejects_query_before_calling_model(tmp_path, monkeypatch):
    service, _ = make_honeypot(tmp_path)
    calls = []
    monkeypatch.setattr(
        "phantomnet.deception.sql_honeypot.generate_deception_response",
        lambda *args, **kwargs: calls.append(args),
    )

    with pytest.raises(InvalidSQLQueryError):
        service.execute("DROP TABLE systems", target_is_configured=True)

    assert calls == []


def test_dynamic_sql_fails_closed_when_provider_fails(tmp_path, monkeypatch):
    service, audit = make_honeypot(tmp_path)

    def fail_generation(*args, **kwargs):
        raise RuntimeError("simulated provider failure")

    monkeypatch.setattr(
        "phantomnet.deception.sql_honeypot.generate_deception_response",
        fail_generation,
    )

    with pytest.raises(SQLGenerationError, match="result withheld"):
        service.execute(
            "SELECT hostname FROM systems",
            target_is_configured=True,
        )

    assert any(
        event["details"].get("status") == "failed"
        for event in read_events(audit)
        if event["event_type"] == "sql_honeypot"
    )


def test_dynamic_sql_can_be_disabled(tmp_path, monkeypatch):
    service, _ = make_honeypot(tmp_path, dynamic_rows=False)
    monkeypatch.setattr(
        "phantomnet.deception.sql_honeypot.generate_deception_response",
        lambda *args, **kwargs: pytest.fail("LLM must not be called"),
    )

    result = service.execute(
        "SELECT hostname FROM systems",
        target_is_configured=True,
    )

    assert result["rows"][0]["hostname"] == "decoy-web-01"
