"""Regression tests for the short-lived SQL row cache."""

import pytest

import phantomnet.deception.sql_honeypot as sql_module
from phantomnet.deception.sql_honeypot import SQLHoneypot, SQLGenerationError


def make_honeypot(tmp_path):
    config = tmp_path / "lab.toml"
    config.write_text(
        "[lab]\nenabled = true\nname = \"cache-test\"\n"
        "[policy]\nallowed_actions = [\"observe\", \"simulate\", \"log\"]\n"
        "require_configured_target = true\n"
        "[audit]\nenabled = true\nlog_path = \"audit.jsonl\"\n"
    )
    return SQLHoneypot(
        config_path=config,
        log_path=tmp_path / "audit.jsonl",
        dynamic_rows=True,
    )


def generated_rows():
    return [{
        "id": 901,
        "hostname": "cache-decoy-01",
        "environment": "lab",
        "status": "monitored",
    }]


def test_cache_hit_avoids_regeneration_and_is_audited(tmp_path, monkeypatch):
    service = make_honeypot(tmp_path)
    calls = []
    events = []
    original_writer = sql_module.write_audit_event

    def generate(table_name, *, target_is_configured, audit_path):
        calls.append(table_name)
        return generated_rows()

    def recording_writer(event_type, details, log_path):
        events.append(event_type)
        return original_writer(event_type, details, log_path)

    monkeypatch.setattr(service, "_generate_rows_uncached", generate)
    monkeypatch.setattr(sql_module, "write_audit_event", recording_writer)

    query = "SELECT hostname FROM systems"
    first = service.execute(query, target_is_configured=True)
    second = service.execute(query, target_is_configured=True)

    assert first == second
    assert calls == ["systems"]
    assert "sql_generation_cache" in events


def test_expired_cache_regenerates_rows(tmp_path, monkeypatch):
    service = make_honeypot(tmp_path)
    clock = [100.0]
    calls = []

    monkeypatch.setattr(
        sql_module.time, "monotonic", lambda: clock[0]
    )

    def generate(table_name, *, target_is_configured, audit_path):
        calls.append(table_name)
        return generated_rows()

    monkeypatch.setattr(service, "_generate_rows_uncached", generate)

    query = "SELECT hostname FROM systems"
    service.execute(query, target_is_configured=True)
    clock[0] += sql_module.GENERATED_ROWS_CACHE_TTL_SECONDS + 0.01
    service.execute(query, target_is_configured=True)

    assert calls == ["systems", "systems"]


def test_cache_audit_failure_withholds_result(tmp_path, monkeypatch):
    service = make_honeypot(tmp_path)

    monkeypatch.setattr(
        service, "_generate_rows_uncached",
        lambda table_name, *, target_is_configured, audit_path: generated_rows(),
    )
    query = "SELECT hostname FROM systems"
    service.execute(query, target_is_configured=True)

    original_writer = sql_module.write_audit_event

    def failing_writer(event_type, details, log_path):
        if event_type == "sql_generation_cache":
            raise OSError("simulated cache audit failure")
        return original_writer(event_type, details, log_path)

    monkeypatch.setattr(sql_module, "write_audit_event", failing_writer)

    with pytest.raises(SQLGenerationError, match="result withheld"):
        service.execute(query, target_is_configured=True)
