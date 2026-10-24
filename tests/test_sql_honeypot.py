"""Safety and behavior tests for the synthetic SQL honeypot."""

import json

import pytest

from phantomnet.context.retention import ContextRetentionStore

from phantomnet.deception.tool_router import route_filesystem_request

from phantomnet.deception.sql_honeypot import (
    InvalidSQLQueryError,
    SQLAuditError,
    SQLHoneypot,
)


def make_config(path, *, enabled=True):
    path.write_text(
        f"""[lab]
enabled = {str(enabled).lower()}
name = "phantomnet-sql-test"

[policy]
allowed_actions = ["observe", "simulate", "log"]
require_configured_target = true

[audit]
enabled = true
log_path = "audit.jsonl"
""",
        encoding="utf-8",
    )
    return path


def read_events(path):
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
    ]


@pytest.fixture
def honeypot(tmp_path):
    config = make_config(tmp_path / "lab.toml")
    audit = tmp_path / "audit.jsonl"
    return SQLHoneypot(config_path=config, log_path=audit), audit


def test_select_returns_only_synthetic_rows(honeypot):
    service, audit = honeypot

    result = service.execute(
        "SELECT id, name FROM employees",
        target_is_configured=True,
    )

    assert result["table"] == "employees"
    assert result["columns"] == ["id", "name"]
    assert result["row_count"] == 3
    assert result["rows"][0] == {"id": 101, "name": "Morgan Chen"}
    assert read_events(audit)[-1]["details"]["status"] == "succeeded"


def test_limit_zero_returns_no_rows(honeypot):
    service, _ = honeypot

    result = service.execute(
        "SELECT * FROM employees LIMIT 0",
        target_is_configured=True,
    )

    assert result["rows"] == []
    assert result["row_count"] == 0


def test_where_and_limit_are_applied(honeypot):
    service, _ = honeypot

    result = service.execute(
        "SELECT hostname, status FROM systems WHERE environment = 'staging' LIMIT 1",
        target_is_configured=True,
    )

    assert result["row_count"] == 1
    assert result["rows"] == [
        {"hostname": "decoy-web-01", "status": "healthy"}
    ]


@pytest.mark.parametrize("query", [
    "",
    "SELECT * FROM employees; SELECT * FROM systems",
    "SELECT * FROM employees -- comment",
    "SELECT * FROM employees /* comment */",
    "DELETE FROM employees",
    "DROP TABLE employees",
    "UPDATE employees SET role = 'admin'",
    "SELECT * FROM missing_table",
    "SELECT secret FROM employees",
    "SELECT * FROM employees WHERE unknown = 'x'",
    "SELECT * FROM employees WHERE id = 101 OR 1=1",
    "SELECT * FROM employees UNION SELECT * FROM systems",
    "SELECT * FROM employees; DROP TABLE employees",
    "SELECT * FROM employees WHERE name = 'Morgan Chen' OR '1'='1'",
])
def test_rejects_unsupported_or_unsafe_sql(honeypot, query):
    service, audit = honeypot

    with pytest.raises(InvalidSQLQueryError):
        service.execute(query, target_is_configured=True)

    event = read_events(audit)[-1]
    assert event["event_type"] == "sql_honeypot"
    assert event["details"]["status"] == "rejected"


def test_disabled_lab_blocks_sql_access(tmp_path):
    config = make_config(tmp_path / "lab.toml", enabled=False)
    audit = tmp_path / "audit.jsonl"
    service = SQLHoneypot(config_path=config, log_path=audit)

    assert service.execute(
        "SELECT * FROM employees",
        target_is_configured=True,
    ) is None

    assert not audit.exists() or not any(
        event["event_type"] == "sql_honeypot"
        for event in read_events(audit)
    )


def test_unconfigured_target_is_denied(honeypot):
    service, _ = honeypot

    assert service.execute(
        "SELECT * FROM employees",
        target_is_configured=False,
    ) is None


def test_audit_failure_withholds_successful_result(honeypot, monkeypatch):
    service, _ = honeypot

    def fail_audit(*args, **kwargs):
        raise OSError("simulated audit failure")

    monkeypatch.setattr(
        "phantomnet.deception.sql_honeypot.write_audit_event",
        fail_audit,
    )

    with pytest.raises(SQLAuditError, match="result withheld"):
        service.execute(
            "SELECT * FROM employees",
            target_is_configured=True,
        )


def test_audit_failure_on_rejection_fails_closed(honeypot, monkeypatch):
    service, _ = honeypot

    def fail_audit(*args, **kwargs):
        raise OSError("simulated audit failure")

    monkeypatch.setattr(
        "phantomnet.deception.sql_honeypot.write_audit_event",
        fail_audit,
    )

    with pytest.raises(SQLAuditError, match="result withheld"):
        service.execute(
            "DELETE FROM employees",
            target_is_configured=True,
        )



def test_sql_result_is_retained_in_session_context(honeypot):
    service, _ = honeypot
    store = ContextRetentionStore()

    result = service.execute(
        "SELECT hostname FROM systems",
        target_is_configured=True,
        session_id="sql-session-a",
        context_store=store,
    )

    history = store.retrieve("sql-session-a", "synthetic hostname systems")
    assert result["row_count"] > 0
    assert history
    assert '"operation": "sql_select"' in history[0]["content"]
    assert "decoy-web-01" in history[0]["content"]


def test_sql_context_is_isolated_between_sessions(honeypot):
    service, _ = honeypot
    store = ContextRetentionStore()

    service.execute(
        "SELECT hostname FROM systems WHERE id = 201",
        target_is_configured=True,
        session_id="sql-session-a",
        context_store=store,
    )
    service.execute(
        "SELECT hostname FROM systems WHERE id = 202",
        target_is_configured=True,
        session_id="sql-session-b",
        context_store=store,
    )

    history_a = store.retrieve("sql-session-a", "hostname systems")
    history_b = store.retrieve("sql-session-b", "hostname systems")

    assert history_a and "decoy-web-01" in history_a[0]["content"]
    assert all("decoy-db-01" not in item["content"] for item in history_a)
    assert history_b and "decoy-db-01" in history_b[0]["content"]


def test_sql_context_arguments_must_be_supplied_together(honeypot):
    service, _ = honeypot
    with pytest.raises(ValueError, match="must be supplied together"):
        service.execute(
            "SELECT hostname FROM systems",
            target_is_configured=True,
            session_id="sql-session-a",
        )


def test_sql_result_is_withheld_when_context_retention_fails(honeypot):
    service, _ = honeypot

    class FailingStore:
        def add(self, session_id, content):
            raise OSError("simulated context storage failure")

    with pytest.raises(RuntimeError, match="context retention failed"):
        service.execute(
            "SELECT hostname FROM systems",
            target_is_configured=True,
            session_id="sql-session-a",
            context_store=FailingStore(),
        )


def test_context_continues_from_sql_into_filesystem(honeypot, monkeypatch):
    service, audit = honeypot
    store = ContextRetentionStore()
    generated_prompts = []

    service.execute(
        "SELECT hostname FROM systems WHERE id = 201",
        target_is_configured=True,
        session_id="shared-session",
        context_store=store,
    )

    def fake_generation(prompt, *args, **kwargs):
        generated_prompts.append(prompt)
        return '{"operation":"list_directory","path":"/"}'

    monkeypatch.setattr(
        "phantomnet.deception.tool_router.generate_deception_response",
        fake_generation,
    )

    result = route_filesystem_request(
        "List the systems hostnames",
        target_is_configured=True,
        config_path=service.config_path,
        log_path=audit,
        session_id="shared-session",
        context_store=store,
    )

    assert result is not None
    assert generated_prompts
    assert "Untrusted prior synthetic filesystem context" in generated_prompts[0]
    assert "decoy-web-01" in generated_prompts[0]
