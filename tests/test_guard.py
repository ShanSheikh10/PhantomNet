import json

import phantomnet.core.guard as guard
from phantomnet.core.guard import check_and_audit


def make_config(tmp_path, enabled=True):
    config_path = tmp_path / "lab.toml"
    config_path.write_text(
        f"""
[lab]
enabled = {str(enabled).lower()}
name = "test-lab"

[policy]
allowed_actions = ["observe", "simulate", "log"]
require_configured_target = true

[audit]
enabled = true
log_path = "audit.jsonl"
""",
        encoding="utf-8",
    )
    return config_path


def test_guard_allows_and_logs_configured_lab_action(tmp_path):
    config = make_config(tmp_path)
    log = tmp_path / "audit.jsonl"

    allowed = check_and_audit(
        target_is_configured=True,
        action="simulate",
        config_path=config,
        log_path=log,
    )

    event = json.loads(log.read_text(encoding="utf-8").splitlines()[0])
    assert allowed is True
    assert event["details"]["allowed"] is True


def test_guard_denies_when_lab_is_disabled(tmp_path):
    config = make_config(tmp_path, enabled=False)
    log = tmp_path / "audit.jsonl"

    allowed = check_and_audit(
        target_is_configured=True,
        action="simulate",
        config_path=config,
        log_path=log,
    )

    event = json.loads(log.read_text(encoding="utf-8").splitlines()[0])
    assert allowed is False
    assert event["details"]["reason"] == "Lab mode is disabled"


def test_guard_denies_unconfigured_target(tmp_path):
    config = make_config(tmp_path)

    allowed = check_and_audit(
        target_is_configured=False,
        action="observe",
        config_path=config,
        log_path=tmp_path / "audit.jsonl",
    )

    assert allowed is False


def test_guard_denies_when_audit_logging_fails(tmp_path, monkeypatch):
    config = make_config(tmp_path)

    def fail_audit(*args, **kwargs):
        raise OSError("Simulated logging failure")

    monkeypatch.setattr(guard, "write_audit_event", fail_audit)

    allowed = check_and_audit(
        target_is_configured=True,
        action="simulate",
        config_path=config,
        log_path=tmp_path / "audit.jsonl",
    )

    assert allowed is False
