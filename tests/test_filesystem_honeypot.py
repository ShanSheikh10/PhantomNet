import json

import pytest

from phantomnet.deception.filesystem_honeypot import (
    FilesystemAuditError,
    FilesystemHoneypot,
    InvalidVirtualPathError,
    VirtualPathNotFoundError,
)


def make_config(path, *, enabled=True, audit_enabled=True):
    path.write_text(
        f"""[lab]
enabled = {str(enabled).lower()}
name = "phantomnet-test-lab"

[policy]
allowed_actions = ["observe", "simulate", "log"]
require_configured_target = true

[audit]
enabled = {str(audit_enabled).lower()}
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
    return FilesystemHoneypot(config_path=config, log_path=audit), audit


def test_lists_immediate_virtual_children(honeypot):
    service, audit = honeypot

    assert service.list_directory("/", target_is_configured=True) == [
        "home/", "opt/", "var/"
    ]
    event = read_events(audit)[-1]
    assert event["event_type"] == "filesystem_access"
    assert event["details"]["operation"] == "list"
    assert event["details"]["status"] == "succeeded"


def test_reads_fictional_decoy_file(honeypot):
    service, audit = honeypot

    content = service.read_file(
        "/home/analyst/.ssh/authorized_keys",
        target_is_configured=True,
    )

    assert "synthetic placeholder" in content
    assert "not a real key" in content
    assert read_events(audit)[-1]["details"]["status"] == "succeeded"


def test_disabled_lab_denies_content_access(tmp_path):
    config = make_config(tmp_path / "lab.toml", enabled=False)
    audit = tmp_path / "audit.jsonl"
    service = FilesystemHoneypot(config_path=config, log_path=audit)

    assert service.read_file(
        "/home/analyst/README.txt", target_is_configured=True
    ) is None
    assert all(
        event.get("event_type") != "filesystem_access"
        for event in read_events(audit)
    )


def test_unconfigured_target_is_denied(honeypot):
    service, _ = honeypot
    assert service.list_directory("/", target_is_configured=False) is None


@pytest.mark.parametrize("path", [
    "/../etc/passwd",
    "/home/analyst/../../etc/passwd",
    "/home/./analyst",
    r"C:\Windows\win.ini",
    "/home/analyst\\..\\secret",
    "/home/\x00secret",
    "relative/path",
    "/" + ("a" * 513),
])
def test_rejects_unsafe_paths_and_audits_attempt(honeypot, path):
    service, audit = honeypot

    with pytest.raises(InvalidVirtualPathError):
        service.read_file(path, target_is_configured=True)

    event = read_events(audit)[-1]
    assert event["event_type"] == "filesystem_access"
    assert event["details"]["status"] == "denied"


def test_host_path_is_not_read_from_real_filesystem(honeypot):
    service, audit = honeypot

    with pytest.raises(VirtualPathNotFoundError):
        service.read_file("/etc/passwd", target_is_configured=True)

    assert read_events(audit)[-1]["details"]["status"] == "denied"


def test_reading_directory_is_rejected_and_audited(honeypot):
    service, audit = honeypot

    with pytest.raises(IsADirectoryError):
        service.read_file("/home/analyst", target_is_configured=True)

    assert read_events(audit)[-1]["details"]["status"] == "denied"


def test_listing_file_is_rejected_and_audited(honeypot):
    service, audit = honeypot

    with pytest.raises(NotADirectoryError):
        service.list_directory(
            "/home/analyst/README.txt", target_is_configured=True
        )

    assert read_events(audit)[-1]["details"]["status"] == "denied"


def test_missing_virtual_path_is_rejected_and_audited(honeypot):
    service, audit = honeypot

    with pytest.raises(VirtualPathNotFoundError):
        service.read_file(
            "/home/analyst/not-present.txt", target_is_configured=True
        )

    assert read_events(audit)[-1]["details"]["status"] == "denied"


def test_audit_failure_withholds_file_content(tmp_path, monkeypatch):
    config = make_config(tmp_path / "lab.toml")
    audit = tmp_path / "audit.jsonl"
    service = FilesystemHoneypot(config_path=config, log_path=audit)

    def fail_audit(*args, **kwargs):
        raise OSError("simulated audit failure")

    monkeypatch.setattr(
        "phantomnet.deception.filesystem_honeypot.write_audit_event",
        fail_audit,
    )

    with pytest.raises(FilesystemAuditError):
        service.read_file(
            "/home/analyst/README.txt", target_is_configured=True
        )


def test_dynamic_file_generates_once_and_preserves_newlines(
    tmp_path, monkeypatch
):
    config = make_config(tmp_path / "lab.toml")
    audit = tmp_path / "audit.jsonl"
    service = FilesystemHoneypot(config_path=config, log_path=audit)
    generated = "record-alpha: fictional\nrecord-beta: fictional"
    calls = []

    def fake_generate(prompt, **kwargs):
        calls.append((prompt, kwargs))
        return generated

    monkeypatch.setattr(
        "phantomnet.deception.filesystem_honeypot.generate_deception_response",
        fake_generate,
    )

    path = "/home/analyst/secret_keys.txt"
    first = service.read_file(path, target_is_configured=True)
    second = service.read_file(path, target_is_configured=True)

    assert first == second
    assert "FICTIONAL METADATA ONLY — NO REAL CREDENTIALS\n\n" in first
    assert "record-alpha: fictional\nrecord-beta: fictional" in first
    assert len(calls) == 1
    assert service.get_cached_file(path) == first
    assert read_events(audit)[-1]["details"]["status"] == "succeeded"
