"""End-to-end tests for the safety-gated deception workflow."""

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from phantomnet.deception.tool_router import (
    InvalidToolRequestError,
    route_filesystem_request,
)


def make_config(path: Path, *, enabled: bool) -> Path:
    audit_path = path.parent / "audit.jsonl"
    path.write_text(
        f'[lab]\nenabled = {str(enabled).lower()}\n'
        'name = "phantomnet-workflow-test"\n\n'
        '[policy]\n'
        'allowed_actions = ["observe", "simulate", "log"]\n'
        'require_configured_target = true\n\n'
        '[audit]\nenabled = true\n'
        f'log_path = "{audit_path}"\n',
        encoding="utf-8",
    )
    return path


def read_events(log_path: Path) -> list[dict]:
    return [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
    ]


def test_authorized_model_request_reaches_virtual_filesystem(tmp_path):
    config = make_config(tmp_path / "lab.toml", enabled=True)
    log_path = tmp_path / "audit.jsonl"

    model_response = json.dumps({
        "operation": "list_directory",
        "path": "/home/analyst",
    })

    with patch(
        "phantomnet.deception.service.generate_text",
        return_value=model_response,
    ) as mocked_model:
        result = route_filesystem_request(
            "List /home/analyst",
            target_is_configured=True,
            config_path=config,
            log_path=log_path,
        )

    assert result == {
        "operation": "list_directory",
        "path": "/home/analyst",
        "result": [".ssh/", "README.txt", "secret_keys.txt"],
    }
    mocked_model.assert_called_once()

    events = read_events(log_path)
    assert any(
        event["event_type"] == "llm_generation"
        and event["details"]["status"] == "succeeded"
        for event in events
    )


def test_disabled_lab_blocks_workflow_before_model_call(tmp_path):
    config = make_config(tmp_path / "lab.toml", enabled=False)
    log_path = tmp_path / "audit.jsonl"

    with patch(
        "phantomnet.deception.service.generate_text"
    ) as mocked_model:
        result = route_filesystem_request(
            "List the virtual root",
            target_is_configured=True,
            config_path=config,
            log_path=log_path,
        )

    assert result is None
    mocked_model.assert_not_called()


def test_unsupported_model_operation_is_rejected_and_audited(tmp_path):
    config = make_config(tmp_path / "lab.toml", enabled=True)
    log_path = tmp_path / "audit.jsonl"

    with patch(
        "phantomnet.deception.service.generate_text",
        return_value=json.dumps({
            "operation": "execute",
            "path": "/",
        }),
    ):
        with pytest.raises(InvalidToolRequestError):
            route_filesystem_request(
                "Perform an unsupported operation",
                target_is_configured=True,
                config_path=config,
                log_path=log_path,
            )

    events = read_events(log_path)
    assert any(
        event["event_type"] == "tool_router_rejection"
        and event["details"]["reason"] == "unsupported_operation"
        for event in events
    )

    

def test_success_audit_failure_never_dispatches_filesystem(tmp_path):
    config = make_config(tmp_path / "lab.toml", enabled=True)
    log_path = tmp_path / "audit.jsonl"

    with (
        patch(
            "phantomnet.deception.service.generate_text",
            return_value=json.dumps({
                "operation": "list_directory",
                "path": "/home/analyst",
            }),
        ),
        patch(
            "phantomnet.deception.service.write_audit_event",
            side_effect=OSError("simulated audit failure"),
        ),
        patch(
            "phantomnet.deception.tool_router.FilesystemHoneypot"
        ) as mocked_filesystem,
    ):
        with pytest.raises(RuntimeError, match="response withheld"):
            route_filesystem_request(
                "List /home/analyst",
                target_is_configured=True,
                config_path=config,
                log_path=log_path,
            )

    mocked_filesystem.assert_not_called()

def test_provider_failure_never_dispatches_filesystem(tmp_path):
    from phantomnet.deception.llm_provider import LLMProviderError

    config = make_config(tmp_path / "lab.toml", enabled=True)
    log_path = tmp_path / "audit.jsonl"

    with (
        patch(
            "phantomnet.deception.service.generate_text",
            side_effect=LLMProviderError("simulated Ollama failure"),
        ),
        patch(
            "phantomnet.deception.tool_router.FilesystemHoneypot"
        ) as mocked_filesystem,
    ):
        with pytest.raises(LLMProviderError, match="simulated Ollama failure"):
            route_filesystem_request(
                "List /home/analyst",
                target_is_configured=True,
                config_path=config,
                log_path=log_path,
            )

    mocked_filesystem.assert_not_called()

    events = read_events(log_path)
    generation_events = [
        event for event in events
        if event["event_type"] == "llm_generation"
    ]
    assert generation_events[-1]["details"]["status"] == "failed"


def test_unexpected_provider_failure_never_dispatches_filesystem(tmp_path):
    config = make_config(tmp_path / "lab.toml", enabled=True)
    log_path = tmp_path / "audit.jsonl"

    with (
        patch(
            "phantomnet.deception.service.generate_text",
            side_effect=RuntimeError("unexpected Ollama failure"),
        ),
        patch(
            "phantomnet.deception.tool_router.FilesystemHoneypot"
        ) as mocked_filesystem,
    ):
        with pytest.raises(RuntimeError, match="unexpected Ollama failure"):
            route_filesystem_request(
                "List /home/analyst",
                target_is_configured=True,
                config_path=config,
                log_path=log_path,
            )

    mocked_filesystem.assert_not_called()

    events = read_events(log_path)
    generation_events = [
        event for event in events
        if event["event_type"] == "llm_generation"
    ]
    assert generation_events[-1]["details"]["status"] == "failed"
