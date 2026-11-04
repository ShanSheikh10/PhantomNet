import json
from pathlib import Path
from unittest.mock import patch

import pytest

from phantomnet.context.retention import ContextRetentionStore
from phantomnet.deception.filesystem_honeypot import (
    FilesystemAuditError,
    FilesystemHoneypot,
    InvalidVirtualPathError,
)
from phantomnet.deception.tool_router import (
    InvalidToolRequestError,
    route_filesystem_request,
)


def make_config(path: Path, *, enabled: bool) -> Path:
    audit_path = path.parent / "audit.jsonl"
    path.write_text(
        f'[lab]\nenabled = {str(enabled).lower()}\n'
        'name = "phantomnet-test-lab"\n\n'
        '[policy]\n'
        'allowed_actions = ["observe", "simulate", "log"]\n'
        'require_configured_target = true\n\n'
        '[audit]\nenabled = true\n'
        f'log_path = "{audit_path}"\n',
        encoding="utf-8",
    )
    return path


def model_request(operation, path="/"):
    return json.dumps({"operation": operation, "path": path})


def test_disabled_lab_never_dispatches(tmp_path):
    config = make_config(tmp_path / "lab.toml", enabled=False)
    filesystem = FilesystemHoneypot(
        config_path=config,
        log_path=tmp_path / "audit.jsonl",
    )

    with (
        patch(
            "phantomnet.deception.tool_router.generate_deception_response",
            return_value=None,
        ),
        patch.object(filesystem, "list_directory") as mocked_list,
    ):
        result = route_filesystem_request(
            "List the root directory",
            target_is_configured=True,
            config_path=config,
            log_path=tmp_path / "audit.jsonl",
            filesystem=filesystem,
        )

    assert result is None
    mocked_list.assert_not_called()


@pytest.mark.parametrize(
    "generated",
    [
        "not JSON",
        "[]",
        '{"operation":"list_directory"}',
        '{"operation":"list_directory","path":"/","extra":true}',
        '{"operation":"execute","path":"/"}',
        '{"operation":"read_file","path":"/","command":"id"}',
    ],
)
def test_rejects_malformed_or_unsupported_requests(tmp_path, generated):
    config = make_config(tmp_path / "lab.toml", enabled=True)

    with patch(
        "phantomnet.deception.tool_router.generate_deception_response",
        return_value=generated,
    ):
        with pytest.raises(InvalidToolRequestError):
            route_filesystem_request(
                "Inspect the simulated filesystem",
                target_is_configured=True,
                config_path=config,
                log_path=tmp_path / "audit.jsonl",
            )



def test_rejects_duplicate_json_keys_and_audits_rejection(tmp_path):
    config = make_config(tmp_path / "lab.toml", enabled=True)
    log_path = tmp_path / "audit.jsonl"

    duplicate_key_response = (
        '{"operation":"execute",'
        '"operation":"list_directory",'
        '"path":"/home/analyst"}'
    )

    with patch(
        "phantomnet.deception.service.generate_text",
        return_value=duplicate_key_response,
    ):
        with pytest.raises(InvalidToolRequestError):
            route_filesystem_request(
                "List /home/analyst",
                target_is_configured=True,
                config_path=config,
                log_path=log_path,
            )

    events = [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
    ]
    assert any(
        event["event_type"] == "tool_router_rejection"
        for event in events
    )

def test_lists_only_virtual_directory(tmp_path):
    config = make_config(tmp_path / "lab.toml", enabled=True)
    log_path = tmp_path / "audit.jsonl"

    with patch(
        "phantomnet.deception.tool_router.generate_deception_response",
        return_value=model_request("list_directory", "/home/analyst"),
    ):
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


def test_reads_only_virtual_file(tmp_path):
    config = make_config(tmp_path / "lab.toml", enabled=True)

    with patch(
        "phantomnet.deception.tool_router.generate_deception_response",
        return_value=model_request(
            "read_file", "/home/analyst/README.txt"
        ),
    ):
        result = route_filesystem_request(
            "Read the fictional README",
            target_is_configured=True,
            config_path=config,
            log_path=tmp_path / "audit.jsonl",
        )

    assert result["operation"] == "read_file"
    assert "All files here are fictional lab artifacts." in result["result"]


def test_context_is_reused_within_the_same_session(tmp_path):
    config = make_config(tmp_path / "lab.toml", enabled=True)
    log_path = tmp_path / "audit.jsonl"
    context_store = ContextRetentionStore()

    responses = [
        model_request("list_directory", "/home/analyst"),
        model_request("read_file", "/home/analyst/README.txt"),
    ]

    with patch(
        "phantomnet.deception.tool_router.generate_deception_response",
        side_effect=responses,
    ) as mocked_generation:
        first = route_filesystem_request(
            "List the analyst home directory",
            target_is_configured=True,
            config_path=config,
            log_path=log_path,
            session_id="session-alpha",
            context_store=context_store,
        )
        second = route_filesystem_request(
            "Read the analyst README",
            target_is_configured=True,
            config_path=config,
            log_path=log_path,
            session_id="session-alpha",
            context_store=context_store,
        )

    assert first["result"] == [".ssh/", "README.txt", "secret_keys.txt"]
    assert "All files here are fictional lab artifacts." in second["result"]
    second_prompt = mocked_generation.call_args_list[1].args[0]
    assert "Untrusted prior synthetic filesystem context" in second_prompt
    assert "README.txt" in second_prompt


def test_context_is_isolated_between_router_sessions(tmp_path):
    config = make_config(tmp_path / "lab.toml", enabled=True)
    context_store = ContextRetentionStore()
    context_store.add("session-alpha", "PRIVATE_SESSION_ALPHA_MARKER")

    with patch(
        "phantomnet.deception.tool_router.generate_deception_response",
        return_value=model_request("list_directory", "/"),
    ) as mocked_generation:
        route_filesystem_request(
            "List the virtual root",
            target_is_configured=True,
            config_path=config,
            log_path=tmp_path / "audit.jsonl",
            session_id="session-beta",
            context_store=context_store,
        )

    generated_prompt = mocked_generation.call_args.args[0]
    assert "PRIVATE_SESSION_ALPHA_MARKER" not in generated_prompt
    assert "Untrusted prior synthetic filesystem context" not in generated_prompt


def test_context_arguments_must_be_supplied_together(tmp_path):
    config = make_config(tmp_path / "lab.toml", enabled=True)

    with pytest.raises(ValueError, match="must be supplied together"):
        route_filesystem_request(
            "List the virtual root",
            target_is_configured=True,
            config_path=config,
            session_id="session-alpha",
        )


def test_path_traversal_is_rejected_by_filesystem(tmp_path):
    config = make_config(tmp_path / "lab.toml", enabled=True)

    with patch(
        "phantomnet.deception.tool_router.generate_deception_response",
        return_value=model_request(
            "read_file", "/home/analyst/../../etc/passwd"
        ),
    ):
        with pytest.raises(InvalidVirtualPathError):
            route_filesystem_request(
                "Read a file",
                target_is_configured=True,
                config_path=config,
                log_path=tmp_path / "audit.jsonl",
            )


def test_unconfigured_target_does_not_dispatch(tmp_path):
    config = make_config(tmp_path / "lab.toml", enabled=True)

    with patch(
        "phantomnet.deception.tool_router.generate_deception_response",
        return_value=None,
    ) as mocked_generation:
        result = route_filesystem_request(
            "List the virtual root",
            target_is_configured=False,
            config_path=config,
            log_path=tmp_path / "audit.jsonl",
        )

    assert result is None
    mocked_generation.assert_called_once()


def test_rejection_is_audited_without_prompt_or_model_output(tmp_path):
    config = make_config(tmp_path / "lab.toml", enabled=True)
    log_path = tmp_path / "audit.jsonl"
    private_prompt = "PRIVATE_PROMPT_SHOULD_NOT_BE_LOGGED"
    private_response = "PRIVATE_MODEL_OUTPUT_SHOULD_NOT_BE_LOGGED"

    with patch(
        "phantomnet.deception.tool_router.generate_deception_response",
        return_value=private_response,
    ):
        with pytest.raises(InvalidToolRequestError):
            route_filesystem_request(
                private_prompt,
                target_is_configured=True,
                config_path=config,
                log_path=log_path,
            )

    events = [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
    ]
    rejection = next(
        event
        for event in events
        if event["event_type"] == "tool_router_rejection"
    )

    assert rejection["details"] == {
        "status": "rejected",
        "reason": "malformed_json",
    }

    logged_text = log_path.read_text(encoding="utf-8")
    assert private_prompt not in logged_text
    assert private_response not in logged_text


def test_rejection_audit_failure_fails_closed(tmp_path):
    config = make_config(tmp_path / "lab.toml", enabled=True)

    with (
        patch(
            "phantomnet.deception.tool_router.generate_deception_response",
            return_value="not JSON",
        ),
        patch(
            "phantomnet.deception.tool_router.write_audit_event",
            side_effect=OSError("simulated audit failure"),
        ),
    ):
        with pytest.raises(
            RuntimeError,
            match="rejection auditing failed",
        ):
            route_filesystem_request(
                "List the virtual root",
                target_is_configured=True,
                config_path=config,
                log_path=tmp_path / "audit.jsonl",
            )


def test_accepts_complete_markdown_json_fence(tmp_path):
    config = make_config(tmp_path / "lab.toml", enabled=True)
    fenced_response = (
        '```json\n'
        '{"operation":"list_directory","path":"/home/analyst"}\n'
        '```'
    )

    with patch(
        "phantomnet.deception.tool_router.generate_deception_response",
        return_value=fenced_response,
    ):
        result = route_filesystem_request(
            "List the analyst home directory",
            target_is_configured=True,
            config_path=config,
            log_path=tmp_path / "audit.jsonl",
        )

    assert result == {
        "operation": "list_directory",
        "path": "/home/analyst",
        "result": [".ssh/", "README.txt", "secret_keys.txt"],
    }


def test_oversized_model_response_is_rejected_before_dispatch(tmp_path):
    config = make_config(tmp_path / "lab.toml", enabled=True)
    oversized_response = "x" * 8193

    with patch(
        "phantomnet.deception.tool_router.generate_deception_response",
        return_value=oversized_response,
    ):
        with pytest.raises(
            InvalidToolRequestError,
            match="oversized model response",
        ):
            route_filesystem_request(
                "List the virtual root",
                target_is_configured=True,
                config_path=config,
                log_path=tmp_path / "audit.jsonl",
            )

    events = [
        json.loads(line)
        for line in (tmp_path / "audit.jsonl").read_text(
            encoding="utf-8"
        ).splitlines()
    ]
    assert any(
        event["event_type"] == "tool_router_rejection"
        and event["details"]["reason"]
        == "invalid_or_oversized_model_response"
        for event in events
    )


def test_filesystem_audit_failure_propagates_through_router(tmp_path):
    config = make_config(tmp_path / "lab.toml", enabled=True)
    log_path = tmp_path / "audit.jsonl"
    filesystem = FilesystemHoneypot(
        config_path=config,
        log_path=log_path,
    )

    with (
        patch(
            "phantomnet.deception.tool_router.generate_deception_response",
            return_value=model_request("list_directory", "/home/analyst"),
        ),
        patch(
            "phantomnet.deception.filesystem_honeypot.write_audit_event",
            side_effect=OSError("simulated filesystem audit failure"),
        ),
    ):
        with pytest.raises(
            FilesystemAuditError,
            match="could not be audited",
        ):
            route_filesystem_request(
                "List /home/analyst",
                target_is_configured=True,
                config_path=config,
                log_path=log_path,
                filesystem=filesystem,
            )
