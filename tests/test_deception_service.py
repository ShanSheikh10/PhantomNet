import json
from pathlib import Path
from unittest.mock import patch

from phantomnet.deception.service import generate_deception_response


def make_config(path: Path, *, enabled: bool) -> Path:
    config = {
        "lab": {
            "enabled": enabled,
            "name": "phantomnet-test-lab",
        },
        "policy": {
            "allowed_actions": ["observe", "simulate", "log"],
            "require_configured_target": True,
        },
        "audit": {
            "enabled": True,
            "log_path": str(path.parent / "audit.jsonl"),
        },
    }
    path.write_text(
        __import__("tomllib").dumps(config)
        if hasattr(__import__("tomllib"), "dumps")
        else (
            f'[lab]\nenabled = {str(enabled).lower()}\n'
            'name = "phantomnet-test-lab"\n\n'
            '[policy]\nallowed_actions = ["observe", "simulate", "log"]\n'
            'require_configured_target = true\n\n'
            '[audit]\nenabled = true\n'
            f'log_path = "{path.parent / "audit.jsonl"}"\n'
        ),
        encoding="utf-8",
    )
    return path


def test_disabled_lab_does_not_call_provider(tmp_path):
    config_path = make_config(tmp_path / "lab.toml", enabled=False)

    with patch(
        "phantomnet.deception.service.generate_text"
    ) as mocked_provider:
        result = generate_deception_response(
            "Generate a fictional banner",
            target_is_configured=True,
            config_path=config_path,
        )

    assert result is None
    mocked_provider.assert_not_called()


def test_authorized_request_calls_provider(tmp_path):
    config_path = make_config(tmp_path / "lab.toml", enabled=True)

    with patch(
        "phantomnet.deception.service.generate_text",
        return_value="Fictional lab banner",
    ) as mocked_provider:
        result = generate_deception_response(
            "Generate a fictional banner",
            target_is_configured=True,
            config_path=config_path,
        )

    assert result == "Fictional lab banner"
    mocked_provider.assert_called_once()


def test_unconfigured_target_does_not_call_provider(tmp_path):
    config_path = make_config(tmp_path / "lab.toml", enabled=True)

    with patch(
        "phantomnet.deception.service.generate_text"
    ) as mocked_provider:
        result = generate_deception_response(
            "Generate a fictional banner",
            target_is_configured=False,
            config_path=config_path,
        )

    assert result is None
    mocked_provider.assert_not_called()


def test_successful_generation_is_audited(tmp_path):
    config_path = make_config(tmp_path / "lab.toml", enabled=True)
    log_path = tmp_path / "audit.jsonl"

    with patch(
        "phantomnet.deception.service.generate_text",
        return_value="Fictional banner",
    ):
        result = generate_deception_response(
            "Generate a fictional banner",
            target_is_configured=True,
            config_path=config_path,
            log_path=log_path,
        )

    assert result == "Fictional banner"
    events = [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
    ]
    generation_events = [
        event for event in events
        if event["event_type"] == "llm_generation"
    ]
    assert generation_events[-1]["details"]["status"] == "succeeded"


def test_provider_failure_is_audited(tmp_path):
    from phantomnet.deception.llm_provider import LLMProviderError

    config_path = make_config(tmp_path / "lab.toml", enabled=True)
    log_path = tmp_path / "audit.jsonl"

    with patch(
        "phantomnet.deception.service.generate_text",
        side_effect=LLMProviderError("test provider failure"),
    ):
        try:
            generate_deception_response(
                "Generate a fictional banner",
                target_is_configured=True,
                config_path=config_path,
                log_path=log_path,
            )
        except LLMProviderError:
            pass
        else:
            raise AssertionError("Expected LLMProviderError")

    events = [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
    ]
    generation_events = [
        event for event in events
        if event["event_type"] == "llm_generation"
    ]
    assert generation_events[-1]["details"]["status"] == "failed"


def test_successful_response_is_withheld_if_outcome_audit_fails(tmp_path):
    config_path = make_config(tmp_path / "lab.toml", enabled=True)

    with (
        patch(
            "phantomnet.deception.service.generate_text",
            return_value="Fictional banner",
        ),
        patch(
            "phantomnet.deception.service.write_audit_event",
            side_effect=OSError("simulated audit failure"),
        ),
    ):
        try:
            generate_deception_response(
                "Generate a fictional banner",
                target_is_configured=True,
                config_path=config_path,
                log_path=tmp_path / "audit.jsonl",
            )
        except RuntimeError as exc:
            assert "withheld" in str(exc)
        else:
            raise AssertionError("Expected response to be withheld")


def test_unexpected_provider_failure_is_audited(tmp_path):
    config_path = make_config(tmp_path / "lab.toml", enabled=True)
    log_path = tmp_path / "audit.jsonl"

    with patch(
        "phantomnet.deception.service.generate_text",
        side_effect=RuntimeError("unexpected provider failure"),
    ):
        try:
            generate_deception_response(
                "Generate a fictional banner",
                target_is_configured=True,
                config_path=config_path,
                log_path=log_path,
            )
        except RuntimeError as exc:
            assert str(exc) == "unexpected provider failure"
        else:
            raise AssertionError("Expected the original provider error")

    events = [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
    ]
    generation_events = [
        event for event in events
        if event["event_type"] == "llm_generation"
    ]
    assert generation_events
    assert generation_events[-1]["details"]["status"] == "failed"


def test_unexpected_provider_and_audit_failure_raise_clear_error(tmp_path):
    config_path = make_config(tmp_path / "lab.toml", enabled=True)

    with (
        patch(
            "phantomnet.deception.service.generate_text",
            side_effect=RuntimeError("unexpected provider failure"),
        ),
        patch(
            "phantomnet.deception.service.write_audit_event",
            side_effect=OSError("simulated audit failure"),
        ),
    ):
        try:
            generate_deception_response(
                "Generate a fictional banner",
                target_is_configured=True,
                config_path=config_path,
                log_path=tmp_path / "audit.jsonl",
            )
        except RuntimeError as exc:
            assert str(exc) == (
                "LLM generation failed and its outcome could not be audited"
            )
            assert isinstance(exc.__cause__, OSError)
        else:
            raise AssertionError("Expected an audit-failure RuntimeError")
