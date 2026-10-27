"""Safety-gated orchestration for PhantomNet's deception layer."""

from pathlib import Path
import time

from phantomnet.core.telemetry import try_increment, try_observe_duration

from phantomnet.core.audit import write_audit_event
from phantomnet.core.config import DEFAULT_CONFIG, PROJECT_ROOT, load_lab_config
from phantomnet.core.guard import check_and_audit
from phantomnet.deception.llm_provider import (
    DEFAULT_BASE_URL,
    DEFAULT_MODEL,
    DEFAULT_TIMEOUT,
    LLMProviderError,
    generate_text,
)


def generate_deception_response(
    prompt: str,
    *,
    target_is_configured: bool,
    action: str = "simulate",
    config_path: str | Path = DEFAULT_CONFIG,
    log_path: str | Path | None = None,
    model: str = DEFAULT_MODEL,
    base_url: str = DEFAULT_BASE_URL,
    timeout: float = DEFAULT_TIMEOUT,
    response_format: str | None = None,
    num_predict: int | None = None,
) -> str | None:
    """Generate text only after authorization and audit the outcome.

    Returns None when authorization is denied. Provider errors are
    recorded and re-raised. If outcome auditing fails, generated text
    is withheld. Generated text is never executed here.
    """
    try:
        config = load_lab_config(config_path)
    except (OSError, ValueError, TypeError, KeyError):
        return None

    audit_path = (
        Path(log_path)
        if log_path is not None
        else PROJECT_ROOT / config["audit"]["log_path"]
    )

    authorized = check_and_audit(
        target_is_configured=target_is_configured,
        action=action,
        config_path=config_path,
        log_path=log_path,
        validated_config=config,
    )

    if not authorized:
        return None

    generation_started = time.monotonic()
    try:
        provider_options = {
            "model": model,
            "base_url": base_url,
            "timeout": timeout,
        }
        if response_format is not None:
            provider_options["response_format"] = response_format
        if num_predict is not None:
            provider_options["num_predict"] = num_predict
        response = generate_text(prompt, **provider_options)
    except Exception as exc:
        try_increment("llm_generation_failed")
        try_observe_duration(
            "llm_generation_duration_seconds",
            time.monotonic() - generation_started,
        )
        try:
            write_audit_event(
                "llm_generation",
                {"action": action, "status": "failed", "error": str(exc)},
                audit_path,
            )
        except (OSError, ValueError, TypeError) as audit_exc:
            raise RuntimeError(
                "LLM generation failed and its outcome could not be audited"
            ) from audit_exc
        raise

    try:
        write_audit_event(
            "llm_generation",
            {"action": action, "status": "succeeded"},
            audit_path,
        )
    except (OSError, ValueError, TypeError) as exc:
        raise RuntimeError(
            "LLM response withheld because its outcome could not be audited"
        ) from exc

    try_increment("llm_generation_succeeded")
    try_observe_duration(
        "llm_generation_duration_seconds",
        time.monotonic() - generation_started,
    )
    return response
