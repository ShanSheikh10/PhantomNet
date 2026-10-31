from pathlib import Path
from typing import Any

from phantomnet.core.audit import write_audit_event
from phantomnet.core.config import DEFAULT_CONFIG, PROJECT_ROOT, load_lab_config
from phantomnet.core.safety import authorize_interaction


def check_and_audit(
    *,
    target_is_configured: bool,
    action: str,
    config_path: str | Path = DEFAULT_CONFIG,
    log_path: str | Path | None = None,
    validated_config: dict[str, Any] | None = None,
    raise_on_audit_failure: bool = False,
) -> bool:
    """Authorize using configuration and audit the decision.

    validated_config must be a snapshot returned by load_lab_config().
    If checks or auditing fail, deny the request.
    """
    try:
        config = (
            validated_config
            if validated_config is not None
            else load_lab_config(config_path)
        )

        if not config["audit"]["enabled"]:
            return False

        lab_enabled = config["lab"]["enabled"]
        policy = config["policy"]

        if action not in policy["allowed_actions"]:
            allowed = False
            reason = "Action is not permitted by configuration"
        else:
            target_ok = (
                target_is_configured
                if policy["require_configured_target"]
                else True
            )

            decision = authorize_interaction(
                lab_mode=lab_enabled,
                target_is_configured=target_ok,
                action=action,
            )
            allowed = decision.allowed
            reason = decision.reason

        configured_log_path = (
            Path(log_path)
            if log_path is not None
            else PROJECT_ROOT / config["audit"]["log_path"]
        )

        write_audit_event(
            "safety_decision",
            {"action": action, "allowed": allowed, "reason": reason},
            configured_log_path,
        )
        return allowed

    except (OSError, ValueError, TypeError, KeyError) as exc:
        if raise_on_audit_failure:
            raise RuntimeError("Safety decision could not be audited") from exc
        return False
