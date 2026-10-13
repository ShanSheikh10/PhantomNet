from dataclasses import dataclass


@dataclass(frozen=True)
class SafetyDecision:
    allowed: bool
    reason: str


def authorize_interaction(
    *,
    lab_mode: bool,
    target_is_configured: bool,
    action: str,
) -> SafetyDecision:
    """Apply deterministic policy before any honeypot action."""
    if not lab_mode:
        return SafetyDecision(False, "Lab mode is disabled")

    if not target_is_configured:
        return SafetyDecision(False, "Target is not explicitly configured")

    if action not in {"observe", "simulate", "log"}:
        return SafetyDecision(False, "Action is not permitted")

    return SafetyDecision(True, "Permitted by lab policy")
