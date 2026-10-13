import tomllib
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG = PROJECT_ROOT / "config" / "lab.toml"

SAFE_ACTIONS = {"observe", "simulate", "log"}


def load_lab_config(
    config_path: str | Path = DEFAULT_CONFIG,
) -> dict[str, Any]:
    """Load and validate the lab configuration."""
    with Path(config_path).open("rb") as config_file:
        config = tomllib.load(config_file)

    try:
        lab = config["lab"]
        policy = config["policy"]
        audit = config["audit"]

        if not isinstance(lab["enabled"], bool):
            raise ValueError("lab.enabled must be a boolean")

        if not isinstance(policy["require_configured_target"], bool):
            raise ValueError("require_configured_target must be a boolean")

        actions = policy["allowed_actions"]
        if (
            not isinstance(actions, list)
            or not all(isinstance(action, str) for action in actions)
            or not set(actions).issubset(SAFE_ACTIONS)
        ):
            raise ValueError("allowed_actions contains an invalid action")

        if not isinstance(audit["enabled"], bool):
            raise ValueError("audit.enabled must be a boolean")

        if not isinstance(audit["log_path"], str) or not audit["log_path"].strip():
            raise ValueError("audit.log_path must be a non-empty string")

    except KeyError as exc:
        raise ValueError(f"Missing configuration setting: {exc}") from exc

    return config
