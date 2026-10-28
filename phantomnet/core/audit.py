import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def write_audit_event(
    event_type: str,
    details: dict[str, Any],
    log_path: str | Path = "data/logs/audit.jsonl",
) -> None:
    """Append a structured event to a local JSON Lines audit log."""
    if not event_type.strip():
        raise ValueError("event_type must not be empty")

    path = Path(log_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "details": details,
    }

    with path.open("a", encoding="utf-8") as log_file:
        log_file.write(json.dumps(event, sort_keys=True) + "\n")

    # Dashboard publication is best-effort: it must never change audit behavior.
    try:
        from phantomnet.core.event_stream import publish_audit_event
        publish_audit_event(event)
    except Exception:
        pass
