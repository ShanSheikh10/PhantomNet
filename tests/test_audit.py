import json

from phantomnet.core.audit import write_audit_event


def test_writes_structured_audit_event(tmp_path):
    log_path = tmp_path / "audit.jsonl"

    write_audit_event(
        "safety_decision",
        {"allowed": False, "reason": "Lab mode is disabled"},
        log_path,
    )

    events = [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
    ]

    assert len(events) == 1
    assert events[0]["event_type"] == "safety_decision"
    assert events[0]["details"]["allowed"] is False
    assert "timestamp" in events[0]
