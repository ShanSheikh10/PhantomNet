"""Tests for deterministic behavioral analysis."""

import json

import pytest

from phantomnet.analysis.behavior import (
    BehavioralAnalysisError,
    analyze_behavior,
)


def test_empty_events_return_undetermined_assessment(tmp_path):
    result = analyze_behavior([], log_path=tmp_path / "audit.jsonl")

    assert result["events_analyzed"] == 0
    assert result["matched_events"] == 0
    assert result["skill_estimate"] == "beginner"
    assert result["intent_assessment"] == "undetermined"
    assert result["confidence"] == "low"


def test_reconnaissance_is_classified(tmp_path):
    result = analyze_behavior(
        [{"event_type": "port_scan"}, {"event_type": "directory_listing"}],
        log_path=tmp_path / "audit.jsonl",
    )

    assert result["activity_categories"] == ["reconnaissance"]
    assert result["intent_assessment"] == "possible_reconnaissance"
    assert result["skill_estimate"] == "beginner"


def test_credential_and_privilege_activity_raise_skill_estimate(tmp_path):
    result = analyze_behavior(
        [
            {"event_type": "secret_search"},
            {"event_type": "sudo_attempt"},
        ],
        log_path=tmp_path / "audit.jsonl",
    )

    assert result["activity_categories"] == [
        "credential_discovery",
        "privilege_escalation",
    ]
    assert result["skill_estimate"] == "intermediate"
    assert result["intent_assessment"] == "multi_stage_intrusion"


def test_multiple_activity_categories_produce_advanced_estimate(tmp_path):
    result = analyze_behavior(
        [
            {"event_type": "port_scan"},
            {"event_type": "secret_search"},
            {"event_type": "bulk_data_access"},
            {"event_type": "encryption_behavior"},
        ],
        log_path=tmp_path / "audit.jsonl",
    )

    assert result["skill_estimate"] == "advanced"
    assert result["intent_assessment"] == "multi_stage_intrusion"
    assert result["confidence"] == "high"


def test_ransomware_like_activity_is_not_claimed_as_confirmed_ransomware(tmp_path):
    result = analyze_behavior(
        [{"event_type": "mass_file_modification"}],
        log_path=tmp_path / "audit.jsonl",
    )

    assert result["intent_assessment"] == "possible_ransomware_activity"
    assert result["confidence"] == "medium"


def test_raw_payload_is_not_returned_or_audited(tmp_path):
    log_path = tmp_path / "audit.jsonl"
    secret = "SENSITIVE-TEST-CREDENTIAL"

    result = analyze_behavior(
        [{
            "event_type": "secret_search",
            "command": f"cat {secret}",
            "credential": secret,
        }],
        log_path=log_path,
    )

    audit_text = log_path.read_text(encoding="utf-8")
    assert secret not in audit_text
    assert secret not in repr(result)
    assert result["execution_performed"] is False


@pytest.mark.parametrize(
    "events",
    [
        "not a sequence",
        [None],
        [{}],
        [{"event_type": ""}],
        [{"event_type": "x" * 65}],
    ],
)
def test_invalid_events_are_rejected_before_audit(events, tmp_path):
    log_path = tmp_path / "audit.jsonl"

    with pytest.raises(BehavioralAnalysisError):
        analyze_behavior(events, log_path=log_path)

    assert not log_path.exists()


def test_event_batch_limit_is_enforced(tmp_path):
    with pytest.raises(BehavioralAnalysisError, match="maximum size"):
        analyze_behavior(
            [{"event_type": "unknown"}] * 501,
            log_path=tmp_path / "audit.jsonl",
        )


def test_audit_contains_aggregate_analysis_only(tmp_path):
    log_path = tmp_path / "audit.jsonl"

    result = analyze_behavior(
        [{"event_type": "secret_search"}],
        log_path=log_path,
    )

    records = [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
    ]

    assert len(records) == 1
    assert records[0]["event_type"] == "behavioral_analysis"
    assert records[0]["details"]["matched_events"] == 1
    assert records[0]["details"]["execution_performed"] is False
    assert "evidence" not in records[0]["details"]
    assert result["matched_events"] == 1
