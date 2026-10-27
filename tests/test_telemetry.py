"""Tests for safe, dependency-free operational telemetry."""

from concurrent.futures import ThreadPoolExecutor

import pytest

from phantomnet.core import telemetry


def setup_function():
    telemetry.reset()


def test_counter_and_duration_are_exposed_as_aggregates():
    telemetry.increment("llm_generation_succeeded")
    telemetry.increment("network_routing_candidates", 2)
    telemetry.observe_duration("llm_generation_duration_seconds", 1.25)

    result = telemetry.snapshot()
    assert result["counters"]["llm_generation_succeeded"] == 1
    assert result["counters"]["network_routing_candidates"] == 2
    assert result["durations"]["llm_generation_duration_seconds"] == {
        "count": 1,
        "total_seconds": 1.25,
        "max_seconds": 1.25,
    }


def test_snapshot_is_isolated_from_internal_state():
    result = telemetry.snapshot()
    result["counters"]["llm_generation_succeeded"] = 999
    result["durations"]["llm_generation_duration_seconds"]["count"] = 999

    fresh = telemetry.snapshot()
    assert fresh["counters"]["llm_generation_succeeded"] == 0
    assert fresh["durations"]["llm_generation_duration_seconds"]["count"] == 0


def test_unknown_metrics_and_invalid_values_are_rejected():
    with pytest.raises(ValueError):
        telemetry.increment("raw_sql_query")
    telemetry.increment("sql_cache_hit", 0)
    assert telemetry.snapshot()["counters"]["sql_cache_hit"] == 0
    with pytest.raises(ValueError):
        telemetry.increment("sql_cache_hit", -1)
    with pytest.raises(ValueError):
        telemetry.observe_duration("unknown_duration", 1)
    with pytest.raises(ValueError):
        telemetry.observe_duration("llm_generation_duration_seconds", -1)
    with pytest.raises(ValueError):
        telemetry.observe_duration("llm_generation_duration_seconds", float("nan"))


def test_counter_updates_are_thread_safe():
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda _: telemetry.increment("sql_cache_hit"), range(2000)))

    assert telemetry.snapshot()["counters"]["sql_cache_hit"] == 2000


def test_best_effort_recording_swallows_telemetry_errors(monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError("simulated telemetry failure")

    monkeypatch.setattr(telemetry, "increment", fail)
    monkeypatch.setattr(telemetry, "observe_duration", fail)

    telemetry.try_increment("llm_generation_succeeded")
    telemetry.try_observe_duration("llm_generation_duration_seconds", 1.0)


def test_reset_clears_counters_and_duration_summaries():
    telemetry.increment("sql_cache_miss")
    telemetry.observe_duration("network_routing_duration_seconds", 2.0)
    telemetry.reset()

    result = telemetry.snapshot()
    assert all(value == 0 for value in result["counters"].values())
    assert all(
        values["count"] == 0 and values["total_seconds"] == 0.0
        for values in result["durations"].values()
    )
