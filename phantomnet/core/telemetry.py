"""Dependency-free, thread-safe, in-memory operational telemetry."""

import math
from threading import Lock


_COUNTER_NAMES = frozenset({
    "llm_generation_succeeded",
    "llm_generation_failed",
    "sql_cache_hit",
    "sql_cache_miss",
    "network_routing_runs",
    "network_routing_candidates",
})
_DURATION_NAMES = frozenset({
    "llm_generation_duration_seconds",
    "network_routing_duration_seconds",
})

_lock = Lock()
_counters = {name: 0 for name in _COUNTER_NAMES}
_durations = {
    name: {"count": 0, "total_seconds": 0.0, "max_seconds": 0.0}
    for name in _DURATION_NAMES
}


def increment(name: str, amount: int = 1) -> None:
    """Increment an approved counter; reject arbitrary metric names."""
    if name not in _COUNTER_NAMES:
        raise ValueError("unknown telemetry counter")
    if type(amount) is not int or amount < 0:
        raise ValueError("counter increment must be a non-negative integer")
    if amount == 0:
        return
    with _lock:
        _counters[name] += amount


def observe_duration(name: str, seconds: float) -> None:
    """Record a non-negative duration without storing operation payloads."""
    if name not in _DURATION_NAMES:
        raise ValueError("unknown telemetry duration")
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
        raise ValueError("duration must be numeric")
    value = float(seconds)
    if not math.isfinite(value) or value < 0:
        raise ValueError("duration must be finite and non-negative")
    with _lock:
        summary = _durations[name]
        summary["count"] += 1
        summary["total_seconds"] += value
        summary["max_seconds"] = max(summary["max_seconds"], value)



def try_increment(name: str, amount: int = 1) -> None:
    """Record a metric without allowing telemetry errors to affect the caller."""
    try:
        increment(name, amount)
    except Exception:
        pass


def try_observe_duration(name: str, seconds: float) -> None:
    """Record a duration without allowing telemetry errors to affect the caller."""
    try:
        observe_duration(name, seconds)
    except Exception:
        pass


def snapshot() -> dict:
    """Return an isolated snapshot of aggregate metrics."""
    with _lock:
        return {
            "counters": dict(_counters),
            "durations": {
                name: dict(values) for name, values in _durations.items()
            },
        }


def reset() -> None:
    """Reset in-memory metrics, primarily for isolated tests and demos."""
    with _lock:
        for name in _counters:
            _counters[name] = 0
        for values in _durations.values():
            values.update(count=0, total_seconds=0.0, max_seconds=0.0)
