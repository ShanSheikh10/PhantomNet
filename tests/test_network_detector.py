import pytest

from phantomnet.network.detector import detect_repeated_connections


def make_event(second, *, source="192.0.2.10", destination="192.0.2.20",
               port=443, protocol="TCP", event_type="connection_attempt"):
    return {
        "timestamp": f"2026-10-15T10:30:{second:02d}Z",
        "source_ip": source,
        "destination_ip": destination,
        "source_port": 50000 + second,
        "destination_port": port,
        "protocol": protocol,
        "event_type": event_type,
    }


def test_detects_repeated_attempts_in_window():
    events = [make_event(second) for second in (1, 5, 10, 15, 20)]

    alerts = detect_repeated_connections(events, threshold=5, window_seconds=60)

    assert len(alerts) == 1
    assert alerts[0]["rule"] == "repeated_connection_attempts"
    assert alerts[0]["attempt_count"] == 5
    assert alerts[0]["source_ip"] == "192.0.2.10"
    assert alerts[0]["destination_ip"] == "192.0.2.20"
    assert alerts[0]["destination_port"] == 443
    assert alerts[0]["protocol"] == "TCP"


def test_does_not_alert_below_threshold():
    events = [make_event(second) for second in (1, 5, 10, 15)]

    assert detect_repeated_connections(events, threshold=5) == []


def test_does_not_alert_when_attempts_exceed_window():
    events = [
        make_event(1),
        make_event(10),
        make_event(20),
        make_event(40),
        make_event(59),
    ]

    assert detect_repeated_connections(events, threshold=5, window_seconds=30) == []


def test_groups_by_source_and_destination_port():
    events = [
        make_event(1, source="192.0.2.10"),
        make_event(2, source="192.0.2.10"),
        make_event(3, source="192.0.2.10"),
        make_event(4, source="192.0.2.11"),
        make_event(5, source="192.0.2.11"),
        make_event(6, source="192.0.2.11"),
    ]

    alerts = detect_repeated_connections(events, threshold=3)

    assert len(alerts) == 2
    assert {alert["source_ip"] for alert in alerts} == {
        "192.0.2.10",
        "192.0.2.11",
    }


def test_ignores_non_attempt_events():
    events = [
        make_event(second, event_type="connection")
        for second in (1, 2, 3, 4, 5)
    ]

    assert detect_repeated_connections(events, threshold=5) == []


@pytest.mark.parametrize("threshold", [0, 1, -1, True, 2.5])
def test_rejects_invalid_threshold(threshold):
    with pytest.raises(ValueError, match="threshold"):
        detect_repeated_connections([], threshold=threshold)


@pytest.mark.parametrize("window", [0, -1, True, 1.5])
def test_rejects_invalid_window(window):
    with pytest.raises(ValueError, match="window_seconds"):
        detect_repeated_connections([], window_seconds=window)


def test_rejects_malformed_event():
    with pytest.raises(ValueError, match="missing required fields"):
        detect_repeated_connections([{"event_type": "connection_attempt"}])


def test_results_are_deterministic():
    events = [make_event(second) for second in (5, 1, 10, 15, 20)]

    first = detect_repeated_connections(events, threshold=5)
    second = detect_repeated_connections(list(reversed(events)), threshold=5)

    assert first == second


def test_does_not_alert_for_icmp_events():
    events = [
        {
            "timestamp": f"2026-10-15T10:30:{second:02d}Z",
            "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20",
            "protocol": "ICMP",
            "event_type": "connection_attempt",
        }
        for second in (1, 2, 3, 4, 5)
    ]

    assert detect_repeated_connections(events, threshold=5) == []


def test_does_not_combine_attempts_to_different_destination_ports():
    events = [
        make_event(second, port=443 if second % 2 else 8443)
        for second in range(1, 7)
    ]

    assert detect_repeated_connections(events, threshold=4) == []


def test_includes_attempt_exactly_at_window_boundary():
    events = [
        make_event(1),
        make_event(10),
        make_event(20),
        make_event(30),
        make_event(31),
    ]

    alerts = detect_repeated_connections(
        events,
        threshold=5,
        window_seconds=30,
    )

    assert len(alerts) == 1
    assert alerts[0]["attempt_count"] == 5
    assert alerts[0]["first_seen"] == "2026-10-15T10:30:01Z"
    assert alerts[0]["last_seen"] == "2026-10-15T10:30:31Z"
