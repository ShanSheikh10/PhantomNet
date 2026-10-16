import pytest

from phantomnet.network.event_normalizer import normalize_network_event


@pytest.fixture
def tcp_event():
    return {
        "timestamp": "2026-10-15T10:30:00+05:30",
        "source_ip": "192.168.1.10",
        "destination_ip": "192.0.2.20",
        "source_port": 49152,
        "destination_port": 443,
        "protocol": "tcp",
        "event_type": " connection ",
    }


def test_normalizes_timestamp_protocol_and_event_type():
    event = {
        "timestamp": "2026-10-15T10:30:00+05:30",
        "source_ip": "192.0.2.10",
        "destination_ip": "2001:0db8::1",
        "source_port": 49152,
        "destination_port": 443,
        "protocol": "tcp",
        "event_type": " connection ",
    }

    result = normalize_network_event(event)

    assert result["timestamp"] == "2026-10-15T05:00:00Z"
    assert result["protocol"] == "TCP"
    assert result["source_ip"] == "192.0.2.10"
    assert result["destination_ip"] == "2001:db8::1"
    assert result["event_type"] == "connection"


def test_accepts_udp_event():
    event = {
        "timestamp": "2026-10-15T10:30:00Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "source_port": 53000,
        "destination_port": 53,
        "protocol": "UDP",
        "event_type": "dns_query",
    }

    assert normalize_network_event(event)["protocol"] == "UDP"


def test_accepts_icmp_without_ports():
    event = {
        "timestamp": "2026-10-15T10:30:00Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "protocol": "ICMP",
        "event_type": "echo_request",
    }

    result = normalize_network_event(event)

    assert result["source_port"] is None
    assert result["destination_port"] is None


def test_rejects_non_mapping():
    with pytest.raises(ValueError, match="mapping"):
        normalize_network_event([])


def test_rejects_missing_required_field():
    event = {
        "timestamp": "2026-10-15T10:30:00Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "source_port": 1234,
        "destination_port": 443,
        "protocol": "TCP",
    }

    with pytest.raises(ValueError, match="missing required fields"):
        normalize_network_event(event)


def test_rejects_unexpected_field():
    event = {
        "timestamp": "2026-10-15T10:30:00Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "source_port": 1234,
        "destination_port": 443,
        "protocol": "TCP",
        "event_type": "connection",
        "shell_command": "not allowed",
    }

    with pytest.raises(ValueError, match="unexpected fields"):
        normalize_network_event(event)


@pytest.mark.parametrize("value", ["not-an-ip", "", 123])
def test_rejects_invalid_source_ip(value):
    event = {
        "timestamp": "2026-10-15T10:30:00Z",
        "source_ip": value,
        "destination_ip": "192.0.2.20",
        "source_port": 1234,
        "destination_port": 443,
        "protocol": "TCP",
        "event_type": "connection",
    }

    with pytest.raises(ValueError, match="source_ip"):
        normalize_network_event(event)


@pytest.mark.parametrize("timestamp", [
    "not-a-timestamp",
    "2026-10-15T10:30:00",
])
def test_rejects_invalid_or_timezone_naive_timestamp(timestamp):
    event = {
        "timestamp": timestamp,
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "source_port": 1234,
        "destination_port": 443,
        "protocol": "TCP",
        "event_type": "connection",
    }

    with pytest.raises(ValueError, match="timestamp"):
        normalize_network_event(event)


@pytest.mark.parametrize("port", [-1, 65536, True, "443", None])
def test_rejects_invalid_tcp_ports(port):
    event = {
        "timestamp": "2026-10-15T10:30:00Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "source_port": port,
        "destination_port": 443,
        "protocol": "TCP",
        "event_type": "connection",
    }

    with pytest.raises(ValueError, match="source_port"):
        normalize_network_event(event)


def test_rejects_unsupported_protocol():
    event = {
        "timestamp": "2026-10-15T10:30:00Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "source_port": 1234,
        "destination_port": 443,
        "protocol": "TELNET",
        "event_type": "connection",
    }

    with pytest.raises(ValueError, match="unsupported protocol"):
        normalize_network_event(event)


def test_rejects_ports_for_icmp():
    event = {
        "timestamp": "2026-10-15T10:30:00Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "source_port": 1234,
        "protocol": "ICMP",
        "event_type": "echo_request",
    }

    with pytest.raises(ValueError, match="not applicable"):
        normalize_network_event(event)


def test_rejects_blank_event_type():
    event = {
        "timestamp": "2026-10-15T10:30:00Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "source_port": 1234,
        "destination_port": 443,
        "protocol": "TCP",
        "event_type": "   ",
    }

    with pytest.raises(ValueError, match="event_type"):
        normalize_network_event(event)


def test_rejects_missing_tcp_port():
    event = {
        "timestamp": "2026-10-15T10:30:00Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "source_port": 1234,
        "protocol": "TCP",
        "event_type": "connection",
    }

    with pytest.raises(ValueError, match="missing required fields"):
        normalize_network_event(event)


@pytest.mark.parametrize("port", [-1, 65536, True, "443", None])
def test_rejects_invalid_tcp_destination_port(port):
    event = {
        "timestamp": "2026-10-15T10:30:00Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "source_port": 1234,
        "destination_port": port,
        "protocol": "TCP",
        "event_type": "connection",
    }

    with pytest.raises(ValueError, match="destination_port"):
        normalize_network_event(event)
