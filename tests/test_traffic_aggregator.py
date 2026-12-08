
import pytest

from analyzer.traffic_aggregator import (
    aggregate_traffic_windows,
    ML_FEATURE_COLUMNS,
)


def make_packet(**overrides):
    """Create a controlled packet for aggregator testing."""

    packet = {
        "frame.time_epoch": "1000",
        "frame.len": "100",
        "frame.protocols": "eth:ip:tcp",
        "ip.src": "192.168.1.10",
        "ip.dst": "8.8.8.8",
        "tcp.srcport": "50000",
        "tcp.dstport": "443",
        "tcp.stream": "0",
        "udp.stream": None,
        "tls.handshake.type": None,
        "tls.handshake.random": None,
        "tls.alert_message.level": None,
    }

    packet.update(overrides)
    return packet


def test_aggregator_returns_exact_nine_ml_features():
    packets = [
        make_packet(),
        make_packet(**{
            "frame.time_epoch": "1005",
            "frame.len": "200",
            "ip.dst": "1.1.1.1",
        }),
    ]

    result = aggregate_traffic_windows(packets)

    assert result["success"] is True
    assert result["total_windows"] == 1

    features = result["windows"][0]["features"]

    assert list(features.keys()) == ML_FEATURE_COLUMNS
    assert len(features) == 9


def test_aggregator_calculates_basic_traffic_statistics():
    packets = [
        make_packet(),
        make_packet(**{
            "frame.time_epoch": "1005",
            "frame.len": "200",
            "ip.dst": "1.1.1.1",
        }),
    ]

    result = aggregate_traffic_windows(packets)
    features = result["windows"][0]["features"]

    assert features["duration"] == 10.0
    assert features["total_packets"] == 2
    assert features["total_bytes"] == 300
    assert features["avg_packet_size"] == 150.0
    assert features["packets_per_second"] == 0.2
    assert features["bytes_per_second"] == 30.0
    assert features["unique_destinations"] == 2


def test_aggregator_groups_packets_into_ten_second_windows():
    packets = [
        make_packet(**{"frame.time_epoch": "1000"}),
        make_packet(**{"frame.time_epoch": "1009.9"}),
        make_packet(**{"frame.time_epoch": "1010"}),
        make_packet(**{"frame.time_epoch": "1020"}),
    ]

    result = aggregate_traffic_windows(packets)

    assert result["window_seconds"] == 10
    assert result["total_windows"] == 3

    assert [
        window["features"]["total_packets"]
        for window in result["windows"]
    ] == [2, 1, 1]


def test_tls_handshake_is_counted_once_for_retransmission():
    packets = [
        make_packet(**{
            "tls.handshake.type": "1",
            "tls.handshake.random": "client-random-1",
        }),
        make_packet(**{
            "frame.time_epoch": "1001",
            "tls.handshake.type": "1",
            "tls.handshake.random": "client-random-1",
        }),
    ]

    result = aggregate_traffic_windows(packets)
    features = result["windows"][0]["features"]

    assert features["tls_handshakes"] == 1


def test_missing_server_hello_is_not_counted_as_failure():
    packets = [
        make_packet(**{
            "tls.handshake.type": "1",
            "tls.handshake.random": "client-random-1",
        }),
    ]

    result = aggregate_traffic_windows(packets)
    features = result["windows"][0]["features"]

    assert features["tls_handshakes"] == 1
    assert features["failed_handshakes"] == 0


def test_fatal_alert_with_one_identifiable_attempt_counts_as_failure():
    packets = [
        make_packet(**{
            "tls.handshake.type": "1",
            "tls.handshake.random": "client-random-1",
        }),
        make_packet(**{
            "frame.time_epoch": "1001",
            "tls.alert_message.level": "2",
        }),
    ]

    result = aggregate_traffic_windows(packets)
    features = result["windows"][0]["features"]

    assert features["tls_handshakes"] == 1
    assert features["failed_handshakes"] == 1


def test_fatal_alert_with_multiple_attempts_is_ambiguous():
    packets = [
        make_packet(**{
            "tls.handshake.type": "1",
            "tls.handshake.random": "client-random-1",
        }),
        make_packet(**{
            "tls.handshake.type": "1",
            "tls.handshake.random": "client-random-2",
        }),
        make_packet(**{
            "tls.alert_message.level": "2",
        }),
    ]

    result = aggregate_traffic_windows(packets)
    window = result["windows"][0]

    assert window["features"]["failed_handshakes"] == 0
    assert window["quality"]["ambiguous_fatal_alert_connections"] == 1


def test_fatal_alert_with_unidentified_client_hello_is_not_confirmed():
    packets = [
        make_packet(**{
            "tls.handshake.type": "1",
            "tls.handshake.random": None,
        }),
        make_packet(**{
            "tls.alert_message.level": "2",
        }),
    ]

    result = aggregate_traffic_windows(packets)
    window = result["windows"][0]

    assert window["features"]["failed_handshakes"] == 0
    assert window["quality"]["unidentified_client_hellos"] == 1


def test_invalid_timestamp_packets_are_excluded_and_reported():
    packets = [
        make_packet(),
        make_packet(**{"frame.time_epoch": "invalid"}),
        make_packet(**{"frame.time_epoch": None}),
    ]

    result = aggregate_traffic_windows(packets)

    assert result["total_packets_received"] == 3
    assert result["total_packets_with_valid_timestamps"] == 1
    assert result["total_packets_without_valid_timestamps"] == 2
    assert result["total_windows"] == 1


def test_invalid_packet_sizes_are_reported():
    packets = [
        make_packet(),
        make_packet(**{"frame.len": "invalid"}),
        make_packet(**{"frame.len": None}),
    ]

    result = aggregate_traffic_windows(packets)
    window = result["windows"][0]

    assert window["features"]["total_packets"] == 3
    assert window["features"]["total_bytes"] == 100
    assert window["quality"]["packets_with_valid_size"] == 1
    assert window["quality"]["packets_with_invalid_size"] == 2


def test_empty_packet_list_returns_no_windows():
    result = aggregate_traffic_windows([])

    assert result["success"] is True
    assert result["total_packets_received"] == 0
    assert result["total_windows"] == 0
    assert result["windows"] == []


def test_missing_destinations_are_reported():
    packets = [
        make_packet(),
        make_packet(**{
            "ip.dst": None,
            "ipv6.dst": None,
        }),
    ]

    result = aggregate_traffic_windows(packets)
    window = result["windows"][0]

    assert window["features"]["unique_destinations"] == 1
    assert window["quality"]["packets_without_destination"] == 1


def test_non_list_packets_raise_type_error():
    with pytest.raises(TypeError):
        aggregate_traffic_windows("invalid")


@pytest.mark.parametrize(
    "window_seconds",
    [0, -1, None, True, float("inf")],
)
def test_invalid_window_duration_raises_value_error(window_seconds):
    with pytest.raises(ValueError):
        aggregate_traffic_windows([], window_seconds=window_seconds)
