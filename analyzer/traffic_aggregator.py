
from collections import defaultdict
from datetime import datetime, timezone
import math


# Default aggregation window (seconds).
# This is configurable and must be aligned with the ML training window later.
DEFAULT_WINDOW_SECONDS = 10

# Exact feature order expected by the ML model.
ML_FEATURE_COLUMNS = [
    "duration",
    "total_packets",
    "total_bytes",
    "avg_packet_size",
    "packets_per_second",
    "bytes_per_second",
    "tls_handshakes",
    "failed_handshakes",
    "unique_destinations",
]

def _parse_timestamp(value):
    """
    Convert a packet timestamp into Unix seconds.

    Returns None if the timestamp is missing or invalid.
    """

    if value is None:
        return None

    try:
        timestamp = float(value)

        if not math.isfinite(timestamp):
            return None

        return timestamp

    except (TypeError, ValueError):
        return None


def _parse_packet_size(value):
    """
    Convert packet length into a non-negative integer.
    """

    if value is None:
        return None

    try:
        size = int(value)

        if size < 0:
            return None

        return size

    except (TypeError, ValueError):
        return None


def _get_destination(packet):
    """
    Get the destination IPv4 or IPv6 address.
    """

    return packet.get("ip.dst") or packet.get("ipv6.dst")


def _group_packets_into_windows(packets, window_seconds):
    """
    Group packets into fixed-duration windows.

    The first valid packet timestamp is the capture reference.
    Each subsequent packet is assigned to a window based
    on elapsed time from that reference.

    Returns:
        windows: Dictionary mapping window index to packets.
        invalid_timestamp_count: Number of packets excluded
                                 because their timestamps were invalid.
    """

    if not isinstance(window_seconds, (int, float)):
        raise ValueError("Window duration must be numeric.")

    if isinstance(window_seconds, bool) or window_seconds <= 0:
        raise ValueError("Window duration must be positive.")

    windows = defaultdict(list)
    invalid_timestamp_count = 0

    # Parse timestamps first.
    timestamped_packets = []

    for packet in packets:
        timestamp = _parse_timestamp(
            packet.get("frame.time_epoch")
        )

        if timestamp is None:
            invalid_timestamp_count += 1
            continue

        timestamped_packets.append((timestamp, packet))

    if not timestamped_packets:
        return {}, invalid_timestamp_count

    # Use the first observed timestamp as the reference.
    reference_time = min(
        timestamp for timestamp, _ in timestamped_packets
    )

    # Assign each packet to its corresponding window.
    for timestamp, packet in timestamped_packets:
        elapsed_time = timestamp - reference_time

        window_index = int(
            elapsed_time // window_seconds
        )

        windows[window_index].append(packet)

    return dict(windows), invalid_timestamp_count

def _calculate_window_statistics(window_packets, window_seconds):
    """
    Calculate basic traffic statistics for one window.
    """

    total_packets = len(window_packets)

    valid_sizes = [
        size
        for packet in window_packets
        if (size := _parse_packet_size(packet.get("frame.len"))) is not None
    ]

    total_bytes = sum(valid_sizes)

    avg_packet_size = (
        total_bytes / len(valid_sizes)
        if valid_sizes
        else 0.0
    )

    packets_per_second = total_packets / window_seconds

    bytes_per_second = total_bytes / window_seconds

    destinations = {
        destination
        for packet in window_packets
        if (destination := _get_destination(packet))
    }

    return {
        "duration": float(window_seconds),
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "avg_packet_size": avg_packet_size,
        "packets_per_second": packets_per_second,
        "bytes_per_second": bytes_per_second,
        "unique_destinations": len(destinations),
    }

def _split_field_values(value):
    """Split comma-separated TShark field values."""

    if not value:
        return []

    return [
        item.strip()
        for item in str(value).split(",")
        if item.strip()
    ]


def _get_packet_connection_id(packet):
    """
    Identify a TCP or UDP stream.

    Use endpoint information as a fallback when stream IDs
    are unavailable.
    """

    tcp_stream = packet.get("tcp.stream")

    if tcp_stream is not None:
        return ("TCP", str(tcp_stream))

    udp_stream = packet.get("udp.stream")

    if udp_stream is not None:
        return ("UDP", str(udp_stream))

    source = (
        packet.get("ip.src")
        or packet.get("ipv6.src")
    )

    destination = (
        packet.get("ip.dst")
        or packet.get("ipv6.dst")
    )

    source_port = (
        packet.get("tcp.srcport")
        or packet.get("udp.srcport")
    )

    destination_port = (
        packet.get("tcp.dstport")
        or packet.get("udp.dstport")
    )

    if not all((source, destination, source_port, destination_port)):
        return None

    return (
        "ENDPOINTS",
        str(source),
        str(source_port),
        str(destination),
        str(destination_port),
    )

def _count_tls_handshakes(window_packets):
    """
    Count distinct ClientHello attempts and conservatively
    confirmed failures within one traffic window.

    A fatal TLS alert is associated with an attempt only when
    exactly one identifiable ClientHello exists for that
    connection in the same window.

    Missing ServerHello alone is never considered a failure.
    """

    connection_data = defaultdict(
        lambda: {
            "client_hellos": set(),
            "unidentified_client_hellos": 0,
            "fatal_alert_observed": False,
        }
    )

    for packet in window_packets:
        connection_id = _get_packet_connection_id(packet)

        if connection_id is None:
            continue

        data = connection_data[connection_id]

        handshake_types = _split_field_values(
            packet.get("tls.handshake.type")
        )

        handshake_randoms = _split_field_values(
            packet.get("tls.handshake.random")
        )

        # Count identifiable ClientHello attempts.
        if "1" in handshake_types:
            if handshake_randoms:
                for random_value in handshake_randoms:
                    data["client_hellos"].add(random_value)
            else:
                # Do not guess whether this is a retransmission.
                data["unidentified_client_hellos"] += 1

        # TLS alert level 2 means fatal.
        alert_levels = _split_field_values(
            packet.get("tls.alert_message.level")
        )

        if any(
            level.strip().lower() in {"2", "fatal"}
            for level in alert_levels
        ):
            data["fatal_alert_observed"] = True

    tls_handshakes = 0
    failed_handshakes = 0
    unidentified_hello_count = 0
    ambiguous_failure_count = 0

    for data in connection_data.values():
        attempt_count = len(data["client_hellos"])

        tls_handshakes += attempt_count
        unidentified_hello_count += (
            data["unidentified_client_hellos"]
        )

        if data["fatal_alert_observed"]:
            if attempt_count == 1 and data["unidentified_client_hellos"] == 0:
                failed_handshakes += 1

            elif attempt_count > 0 or data["unidentified_client_hellos"] > 0:
                ambiguous_failure_count += 1

    return {
        "tls_handshakes": tls_handshakes,
        "failed_handshakes": failed_handshakes,
        "unidentified_client_hellos": unidentified_hello_count,
        "ambiguous_fatal_alert_connections": ambiguous_failure_count,
    }

def aggregate_traffic_windows(
    packets,
    window_seconds=DEFAULT_WINDOW_SECONDS,
):
    """
    Aggregate packet records into fixed-duration traffic windows.

    Returns:
        A dictionary containing:
        - ML features for every window
        - Data-quality information
        - Overall aggregation metadata

    The features dictionary contains exactly the nine ML features.
    """

    if not isinstance(packets, list):
        raise TypeError("Packets must be provided as a list.")

    if (
        isinstance(window_seconds, bool)
        or not isinstance(window_seconds, (int, float))
        or not math.isfinite(window_seconds)
        or window_seconds <= 0
    ):
        raise ValueError("Window duration must be a positive finite number.")

    windows, invalid_timestamp_count = (
        _group_packets_into_windows(packets, window_seconds)
    )

    valid_timestamps = [
        _parse_timestamp(packet.get("frame.time_epoch"))
        for packet in packets
    ]

    valid_timestamps = [
        timestamp
        for timestamp in valid_timestamps
        if timestamp is not None
    ]

    reference_time = (
        min(valid_timestamps)
        if valid_timestamps
        else None
    )

    results = []

    for window_index in sorted(windows):
        window_packets = windows[window_index]

        statistics = _calculate_window_statistics(
            window_packets,
            window_seconds,
        )

        handshake_statistics = _count_tls_handshakes(
            window_packets
        )

        # Keep only the exact nine ML features.
        features = {
            "duration": statistics["duration"],
            "total_packets": statistics["total_packets"],
            "total_bytes": statistics["total_bytes"],
            "avg_packet_size": statistics["avg_packet_size"],
            "packets_per_second": statistics["packets_per_second"],
            "bytes_per_second": statistics["bytes_per_second"],
            "tls_handshakes": handshake_statistics["tls_handshakes"],
            "failed_handshakes": handshake_statistics["failed_handshakes"],
            "unique_destinations": statistics["unique_destinations"],
        }

        # Quality information is separate from ML input.
        valid_size_count = sum(
            _parse_packet_size(packet.get("frame.len")) is not None
            for packet in window_packets
        )

        missing_destination_count = sum(
            _get_destination(packet) is None
            for packet in window_packets
        )

        quality = {
            "packets_with_valid_size": valid_size_count,
            "packets_with_invalid_size": (
                len(window_packets) - valid_size_count
            ),
            "packets_without_destination": missing_destination_count,
            "unidentified_client_hellos": (
                handshake_statistics["unidentified_client_hellos"]
            ),
            "ambiguous_fatal_alert_connections": (
                handshake_statistics["ambiguous_fatal_alert_connections"]
            ),
        }

        window_start = (
            reference_time + window_index * window_seconds
        )

        results.append({
            "window_index": window_index,
            "window_start_epoch": window_start,
            "window_end_epoch": window_start + window_seconds,
            "features": features,
            "quality": quality,
        })

    return {
        "success": True,
        "window_seconds": window_seconds,
        "total_packets_received": len(packets),
        "total_packets_with_valid_timestamps": (
            len(packets) - invalid_timestamp_count
        ),
        "total_packets_without_valid_timestamps": invalid_timestamp_count,
        "total_windows": len(results),
        "windows": results,
    }


