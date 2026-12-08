
from collections import defaultdict


def _flag_is_set(value):
    """Handle TShark boolean and numeric flag representations."""

    if value is None:
        return False

    true_values = {"1", "true", "yes"}

    return any(
        item.strip().lower() in true_values
        for item in str(value).split(",")
    )


def _get_endpoint(packet, source=True):
    """Return an IP/port endpoint from a packet."""

    if source:
        ip = packet.get("ip.src") or packet.get("ipv6.src")
        port = packet.get("tcp.srcport") or packet.get("udp.srcport")
    else:
        ip = packet.get("ip.dst") or packet.get("ipv6.dst")
        port = packet.get("tcp.dstport") or packet.get("udp.dstport")

    return ip, port


def _split_values(value):
    """Convert comma-separated TShark values into a clean list."""

    if not value:
        return []

    return [
        item.strip()
        for item in str(value).split(",")
        if item.strip()
    ]


def _message_identity(packet, prefix):
    """
    Create an identity for a TLS Hello observation.

    Handshake random is preferred for deduplication.
    Frame number is used as a fallback.
    """

    random_values = _split_values(
        packet.get("tls.handshake.random")
    )

    if random_values:
        return {
            f"{prefix}:random:{value}"
            for value in random_values
        }

    frame_number = packet.get("frame.number")

    if frame_number:
        return {f"{prefix}:frame:{frame_number}"}

    return {f"{prefix}:unknown"}


def _analyze_tcp(connection_packets):
    """Analyze TCP handshake, termination and reliability observations."""

    syn_count = 0
    syn_ack_count = 0
    fin_count = 0
    rst_count = 0
    retransmission_count = 0
    duplicate_ack_count = 0

    initial_syn_direction = None
    syn_ack_observed = False
    tcp_handshake_complete = False

    fin_directions = set()

    for packet in connection_packets:

        source = _get_endpoint(packet, source=True)
        destination = _get_endpoint(packet, source=False)

        syn = _flag_is_set(packet.get("tcp.flags.syn"))
        ack = _flag_is_set(packet.get("tcp.flags.ack"))
        fin = _flag_is_set(packet.get("tcp.flags.fin"))
        rst = _flag_is_set(packet.get("tcp.flags.reset"))

        retransmission = _flag_is_set(
            packet.get("tcp.analysis.retransmission")
        )

        duplicate_ack = _flag_is_set(
            packet.get("tcp.analysis.duplicate_ack")
        )

        if syn:
            syn_count += 1

        if syn and ack:
            syn_ack_count += 1

        if fin:
            fin_count += 1
            fin_directions.add((source, destination))

        if rst:
            rst_count += 1

        if retransmission:
            retransmission_count += 1

        if duplicate_ack:
            duplicate_ack_count += 1

        if syn and not ack and initial_syn_direction is None:
            initial_syn_direction = (source, destination)

        elif (
            syn
            and ack
            and initial_syn_direction is not None
            and (source, destination)
            == (
                initial_syn_direction[1],
                initial_syn_direction[0],
            )
        ):
            syn_ack_observed = True

        elif (
            ack
            and not syn
            and not fin
            and not rst
            and syn_ack_observed
            and initial_syn_direction is not None
            and (source, destination) == initial_syn_direction
        ):
            tcp_handshake_complete = True

    if tcp_handshake_complete:
        handshake_status = "complete"
    elif initial_syn_direction is not None:
        handshake_status = "incomplete"
    else:
        handshake_status = "not_observed"

    if rst_count:
        termination_status = "reset_observed"
    elif len(fin_directions) >= 2:
        termination_status = "graceful_close_observed"
    elif fin_count:
        termination_status = "partial_close_observed"
    else:
        termination_status = "termination_not_observed"

    return {
        "tcp_syn_count": syn_count,
        "tcp_syn_ack_count": syn_ack_count,
        "tcp_fin_count": fin_count,
        "tcp_reset_count": rst_count,
        "tcp_retransmission_count": retransmission_count,
        "tcp_duplicate_ack_count": duplicate_ack_count,
        "tcp_handshake_status": handshake_status,
        "tcp_termination_status": termination_status,
    }


def extract_features(packets):
    """
    Extract connection-level network, TCP, TLS and QUIC features.

    Missing ServerHello observations are not treated as confirmed
    TLS handshake failures.

    ServerHello negotiated versions and legacy versions are stored
    separately to avoid misclassifying TLS 1.3 as TLS 1.2.
    """

    connections = defaultdict(list)

    # Step 1: Group packets by TCP or UDP stream.
    for packet in packets:

        source_ip = packet.get("ip.src") or packet.get("ipv6.src")
        destination_ip = packet.get("ip.dst") or packet.get("ipv6.dst")

        if not source_ip or not destination_ip:
            continue

        tcp_stream = packet.get("tcp.stream")
        udp_stream = packet.get("udp.stream")

        if tcp_stream is not None and tcp_stream != "":
            transport = "TCP"
            stream_id = tcp_stream

        elif udp_stream is not None and udp_stream != "":
            transport = "UDP"
            stream_id = udp_stream

        else:
            transport = "OTHER"
            stream_id = None

        source_port = packet.get("tcp.srcport") or packet.get("udp.srcport")
        destination_port = packet.get("tcp.dstport") or packet.get("udp.dstport")

        if stream_id is not None:
            connection_key = (transport, stream_id)

        else:
            endpoints = sorted([
                (source_ip, source_port),
                (destination_ip, destination_port)
            ])

            connection_key = (transport, *endpoints)

        connections[connection_key].append(packet)

    # Step 2: Extract features from each connection.
    connection_features = []

    for connection_id, connection_packets in connections.items():

        timestamps = []
        packet_sizes = []

        client_hello_ids = set()
        server_hello_ids = set()

        client_offered_versions = set()
        server_selected_versions = set()
        server_legacy_versions = set()

        # Tracks whether a ServerHello contained the
        # supported_versions extension.
        server_supported_version_extension_observed = False

        client_offered_ciphers = set()
        server_selected_ciphers = set()

        server_names = set()
        server_random_values = set()

        tls_alert_count = 0
        tls_alert_levels = set()
        tls_alert_descriptions = set()

        quic_detected = False
        quic_packet_count = 0
        quic_versions = set()

        # Step 3: Inspect packets in this connection.
        for packet in connection_packets:

            # Timestamp.
            timestamp = packet.get("frame.time_epoch")

            if timestamp:
                try:
                    timestamps.append(float(timestamp))
                except (ValueError, TypeError):
                    pass

            # Packet length.
            packet_length = packet.get("frame.len")

            if packet_length:
                try:
                    packet_sizes.append(int(packet_length))
                except (ValueError, TypeError):
                    pass

            # TLS handshake message types.
            handshake_types = _split_values(
                packet.get("tls.handshake.type")
            )

            is_client_hello = "1" in handshake_types
            is_server_hello = "2" in handshake_types

            # ClientHello.
            if is_client_hello:

                client_hello_ids.update(
                    _message_identity(packet, "client_hello")
                )

                versions = packet.get(
                    "tls.handshake.extensions.supported_version"
                )

                if versions:
                    client_offered_versions.update(
                        _split_values(versions)
                    )
                else:
                    legacy_version = packet.get(
                        "tls.handshake.version"
                    )

                    if legacy_version:
                        client_offered_versions.update(
                            _split_values(legacy_version)
                        )

                ciphers = packet.get("tls.handshake.ciphersuite")

                if ciphers:
                    client_offered_ciphers.update(
                        _split_values(ciphers)
                    )

                sni = packet.get(
                    "tls.handshake.extensions_server_name"
                )

                if sni:
                    server_names.update(_split_values(sni))

            # ServerHello.
            if is_server_hello:

                server_hello_ids.update(
                    _message_identity(packet, "server_hello")
                )

                # Explicit negotiated version, when available.
                selected_version = packet.get(
                    "tls.handshake.extensions.supported_version"
                )

                if selected_version:
                    server_supported_version_extension_observed = True

                    server_selected_versions.update(
                        _split_values(selected_version)
                    )

                # Preserve legacy version separately.
                legacy_version = packet.get(
                    "tls.handshake.version"
                )

                if legacy_version:
                    server_legacy_versions.update(
                        _split_values(legacy_version)
                    )

                selected_cipher = packet.get(
                    "tls.handshake.ciphersuite"
                )

                if selected_cipher:
                    server_selected_ciphers.update(
                        _split_values(selected_cipher)
                    )

                server_random = packet.get("tls.handshake.random")

                if server_random:
                    server_random_values.update(
                        _split_values(server_random)
                    )

            # TLS alerts.
            alert_level = packet.get("tls.alert_message.level")
            alert_description = packet.get("tls.alert_message.desc")

            if alert_level or alert_description:
                tls_alert_count += 1

                if alert_level:
                    tls_alert_levels.update(
                        _split_values(alert_level)
                    )

                if alert_description:
                    tls_alert_descriptions.update(
                        _split_values(alert_description)
                    )

            # QUIC metadata.
            if packet.get("quic.present"):
                quic_detected = True
                quic_packet_count += 1

                quic_version = packet.get("quic.version")

                if quic_version:
                    quic_versions.update(
                        _split_values(quic_version)
                    )

        # Step 4: Calculate connection statistics.
        duration = 0.0

        if timestamps:
            duration = max(timestamps) - min(timestamps)

        first_packet = connection_packets[0]

        source_ip, source_port = _get_endpoint(
            first_packet, source=True
        )

        destination_ip, destination_port = _get_endpoint(
            first_packet, source=False
        )

        total_bytes = sum(packet_sizes)

        client_hello_count = len(client_hello_ids)
        server_hello_count = len(server_hello_ids)

        # Step 5: Analyze TCP connections separately.
        tcp_features = {}

        if connection_id[0] == "TCP":
            tcp_features = _analyze_tcp(connection_packets)

        # Step 6: Build the connection record.
        features = {
            "connection_id": str(connection_id),

            "transport_protocol": connection_id[0],

            "source_ip": source_ip,
            "destination_ip": destination_ip,

            "source_port": source_port,
            "destination_port": destination_port,

            "total_packets": len(connection_packets),
            "total_bytes": total_bytes,

            "average_packet_size": (
                total_bytes / len(packet_sizes)
                if packet_sizes else 0
            ),

            "duration_seconds": round(duration, 6),

            "timestamp_count": len(timestamps),
            "packet_size_count": len(packet_sizes),

            "client_hello_count": client_hello_count,
            "server_hello_count": server_hello_count,

            "client_offered_versions": sorted(
                client_offered_versions
            ),

            "server_selected_versions": sorted(
                server_selected_versions
            ),

            "server_legacy_versions": sorted(
                server_legacy_versions
            ),

            "server_supported_version_extension_observed": (
                server_supported_version_extension_observed
            ),

            "client_offered_ciphers": sorted(
                client_offered_ciphers
            ),

            "server_selected_ciphers": sorted(
                server_selected_ciphers
            ),

            "server_names": sorted(server_names),

            "server_random_values": sorted(
                server_random_values
            ),

            "tls_alert_count": tls_alert_count,
            "tls_alert_levels": sorted(tls_alert_levels),
            "tls_alert_descriptions": sorted(
                tls_alert_descriptions
            ),

            "quic_detected": quic_detected,
            "quic_packet_count": quic_packet_count,
            "quic_versions": sorted(quic_versions),
        }

        features.update(tcp_features)

        connection_features.append(features)

    return connection_features
