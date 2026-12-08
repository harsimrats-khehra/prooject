
from collections import defaultdict


def extract_features(packets):
    """
    Extract connection-level network and TLS features.
    """

    connections = defaultdict(list)

    # Step 1: Group packets by TCP or UDP stream
    for packet in packets:

        source_ip = packet.get("ip.src") or packet.get("ipv6.src")
        destination_ip = packet.get("ip.dst") or packet.get("ipv6.dst")

        if not source_ip or not destination_ip:
            continue

        tcp_stream = packet.get("tcp.stream")
        udp_stream = packet.get("udp.stream")

        if tcp_stream is not None:
            transport = "TCP"
            stream_id = tcp_stream

        elif udp_stream is not None:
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

    # Step 2: Extract features from each connection
    connection_features = []

    for connection_id, connection_packets in connections.items():

        timestamps = []
        packet_sizes = []

        client_hello_count = 0
        server_hello_count = 0

        client_offered_versions = set()
        server_selected_versions = set()

        client_offered_ciphers = set()
        server_selected_ciphers = set()

        server_names = set()
        server_random_values = set()

        quic_detected = False

        for packet in connection_packets:

            # Timestamp
            timestamp = packet.get("frame.time_epoch")

            if timestamp:
                try:
                    timestamps.append(float(timestamp))
                except ValueError:
                    pass

            # Packet length
            packet_length = packet.get("frame.len")

            if packet_length:
                try:
                    packet_sizes.append(int(packet_length))
                except ValueError:
                    pass

            # Handshake type
            handshake_type = packet.get("tls.handshake.type") or ""
            handshake_types = handshake_type.split(",")

            is_client_hello = "1" in handshake_types
            is_server_hello = "2" in handshake_types

            # ClientHello information
            if is_client_hello:

                client_hello_count += 1

                versions = packet.get(
                    "tls.handshake.extensions.supported_version"
                )

                if versions:
                    client_offered_versions.update(versions.split(","))

                else:
                    legacy_version = packet.get(
                        "tls.handshake.version"
                    )

                    if legacy_version:
                        client_offered_versions.add(legacy_version)

                ciphers = packet.get("tls.handshake.ciphersuite")

                if ciphers:
                    client_offered_ciphers.update(ciphers.split(","))

                sni = packet.get(
                    "tls.handshake.extensions_server_name"
                )

                if sni:
                    server_names.update(sni.split(","))

            # ServerHello information
            if is_server_hello:

                server_hello_count += 1

                selected_version = packet.get(
                    "tls.handshake.extensions.supported_version"
                )

                if selected_version:
                    server_selected_versions.update(
                        selected_version.split(",")
                    )

                else:
                    legacy_version = packet.get(
                        "tls.handshake.version"
                    )

                    if legacy_version:
                        server_selected_versions.add(legacy_version)

                selected_cipher = packet.get(
                    "tls.handshake.ciphersuite"
                )

                if selected_cipher:
                    server_selected_ciphers.update(
                        selected_cipher.split(",")
                    )

                # Extract ServerHello random value
                server_random = packet.get("tls.handshake.random")

                if server_random:
                    server_random_values.update(
                        server_random.split(",")
                    )

            # QUIC detection
            if packet.get("quic.present"):
                quic_detected = True

        # Step 3: Calculate connection statistics
        duration = 0.0

        if timestamps:
            duration = max(timestamps) - min(timestamps)

        first_packet = connection_packets[0]

        source_ip = (
            first_packet.get("ip.src")
            or first_packet.get("ipv6.src")
        )

        destination_ip = (
            first_packet.get("ip.dst")
            or first_packet.get("ipv6.dst")
        )

        source_port = (
            first_packet.get("tcp.srcport")
            or first_packet.get("udp.srcport")
        )

        destination_port = (
            first_packet.get("tcp.dstport")
            or first_packet.get("udp.dstport")
        )

        features = {
            "connection_id": str(connection_id),

            "transport_protocol": connection_id[0],

            "source_ip": source_ip,
            "destination_ip": destination_ip,

            "source_port": source_port,
            "destination_port": destination_port,

            "total_packets": len(connection_packets),
            "total_bytes": sum(packet_sizes),

            "average_packet_size": (
                sum(packet_sizes) / len(packet_sizes)
                if packet_sizes else 0
            ),

            "duration_seconds": round(duration, 6),

            "client_hello_count": client_hello_count,
            "server_hello_count": server_hello_count,

            "client_offered_versions": sorted(
                client_offered_versions
            ),

            "server_selected_versions": sorted(
                server_selected_versions
            ),

            "client_offered_ciphers": sorted(
                client_offered_ciphers
            ),

            "server_selected_ciphers": sorted(
                server_selected_ciphers
            ),

            "server_names": sorted(server_names),

            "server_random_values": sorted(server_random_values),

            "quic_detected": quic_detected,
        }

        connection_features.append(features)

    return connection_features
