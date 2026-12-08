
from analyzer.feature_extractor import extract_features, _analyze_tcp

def make_packet(**overrides):
    packet = {
        "frame.number": "1",
        "frame.time_epoch": "1000.0",
        "frame.len": "100",
        "frame.protocols": "eth:ethertype:ip:tcp",
        "ip.src": "192.168.1.10",
        "ip.dst": "8.8.8.8",
        "tcp.srcport": "50000",
        "tcp.dstport": "443",
        "tcp.stream": "1",
        "tcp.flags.syn": "False",
        "tcp.flags.ack": "False",
        "tcp.flags.fin": "False",
        "tcp.flags.reset": "False",
        "tcp.analysis.retransmission": None,
        "tcp.analysis.duplicate_ack": None,
    }
    packet.update(overrides)
    return packet


def test_extracts_connection():
    connections = extract_features([make_packet()])

    assert len(connections) == 1
    assert connections[0]["transport_protocol"] == "TCP"
    assert connections[0]["total_packets"] == 1
    assert connections[0]["total_bytes"] == 100


def test_extracts_tcp_flags():
    packets = [
        make_packet(**{
            "frame.number": "1",
            "tcp.flags.syn": "True",
        }),
        make_packet(**{
            "frame.number": "2",
            "tcp.flags.syn": "True",
            "tcp.flags.ack": "True",
        }),
        make_packet(**{
            "frame.number": "3",
            "tcp.flags.fin": "True",
        }),
        make_packet(**{
            "frame.number": "4",
            "tcp.flags.reset": "True",
        }),
    ]

    connections = extract_features(packets)

    assert len(connections) == 1
    connection = connections[0]

    assert connection["total_packets"] == 4


def test_extracts_connection_duration():
    packets = [
        make_packet(**{
            "frame.number": "1",
            "frame.time_epoch": "1000.0",
        }),
        make_packet(**{
            "frame.number": "2",
            "frame.time_epoch": "1005.0",
        }),
    ]

    connections = extract_features(packets)

    assert connections[0]["duration_seconds"] == 5.0


def test_extracts_packet_sizes():
    packets = [
        make_packet(**{
            "frame.number": "1",
            "frame.len": "100",
        }),
        make_packet(**{
            "frame.number": "2",
            "frame.len": "300",
        }),
    ]

    connections = extract_features(packets)

    assert connections[0]["total_bytes"] == 400
    assert connections[0]["average_packet_size"] == 200.0


def test_empty_packet_list():
    assert extract_features([]) == []


def test_tcp_three_way_handshake():
    packets = [
        make_packet(**{
            "frame.number": "1",
            "tcp.flags.syn": "True",
        }),
        make_packet(**{
            "frame.number": "2",
            "ip.src": "8.8.8.8",
            "ip.dst": "192.168.1.10",
            "tcp.srcport": "443",
            "tcp.dstport": "50000",
            "tcp.flags.syn": "True",
            "tcp.flags.ack": "True",
        }),
        make_packet(**{
            "frame.number": "3",
            "tcp.flags.ack": "True",
        }),
    ]

    result = _analyze_tcp(packets)

    assert result["tcp_syn_count"] == 2
    assert result["tcp_syn_ack_count"] == 1
    assert result["tcp_handshake_status"] == "complete"


def test_tcp_incomplete_handshake():
    packets = [
        make_packet(**{
            "tcp.flags.syn": "True",
        })
    ]

    result = _analyze_tcp(packets)

    assert result["tcp_handshake_status"] == "incomplete"


def test_tcp_retransmission_and_duplicate_ack():
    packets = [
        make_packet(**{
            "tcp.analysis.retransmission": "True",
        }),
        make_packet(**{
            "frame.number": "2",
            "tcp.analysis.duplicate_ack": "True",
        }),
    ]

    result = _analyze_tcp(packets)

    assert result["tcp_retransmission_count"] == 1
    assert result["tcp_duplicate_ack_count"] == 1


def test_tcp_graceful_close_observed():
    packets = [
        make_packet(**{
            "tcp.flags.fin": "True",
        }),
        make_packet(**{
            "frame.number": "2",
            "ip.src": "8.8.8.8",
            "ip.dst": "192.168.1.10",
            "tcp.srcport": "443",
            "tcp.dstport": "50000",
            "tcp.flags.fin": "True",
        }),
    ]

    result = _analyze_tcp(packets)

    assert result["tcp_fin_count"] == 2
    assert result["tcp_termination_status"] == "graceful_close_observed"


def test_tcp_reset_observed():
    packets = [
        make_packet(**{
            "tcp.flags.reset": "True",
        })
    ]

    result = _analyze_tcp(packets)

    assert result["tcp_reset_count"] == 1
    assert result["tcp_termination_status"] == "reset_observed"


def test_tls_13_server_hello_version_provenance():
    packet = make_packet(**{
        "frame.protocols": "eth:ethertype:ip:tcp:tls",
        "tls.handshake.type": "2",
        "tls.handshake.version": "0x0303",
        "tls.handshake.extensions.supported_version": "0x0304",
        "tls.handshake.ciphersuite": "0x1301",
        "tls.handshake.random": "server-random-1",
    })

    connections = extract_features([packet])

    assert len(connections) == 1

    connection = connections[0]

    assert connection["server_selected_versions"] == ["0x0304"]
    assert connection["server_legacy_versions"] == ["0x0303"]
    assert connection["server_supported_version_extension_observed"] is True


def test_tls_12_server_hello_legacy_version():
    packet = make_packet(**{
        "frame.protocols": "eth:ethertype:ip:tcp:tls",
        "tls.handshake.type": "2",
        "tls.handshake.version": "0x0303",
        "tls.handshake.ciphersuite": "0x002f",
        "tls.handshake.random": "server-random-2",
    })

    connections = extract_features([packet])

    assert len(connections) == 1

    connection = connections[0]

    assert connection["server_selected_versions"] == []
    assert connection["server_legacy_versions"] == ["0x0303"]
    assert connection["server_supported_version_extension_observed"] is False
