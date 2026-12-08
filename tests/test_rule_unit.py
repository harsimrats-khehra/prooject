
import pytest

from analyzer.security_rules import analyze_connection


def make_connection(**overrides):
    """Create a controlled connection for rule testing."""

    connection = {
        "connection_id": "test-connection",
        "transport_protocol": "TCP",
        "client_hello_count": 1,
        "server_hello_count": 1,
        "client_offered_versions": ["0x0304", "0x0303"],
        "server_selected_versions": ["0x0304"],
        "client_offered_ciphers": ["0x1301"],
        "server_selected_ciphers": ["0x1301"],
        "quic_detected": False,
    }

    connection.update(overrides)

    return connection


def rule_ids(connection):
    return {
        finding["rule_id"]
        for finding in analyze_connection(connection)
    }


def test_tls_001_deprecated_server_version():
    connection = make_connection(
        server_selected_versions=["0x0301"]
    )

    assert "TLS-001" in rule_ids(connection)


def test_tls_002_weak_cipher():
    connection = make_connection(
        server_selected_ciphers=["0x000a"]
    )

    assert "TLS-002" in rule_ids(connection)


def test_tls_003_client_only_deprecated_versions():
    connection = make_connection(
        client_offered_versions=["0x0301", "0x0302"]
    )

    assert "TLS-003" in rule_ids(connection)


def test_tls_004_server_hello_not_observed():
    connection = make_connection(
        server_hello_count=0,
        transport_protocol="TCP",
    )

    findings = analyze_connection(connection)

    finding = next(
        item for item in findings
        if item["rule_id"] == "TLS-004"
    )

    assert finding["severity"] == "Informational"
    assert finding["evidence"]["handshake_failure_confirmed"] is False


def test_tls_004_does_not_flag_quic():
    connection = make_connection(
        server_hello_count=0,
        transport_protocol="UDP",
        quic_detected=True,
    )

    assert "TLS-004" not in rule_ids(connection)


def test_tls_005_missing_selected_metadata():
    connection = make_connection(
        server_selected_versions=[],
        server_selected_ciphers=[],
    )

    assert "TLS-005" in rule_ids(connection)


def test_tls_006_legacy_cipher():
    connection = make_connection(
        server_selected_ciphers=["0x002f"]
    )

    assert "TLS-006" in rule_ids(connection)


def test_tls_007_static_rsa_tls_12():
    connection = make_connection(
        server_selected_versions=["0x0303"],
        server_selected_ciphers=["0x002f"],
    )

    assert "TLS-007" in rule_ids(connection)


def test_tls_007_detects_static_rsa_using_tls_12_legacy_evidence():
    connection = make_connection(
        server_selected_versions=[],
        server_legacy_versions=["0x0303"],
        server_supported_version_extension_observed=False,
        server_selected_ciphers=["0x002f"],
    )

    assert "TLS-007" in rule_ids(connection)


def test_tls_007_does_not_flag_tls_13_static_rsa_legacy_value():
    connection = make_connection(
        server_selected_versions=["0x0304"],
        server_legacy_versions=["0x0303"],
        server_supported_version_extension_observed=True,
        server_selected_ciphers=["0x002f"],
    )

    assert "TLS-007" not in rule_ids(connection)



def test_tls_007_does_not_flag_tls_13_legacy_version():
    connection = make_connection(
        server_selected_versions=["0x0304"],
        server_selected_ciphers=["0x002f"],
    )

    assert "TLS-007" not in rule_ids(connection)


def test_tls_007_requires_server_hello():
    connection = make_connection(
        server_hello_count=0,
        server_selected_versions=["0x0303"],
        server_selected_ciphers=["0x002f"],
    )

    assert "TLS-007" not in rule_ids(connection)


def test_normal_tls_connection_has_no_findings():
    connection = make_connection()

    assert analyze_connection(connection) == []
