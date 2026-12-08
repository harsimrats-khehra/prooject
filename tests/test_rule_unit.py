
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from analyzer.security_rules import analyze_connection


def make_connection(**overrides):

    connection = {
        "connection_id": "TEST-001",
        "client_offered_versions": ["0x0304", "0x0303"],
        "server_selected_versions": ["0x0304"],
        "client_offered_ciphers": ["0x1301", "0x1302"],
        "server_selected_ciphers": ["0x1302"],
        "client_hello_count": 1,
        "server_hello_count": 1,
        "server_names": ["example.com"]
    }

    connection.update(overrides)

    return connection


def test_deprecated_tls_version():

    connection = make_connection(
        server_selected_versions=["0x0301"]
    )

    findings = analyze_connection(connection)

    assert any(f["rule_id"] == "TLS-001" for f in findings)

    print("PASS: TLS-001 - Deprecated TLS version")


def test_weak_cipher():

    connection = make_connection(
        server_selected_ciphers=["0x0005"]
    )

    findings = analyze_connection(connection)

    assert any(f["rule_id"] == "TLS-002" for f in findings)

    print("PASS: TLS-002 - Weak cipher suite")

def test_legacy_cipher():

    connection = make_connection(
        server_selected_ciphers=["0x002f"]
    )

    findings = analyze_connection(connection)

    assert any(
        f["rule_id"] == "TLS-006"
        for f in findings
    )

    assert not any(
        f["rule_id"] == "TLS-002"
        for f in findings
    )

    print("PASS: TLS-006 - Legacy cipher suite")



def test_client_only_supports_old_tls():

    connection = make_connection(
        client_offered_versions=["0x0301"]
    )

    findings = analyze_connection(connection)

    assert any(f["rule_id"] == "TLS-003" for f in findings)

    print("PASS: TLS-003 - Only deprecated versions offered")


def test_missing_server_hello():

    connection = make_connection(
        server_hello_count=0,
        server_selected_versions=[],
        server_selected_ciphers=[]
    )

    findings = analyze_connection(connection)

    assert any(f["rule_id"] == "TLS-004" for f in findings)

    print("PASS: TLS-004 - Missing ServerHello")


def test_quic_missing_server_hello():

    connection = make_connection(
        server_hello_count=0,
        server_selected_versions=[],
        server_selected_ciphers=[],
        quic_detected=True
    )

    findings = analyze_connection(connection)

    assert not any(
        f["rule_id"] == "TLS-004"
        for f in findings
    )

    print("PASS: QUIC - No conventional TLS-004 false positive")


def test_incomplete_negotiation():

    connection = make_connection(
        server_selected_versions=[],
        server_selected_ciphers=[]
    )

    findings = analyze_connection(connection)

    assert any(f["rule_id"] == "TLS-005" for f in findings)

    print("PASS: TLS-005 - Incomplete negotiation")


def test_static_rsa_key_exchange():

    connection = make_connection(
        server_selected_versions=["0x0303"],
        server_selected_ciphers=["0x009c"]
    )

    findings = analyze_connection(connection)

    assert any(
        f["rule_id"] == "TLS-007"
        for f in findings
    )

    print("PASS: TLS-007 - Static RSA key exchange")


def test_tls13_no_static_rsa_finding():

    connection = make_connection(
        server_selected_versions=["0x0304"],
        server_selected_ciphers=["0x1301"]
    )

    findings = analyze_connection(connection)

    assert not any(
        f["rule_id"] == "TLS-007"
        for f in findings
    )

    print("PASS: TLS 1.3 - No incorrect static RSA finding")




if __name__ == "__main__":

    print("\n===== SECURITY RULE UNIT TESTS =====\n")

    test_deprecated_tls_version()
    test_weak_cipher()
    test_legacy_cipher()
    test_client_only_supports_old_tls()
    test_missing_server_hello()
    test_quic_missing_server_hello()
    test_incomplete_negotiation()
    test_static_rsa_key_exchange()
    test_tls13_no_static_rsa_finding()


    print("\nAll security rule tests passed!")
