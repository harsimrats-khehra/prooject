
# SecureHTTPScope
# Rule-Based TLS Security Analysis Engine


DEPRECATED_TLS_VERSIONS = {
    "0x0300": "SSL 3.0",
    "0x0301": "TLS 1.0",
    "0x0302": "TLS 1.1"
}



# Clearly weak cipher suites:
# NULL encryption, export-grade encryption, RC4, DES and 3DES.
WEAK_CIPHER_SUITES = {
    "0x0000",
    "0x0001",
    "0x0002",
    "0x0003",
    "0x0004",
    "0x0005",
    "0x0006",
    "0x0008",
    "0x0009",
    "0x000a"
}


# Legacy/deprecated cipher suites:
# Older CBC-based AES and IDEA suites.
LEGACY_CIPHER_SUITES = {
    "0x0007",
    "0x002f",
    "0x0035",
    "0x003c",
    "0x003d"
}

# TLS 1.2 cipher suites using static RSA key exchange.
# These do not provide Forward Secrecy.
STATIC_RSA_CIPHER_SUITES = {
    "0x0005",
    "0x000a",
    "0x002f",
    "0x0035",
    "0x003c",
    "0x003d",
    "0x009c",
    "0x009d"
}




def create_finding(
    rule_id,
    severity,
    title,
    description,
    evidence,
    recommendation,
    connection_id
):
    """
    Create a standardized security finding.
    """

    return {
        "rule_id": rule_id,
        "severity": severity,
        "title": title,
        "description": description,
        "evidence": evidence,
        "recommendation": recommendation,
        "connection_id": connection_id
    }


def analyze_connection(connection):
    """
    Analyze one connection against TLS security rules.

    Returns a list of security findings.
    """

    findings = []

    connection_id = connection.get("connection_id", "Unknown")

    client_versions = set(
        connection.get("client_offered_versions", [])
    )

    server_versions = set(
        connection.get("server_selected_versions", [])
    )

    client_ciphers = set(
        connection.get("client_offered_ciphers", [])
    )

    server_ciphers = set(
        connection.get("server_selected_ciphers", [])
    )

    client_hello_count = connection.get("client_hello_count", 0)

    server_hello_count = connection.get("server_hello_count", 0)

    # Exclude GREASE values from version evaluation.
    client_versions = {
        version for version in client_versions
        if version.lower() != "0xdada"
    }

    server_versions = {
        version for version in server_versions
        if version.lower() != "0xdada"
    }

    # TLS-001: Deprecated server-selected TLS version
    deprecated_selected_versions = [
        version for version in server_versions
        if version.lower() in DEPRECATED_TLS_VERSIONS
    ]

    if deprecated_selected_versions:

        names = [
            DEPRECATED_TLS_VERSIONS[version.lower()]
            for version in deprecated_selected_versions
        ]

        findings.append(
            create_finding(
                "TLS-001",
                "High",
                "Deprecated TLS version selected",
                "The server selected a deprecated TLS protocol version.",
                {
                    "selected_versions": deprecated_selected_versions,
                    "version_names": names
                },
                "Configure the server to support TLS 1.2 or TLS 1.3.",
                connection_id
            )
        )

    # TLS-002: Weak/deprecated selected cipher
    weak_selected_ciphers = [
        cipher for cipher in server_ciphers
        if cipher.lower() in WEAK_CIPHER_SUITES
    ]

    if weak_selected_ciphers:

        findings.append(
            create_finding(
                "TLS-002",
                "High",
                "Weak cipher suite selected",
                "The server selected a cipher suite classified as weak or deprecated.",
                {
                    "selected_ciphers": weak_selected_ciphers
                },
                "Disable weak cipher suites and prefer modern authenticated encryption.",
                connection_id
            )
        )
        
    # TLS-006: Legacy cipher suite selected
    legacy_selected_ciphers = [
        cipher for cipher in server_ciphers
        if cipher.lower() in LEGACY_CIPHER_SUITES
    ]

    if legacy_selected_ciphers:

        findings.append(
            create_finding(
                "TLS-006",
                "Medium",
                "Legacy cipher suite selected",
                "The server selected a deprecated or legacy cipher suite.",
                {
                    "selected_ciphers": legacy_selected_ciphers
                },
                "Prefer modern TLS 1.2 or TLS 1.3 cipher suites using authenticated encryption such as AES-GCM or ChaCha20-Poly1305.",
                connection_id
            )
        )

    # TLS-007: Static RSA key exchange detected
    # Only evaluate this rule when TLS 1.2 was selected.
    tls_12_selected = "0x0303" in {
        version.lower() for version in server_versions
    }

    static_rsa_ciphers = [
        cipher for cipher in server_ciphers
        if cipher.lower() in STATIC_RSA_CIPHER_SUITES
    ]

    if tls_12_selected and static_rsa_ciphers:

        findings.append(
            create_finding(
                "TLS-007",
                "Medium",
                "Forward Secrecy not provided",
                "The selected TLS 1.2 cipher suite uses static RSA key exchange, which does not provide Forward Secrecy.",
                {
                    "selected_version": "TLS 1.2",
                    "selected_ciphers": static_rsa_ciphers
                },
                "Prefer ECDHE-based cipher suites that provide Forward Secrecy.",
                connection_id
            )
        )



    # TLS-003: Client offers only deprecated TLS versions
    if client_versions and all(
        version.lower() in DEPRECATED_TLS_VERSIONS
        for version in client_versions
    ):

        findings.append(
            create_finding(
                "TLS-003",
                "Medium",
                "Client supports only deprecated TLS versions",
                "The observed ClientHello advertises only deprecated TLS versions.",
                {
                    "offered_versions": sorted(client_versions)
                },
                "Upgrade the client TLS configuration to support TLS 1.2 or TLS 1.3.",
                connection_id
            )
        )

    
    # TLS-004: ClientHello observed but no ServerHello
    # Do not apply this conventional TLS rule to QUIC connections.
    quic_detected = connection.get("quic_detected", False)

    if (
        client_hello_count > 0
        and server_hello_count == 0
        and not quic_detected
    ):

        findings.append(
            create_finding(
                "TLS-004",
                "Informational",
                "ServerHello not observed",
                "A ClientHello was observed, but no corresponding ServerHello was extracted in this conventional TLS stream.",
                {
                    "client_hello_observations": client_hello_count,
                    "server_hello_observations": server_hello_count
                },
                "Inspect the complete capture before concluding that the TLS handshake failed.",
                connection_id
            )
        )


    # TLS-005: Incomplete TLS negotiation metadata
    if client_hello_count > 0 and server_hello_count > 0:

        if not server_versions or not server_ciphers:

            findings.append(
                create_finding(
                    "TLS-005",
                    "Informational",
                    "TLS negotiation metadata incomplete",
                    "Handshake observations exist, but selected TLS version or cipher information is unavailable.",
                    {
                        "server_selected_versions": sorted(server_versions),
                        "server_selected_ciphers": sorted(server_ciphers)
                    },
                    "Inspect the raw handshake records and capture completeness.",
                    connection_id
                )
            )

    return findings


def analyze_connections(connections):
    """
    Analyze all extracted connections.

    Returns all findings generated by the rule engine.
    """

    all_findings = []

    for connection in connections:

        findings = analyze_connection(connection)

        all_findings.extend(findings)

    return all_findings
