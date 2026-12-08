
# SecureHTTPScope
# Rule-Based TLS Security Analysis Engine


DEPRECATED_TLS_VERSIONS = {
    "0x0300": "SSL 3.0",
    "0x0301": "TLS 1.0",
    "0x0302": "TLS 1.1",
}


# NULL, export-grade, RC4, DES and 3DES cipher suites.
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
    "0x000a",
}


# Legacy CBC-based AES and IDEA cipher suites.
LEGACY_CIPHER_SUITES = {
    "0x0007",
    "0x002f",
    "0x0035",
    "0x003c",
    "0x003d",
}


# TLS 1.2 static RSA key exchange cipher suites.
STATIC_RSA_CIPHER_SUITES = {
    "0x0005",
    "0x000a",
    "0x002f",
    "0x0035",
    "0x003c",
    "0x003d",
    "0x009c",
    "0x009d",
}


def _clean_values(values):
    """Normalize extracted values without modifying the source."""

    if values is None:
        return set()

    if isinstance(values, str):
        values = values.split(",")

    return {
        str(value).strip().lower()
        for value in values
        if value is not None and str(value).strip()
    }


def _is_grease(value):
    """Identify GREASE values."""

    try:
        number = int(value, 16)
    except (ValueError, TypeError):
        return False

    return (
        0 <= number <= 0xffff
        and (number & 0x0f0f) == 0x0a0a
        and ((number >> 8) & 0xff) == (number & 0xff)
    )


def create_finding(
    rule_id,
    severity,
    title,
    description,
    evidence,
    recommendation,
    connection_id,
):
    """Create a standardized security finding."""

    return {
        "rule_id": rule_id,
        "severity": severity,
        "title": title,
        "description": description,
        "evidence": evidence,
        "recommendation": recommendation,
        "connection_id": connection_id,
    }


def analyze_connection(connection):
    """Analyze one connection against TLS security rules."""

    findings = []

    connection_id = connection.get("connection_id", "Unknown")

    transport = str(
        connection.get("transport_protocol", "")
    ).upper()

    quic_detected = connection.get("quic_detected", False)

    client_hello_count = connection.get("client_hello_count", 0)
    server_hello_count = connection.get("server_hello_count", 0)

    client_versions = _clean_values(
        connection.get("client_offered_versions", [])
    )

    server_versions = _clean_values(
        connection.get("server_selected_versions", [])
    )

    server_legacy_versions = _clean_values(
        connection.get("server_legacy_versions", [])
    )

    client_ciphers = _clean_values(
        connection.get("client_offered_ciphers", [])
    )

    server_ciphers = _clean_values(
        connection.get("server_selected_ciphers", [])
    )

    supported_version_extension_observed = connection.get(
        "server_supported_version_extension_observed",
        False,
    )

    # Remove GREASE values before evaluating versions.
    client_versions = {
        value for value in client_versions
        if not _is_grease(value)
    }

    server_versions = {
        value for value in server_versions
        if not _is_grease(value)
    }

    server_legacy_versions = {
        value for value in server_legacy_versions
        if not _is_grease(value)
    }

    # -------------------------------------------------
    # Determine negotiated-version evidence
    # -------------------------------------------------

    # TLS 1.3 ServerHello uses legacy_version 0x0303,
    # but its supported_versions extension selects 0x0304.
    #
    # TLS 1.2 ServerHello normally uses legacy_version
    # 0x0303 without the TLS 1.3 supported_versions extension.
    #
    # The legacy-version inference is only used when a
    # ServerHello was observed and the extension was not observed.

    tls_12_selected = (
        server_hello_count > 0
        and (
            "0x0303" in server_versions
            or (
                "0x0303" in server_legacy_versions
                and not supported_version_extension_observed
                and "0x0304" not in server_versions
            )
        )
    )

    # -------------------------------------------------
    # TLS-001: Deprecated server-selected TLS version
    # -------------------------------------------------

    deprecated_selected_versions = sorted(
        version for version in server_versions
        if version in DEPRECATED_TLS_VERSIONS
    )

    deprecated_legacy_versions = sorted(
        version for version in server_legacy_versions
        if (
            version in DEPRECATED_TLS_VERSIONS
            and server_hello_count > 0
        )
    )

    deprecated_selected_versions = sorted(
        set(
            deprecated_selected_versions
            + deprecated_legacy_versions
        )
    )

    if deprecated_selected_versions:

        findings.append(
            create_finding(
                "TLS-001",
                "High",
                "Deprecated TLS version selected",
                "The observed ServerHello contains a deprecated TLS version.",
                {
                    "selected_versions": deprecated_selected_versions,
                    "version_names": [
                        DEPRECATED_TLS_VERSIONS[version]
                        for version in deprecated_selected_versions
                    ],
                },
                "Configure the server to support TLS 1.2 or TLS 1.3.",
                connection_id,
            )
        )

    # -------------------------------------------------
    # TLS-002: Weak cipher suite selected
    # -------------------------------------------------

    weak_selected_ciphers = sorted(
        cipher for cipher in server_ciphers
        if cipher in WEAK_CIPHER_SUITES
    )

    if weak_selected_ciphers:

        findings.append(
            create_finding(
                "TLS-002",
                "High",
                "Weak cipher suite selected",
                "The server selected a cipher suite classified as weak.",
                {
                    "selected_ciphers": weak_selected_ciphers,
                },
                "Disable weak cipher suites and prefer modern authenticated encryption.",
                connection_id,
            )
        )

    # -------------------------------------------------
    # TLS-003: Client offers only deprecated versions
    # -------------------------------------------------

    if client_versions and all(
        version in DEPRECATED_TLS_VERSIONS
        for version in client_versions
    ):

        findings.append(
            create_finding(
                "TLS-003",
                "Medium",
                "Client supports only deprecated TLS versions",
                "The observed ClientHello advertises only deprecated TLS versions.",
                {
                    "offered_versions": sorted(client_versions),
                },
                "Upgrade the client TLS configuration to support TLS 1.2 or TLS 1.3.",
                connection_id,
            )
        )

    # -------------------------------------------------
    # TLS-004: ServerHello not observed
    # -------------------------------------------------

    # This is an observation, not proof of handshake failure.
    # QUIC is excluded because its handshake processing differs
    # from conventional TLS-over-TCP.

    if (
        transport == "TCP"
        and not quic_detected
        and client_hello_count > 0
        and server_hello_count == 0
    ):

        findings.append(
            create_finding(
                "TLS-004",
                "Informational",
                "ServerHello not observed",
                "A ClientHello was observed, but a corresponding ServerHello was not extracted from this TCP connection. This does not establish handshake failure.",
                {
                    "client_hello_observations": client_hello_count,
                    "server_hello_observations": server_hello_count,
                    "handshake_failure_confirmed": False,
                },
                "Inspect capture completeness, packet loss and the corresponding server response before drawing conclusions.",
                connection_id,
            )
        )

    # -------------------------------------------------
    # TLS-005: Incomplete negotiation metadata
    # -------------------------------------------------

    if client_hello_count > 0 and server_hello_count > 0:

        missing_fields = []

        version_evidence_available = (
            bool(server_versions)
            or bool(server_legacy_versions)
        )

        if not version_evidence_available:
            missing_fields.append("selected_tls_version")

        if not server_ciphers:
            missing_fields.append("selected_cipher_suite")

        if missing_fields:

            findings.append(
                create_finding(
                    "TLS-005",
                    "Informational",
                    "TLS negotiation metadata incomplete",
                    "Handshake observations exist, but some server negotiation metadata could not be extracted.",
                    {
                        "missing_fields": missing_fields,
                        "server_selected_versions": sorted(server_versions),
                        "server_legacy_versions": sorted(server_legacy_versions),
                        "server_selected_ciphers": sorted(server_ciphers),
                    },
                    "Inspect the raw handshake records and capture completeness.",
                    connection_id,
                )
            )

    # -------------------------------------------------
    # TLS-006: Legacy cipher suite selected
    # -------------------------------------------------

    legacy_selected_ciphers = sorted(
        cipher for cipher in server_ciphers
        if cipher in LEGACY_CIPHER_SUITES
    )

    if legacy_selected_ciphers:

        findings.append(
            create_finding(
                "TLS-006",
                "Medium",
                "Legacy cipher suite selected",
                "The server selected a legacy cipher suite.",
                {
                    "selected_ciphers": legacy_selected_ciphers,
                },
                "Prefer modern authenticated encryption such as AES-GCM or ChaCha20-Poly1305.",
                connection_id,
            )
        )

    # -------------------------------------------------
    # TLS-007: Static RSA key exchange
    # -------------------------------------------------

    static_rsa_ciphers = sorted(
        cipher for cipher in server_ciphers
        if cipher in STATIC_RSA_CIPHER_SUITES
    )

    if tls_12_selected and static_rsa_ciphers:

        findings.append(
            create_finding(
                "TLS-007",
                "Medium",
                "Forward Secrecy not provided",
                "The selected TLS 1.2 cipher suite uses static RSA key exchange and does not provide Forward Secrecy.",
                {
                    "selected_version": "TLS 1.2",
                    "selected_ciphers": static_rsa_ciphers,
                    "version_evidence": (
                        "explicit_selected_version"
                        if "0x0303" in server_versions
                        else "legacy_version_without_supported_versions_extension"
                    ),
                },
                "Prefer ECDHE-based cipher suites that provide Forward Secrecy.",
                connection_id,
            )
        )

    return findings


def analyze_connections(connections):
    """Analyze all extracted connections."""

    all_findings = []

    for connection in connections:
        all_findings.extend(
            analyze_connection(connection)
        )

    return all_findings
