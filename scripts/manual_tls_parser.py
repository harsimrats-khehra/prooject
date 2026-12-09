
from analyzer.packet_parser import extract_packets


capture_file = "first_capture.pcapng"

# Extract ALL packets, not just the first 100
result = extract_packets(capture_file)

print("\n===== SECUREHTTPSCOPE TLS PARSER TEST =====")

if not result["success"]:
    print("Error:", result["message"])
    raise SystemExit(1)

packets = result["packets"]

# Find packets containing TLS handshake information
tls_packets = [
    packet for packet in packets
    if packet.get("tls.handshake.type")
    or packet.get("tls.handshake.extensions_server_name")
    or packet.get("tls.handshake.ciphersuite")
]

# Find QUIC packets
quic_packets = [
    packet for packet in packets
    if packet.get("quic.present")
]

print("Total packets:", result["total_packets"])
print("TLS-related packets:", len(tls_packets))
print("QUIC packets:", len(quic_packets))

print("\n===== TLS HANDSHAKE DETAILS =====")

for packet in tls_packets:

    print("\n-----------------------------")

    print("Frame:", packet.get("frame.number"))
    print("Source IP:", packet.get("ip.src"))
    print("Destination IP:", packet.get("ip.dst"))

    print("Handshake Type:",
          packet.get("tls.handshake.type"))

    print("Legacy Version:",
          packet.get("tls.handshake.version"))

    print("Supported Version:",
          packet.get("tls.handshake.extensions.supported_version"))

    print("Cipher Suite:",
          packet.get("tls.handshake.ciphersuite"))

    print("SNI:",
          packet.get("tls.handshake.extensions_server_name"))

print("\n===== QUIC SUMMARY =====")
print("QUIC packets detected:", len(quic_packets))

print("\n===== TEST COMPLETED =====")
