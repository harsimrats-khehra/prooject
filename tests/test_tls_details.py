
from analyzer.packet_parser import extract_packets

capture_file = "first_capture.pcapng"

result = extract_packets(capture_file)

if not result["success"]:
    print("Error:", result["message"])
    raise SystemExit(1)

print("\n===== RAW TLS HANDSHAKE DETAILS =====")

count = 0

for packet in result["packets"]:

    handshake = packet.get("tls.handshake.type")

    if not handshake:
        continue

    print("\n-----------------------------")
    print("Frame:", packet.get("frame.number"))
    print("Source IP:", packet.get("ip.src"))
    print("Destination IP:", packet.get("ip.dst"))
    print("Handshake Type:", handshake)
    print("Legacy Version:", packet.get("tls.handshake.version"))
    print("Supported Version:",
          packet.get("tls.handshake.extensions.supported_version"))
    print("Cipher Suite:",
          packet.get("tls.handshake.ciphersuite"))
    print("SNI:",
          packet.get("tls.handshake.extensions_server_name"))

    count += 1

    if count >= 15:
        break

print("\nTotal handshake packet observations displayed:", count)
