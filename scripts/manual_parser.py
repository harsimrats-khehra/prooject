

from analyzer.packet_parser import extract_packets
from collections import Counter

capture_file = "first_capture.pcapng"

result = extract_packets(capture_file, limit=100)

print("\n========== SecureHTTPScope ==========")
print("         PACKET PARSER TEST")
print("=====================================")

if result["success"]:

    print("Status:", result["message"])
    print("Total packets extracted:", result["total_packets"])

    # Display individual packet information
    for packet in result["packets"]:

        print("\n-------------------------------------")
        print("Packet Number:", packet.get("frame.number"))
        print("Timestamp:", packet.get("frame.time"))
        print("Length:", packet.get("frame.len"))
        print("Protocols:", packet.get("frame.protocols"))
        print("Source IP:", packet.get("ip.src"))
        print("Destination IP:", packet.get("ip.dst"))
        print("TCP Source Port:", packet.get("tcp.srcport"))
        print("TCP Destination Port:", packet.get("tcp.dstport"))
        print("UDP Source Port:", packet.get("udp.srcport"))
        print("UDP Destination Port:", packet.get("udp.dstport"))
        print("TLS SNI:", packet.get(
            "tls.handshake.extensions_server_name"
        ))

    # Protocol summary
    protocol_counts = Counter(
        packet.get("frame.protocols", "").split(":")[-1]
        for packet in result["packets"]
    )

    print("\n===== PROTOCOL SUMMARY =====")

    for protocol, count in protocol_counts.most_common():
        print(f"{protocol}: {count}")

else:
    print("ERROR:", result["message"])
