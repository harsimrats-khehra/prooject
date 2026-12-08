
from analyzer.packet_parser import extract_packets
from analyzer.feature_extractor import extract_features

capture_file = "first_capture.pcapng"

print("\n===== SECUREHTTPSCOPE SECURITY ENGINE PREPARATION =====")

result = extract_packets(capture_file)

if not result["success"]:
    print("Packet extraction failed:", result["message"])
    raise SystemExit(1)

features = extract_features(result["packets"])

print("Packet extraction: SUCCESS")
print("Feature extraction: SUCCESS")
print("Connection records:", len(features))

print("\nChecking TLS feature fields...")

if features:
    required_fields = [
        "client_offered_versions",
        "server_selected_versions",
        "client_offered_ciphers",
        "server_selected_ciphers",
        "server_names",
        "client_hello_count",
        "server_hello_count"
    ]

    for field in required_fields:
        print(field, ":", field in features[0])

print("\n===== PREPARATION COMPLETED =====")
