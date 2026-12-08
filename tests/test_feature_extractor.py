
from analyzer.packet_parser import extract_packets
from analyzer.feature_extractor import extract_features


capture_file = "first_capture.pcapng"

print("\n===== SECUREHTTPSCOPE FEATURE EXTRACTION =====")

result = extract_packets(capture_file)

if not result["success"]:
    print("Error:", result["message"])
    raise SystemExit(1)

features = extract_features(result["packets"])

print("Total packets:", result["total_packets"])
print("Total connection records:", len(features))

print("\n===== FIRST 10 CONNECTION RECORDS =====")

for connection in features[:10]:
    print("\n-----------------------------")

    for key, value in connection.items():
        print(f"{key}: {value}")


print("\n===== TLS CONNECTIONS =====")

tls_connections = [
    connection for connection in features
    if connection["client_hello_count"] > 0
    or connection["server_hello_count"] > 0
]

print("TLS-related connection records:", len(tls_connections))

for connection in tls_connections:

    print("\n-----------------------------")

    print("Server names:", connection["server_names"])

    print("Client offered versions:",
          connection["client_offered_versions"])

    print("Server selected versions:",
          connection["server_selected_versions"])

    print("Client offered ciphers:",
          connection["client_offered_ciphers"])

    print("Server selected ciphers:",
          connection["server_selected_ciphers"])

    print("ClientHello observations:",
          connection["client_hello_count"])

    print("ServerHello observations:",
          connection["server_hello_count"])


print("\n===== TEST COMPLETED =====")
