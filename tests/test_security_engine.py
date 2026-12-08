
from analyzer.packet_parser import extract_packets
from analyzer.feature_extractor import extract_features
from analyzer.security_rules import analyze_connections

capture_file = "first_capture.pcapng"

print("\n===== SECUREHTTPSCOPE SECURITY ENGINE =====")

result = extract_packets(capture_file)

if not result["success"]:
    print("Packet extraction failed:", result["message"])
    raise SystemExit(1)

connections = extract_features(result["packets"])

findings = analyze_connections(connections)

print("Total packets:", result["total_packets"])
print("Total connections:", len(connections))
print("Total security findings:", len(findings))

print("\n===== SECURITY FINDINGS =====")

for finding in findings:

    print("\n-----------------------------")

    print("Rule ID:", finding["rule_id"])
    print("Severity:", finding["severity"])
    print("Title:", finding["title"])
    print("Description:", finding["description"])
    print("Evidence:", finding["evidence"])
    print("Recommendation:", finding["recommendation"])
    print("Connection:", finding["connection_id"])

print("\n===== SECURITY SUMMARY =====")

severity_counts = {}

for finding in findings:

    severity = finding["severity"]

    severity_counts[severity] = (
        severity_counts.get(severity, 0) + 1
    )

for severity, count in severity_counts.items():
    print(f"{severity}: {count}")

print("\n===== TEST COMPLETED =====")
