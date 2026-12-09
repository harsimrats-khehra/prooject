
from analyzer.input_handler import validate_capture_file

result = validate_capture_file("first_capture.pcapng")

print("\n===== SecureHTTPScope =====")
print("Capture Validation Results")
print("===========================")

for key, value in result.items():
    print(f"{key}: {value}")
