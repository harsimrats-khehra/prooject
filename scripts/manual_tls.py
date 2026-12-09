
import subprocess
import csv
import io

capture_file = "first_capture.pcapng"

command = [
    "tshark",
    "-r", capture_file,
    "-Y", "tls.handshake",
    "-T", "fields",
    "-E", "header=y",
    "-e", "frame.number",
    "-e", "ip.src",
    "-e", "ip.dst",
    "-e", "tls.handshake.type",
    "-e", "tls.handshake.version",
    "-e", "tls.handshake.extensions.supported_version",
    "-e", "tls.handshake.ciphersuite",
    "-e", "tls.handshake.extensions_server_name"
]

result = subprocess.run(
    command,
    capture_output=True,
    text=True,
    encoding="utf-8",
    errors="replace"
)

if result.returncode == 0:

    reader = csv.DictReader(
        io.StringIO(result.stdout),
        delimiter="\t"
    )

    packets = list(reader)

    print("\n===== SECUREHTTPSCOPE TLS ANALYSIS =====")
    print("TLS handshake packets found:", len(packets))

    for packet in packets:
        print("\n-----------------------------")
        for key, value in packet.items():
            print(f"{key}: {value}")

else:
    print("TShark error:", result.stderr)
