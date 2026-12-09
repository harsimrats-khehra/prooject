
import csv
import os
import shutil
import subprocess


def resolve_tshark_path():
    """
    Resolve the TShark executable across operating systems.
    """

    configured_path = os.environ.get("TSHARK_PATH")

    if configured_path:
        resolved = shutil.which(configured_path)

        if resolved:
            return resolved

        if os.path.isfile(configured_path):
            return configured_path

        return None

    detected = shutil.which("tshark")

    if detected:
        return detected

    windows_path = r"C:\Program Files\Wireshark\tshark.exe"

    if os.path.isfile(windows_path):
        return windows_path

    return None


TSHARK_PATH = resolve_tshark_path()


def extract_packets(capture_file, limit=None):
    """
    Extract packet-level information from PCAP/PCAPNG
    files using TShark directly.

    Args:
        capture_file (str): Path to PCAP/PCAPNG file.
        limit (int, optional): Maximum packets to extract.

    Returns:
        dict: Extraction status, packet count and packet data.
    """

    packets = []

    # Check whether the capture file exists
    if not os.path.isfile(capture_file):
        return {
            "success": False,
            "message": f"Capture file not found: {capture_file}",
            "total_packets": 0,
            "packets": []
        }

    # Check whether TShark exists
    if not TSHARK_PATH or not os.path.isfile(TSHARK_PATH):
        return {
            "success": False,
            "message": "TShark executable not found.",
            "total_packets": 0,
            "packets": []
        }

    # Fields to extract from every packet
    fields = [
        "frame.number",
        "frame.time",
        "frame.time_epoch",
        "frame.len",
        "frame.protocols",
        "ip.src",
        "ip.dst",
        "ipv6.src",
        "ipv6.dst",
        "tcp.srcport",
        "tcp.dstport",
        "udp.srcport",
        "udp.dstport",
        "tcp.stream",
        "udp.stream",
        "tls.handshake.type",
        "tls.handshake.random",
        "tls.handshake.version",
        "tls.handshake.extensions.supported_version",
        "tls.handshake.ciphersuite",
        "tls.handshake.extensions_server_name",
        "tls.record.version",
         # TCP connection state
        "tcp.flags.syn",
        "tcp.flags.ack",
        "tcp.flags.fin",
        "tcp.flags.reset",

        # TCP retransmission and duplicate ACK analysis
        "tcp.analysis.retransmission",
        "tcp.analysis.duplicate_ack",

        # TLS alert and record information
        "tls.alert_message.level",
        "tls.alert_message.desc",
        "tls.record.content_type",

        # QUIC connection metadata
        "quic.connection.number",
        "quic.version",
        "quic.long.packet_type",
    ]
    

    # Construct the TShark command
    command = [
        TSHARK_PATH,
        "-r", capture_file,
        "-T", "fields",
        "-E", "header=y",
        "-E", "separator=\t",
        "-E", "occurrence=a",
        "-E", "aggregator=,",
    ]

    # Add every requested field
    for field in fields:
        command.extend(["-e", field])

    # Apply an optional packet limit
    if limit is not None:
        if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
            return {
                "success": False,
                "message": "Limit must be a positive integer.",
                "total_packets": 0,
                "packets": []
            }

        command.extend(["-c", str(limit)])

    try:
        # Execute TShark
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,
            check=True
        )

        # Parse tab-separated output
        reader = csv.DictReader(
            result.stdout.splitlines(),
            delimiter="\t"
        )

        for row in reader:

            packet_data = {}

            for field in fields:
                value = row.get(field)

                if value:
                    packet_data[field] = value
                else:
                    packet_data[field] = None

            # Identify QUIC using the protocol stack
            protocols = packet_data.get("frame.protocols") or ""

            packet_data["quic.present"] = (
                "quic" in protocols.split(":")
            )

            packets.append(packet_data)

        return {
            "success": True,
            "message": "Packets extracted successfully.",
            "total_packets": len(packets),
            "packets": packets
        }

    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "message": "TShark timed out while processing the capture.",
            "total_packets": 0,
            "packets": []
        }

    except subprocess.CalledProcessError as error:
        return {
            "success": False,
            "message": error.stderr or str(error),
            "total_packets": 0,
            "packets": []
        }

    except Exception as error:
        return {
            "success": False,
            "message": str(error),
            "total_packets": 0,
            "packets": []
        }
