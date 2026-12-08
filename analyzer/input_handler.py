
from pathlib import Path


# Supported capture file extensions
SUPPORTED_EXTENSIONS = {".pcap", ".pcapng"}

# PCAP file magic numbers (including byte-order variants)
PCAP_MAGIC_NUMBERS = {
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
}

# PCAPNG file magic number
PCAPNG_MAGIC_NUMBER = b"\x0a\x0d\x0d\x0a"


def validate_capture_file(file_path):
    """
    Validate a PCAP or PCAPNG capture file.

    Checks:
    1. File existence
    2. Supported extension
    3. Non-empty file
    4. Capture file signature
    """

    path = Path(file_path)

    # Check whether file exists
    if not path.exists():
        return {
            "valid": False,
            "message": "File does not exist."
        }

    # Check whether it is a regular file
    if not path.is_file():
        return {
            "valid": False,
            "message": "The provided path is not a file."
        }

    # Check file extension
    if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
        return {
            "valid": False,
            "message": "Unsupported file extension. Use PCAP or PCAPNG."
        }

    # Check file size
    if path.stat().st_size == 0:
        return {
            "valid": False,
            "message": "The capture file is empty."
        }

    # Read the first four bytes
    try:
        with path.open("rb") as file:
            file_signature = file.read(4)

    except OSError as error:
        return {
            "valid": False,
            "message": f"Unable to read file: {error}"
        }

    # Identify file format
    if file_signature == PCAPNG_MAGIC_NUMBER:
        file_format = "PCAPNG"

    elif file_signature in PCAP_MAGIC_NUMBERS:
        file_format = "PCAP"

    else:
        return {
            "valid": False,
            "message": "Invalid capture file signature."
        }

    return {
        "valid": True,
        "message": "Capture file validated successfully.",
        "file_name": path.name,
        "file_format": file_format,
        "file_size": path.stat().st_size,
        "file_path": str(path.resolve())
    }
