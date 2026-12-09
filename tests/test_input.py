import pytest

from analyzer.input_handler import validate_capture_file


@pytest.mark.parametrize(
    "signature",
    [
        b"\xd4\xc3\xb2\xa1",
        b"\xa1\xb2\xc3\xd4",
        b"\x4d\x3c\xb2\xa1",
        b"\xa1\xb2\x3c\x4d",
    ],
)
def test_valid_pcap_files(tmp_path, signature):
    capture = tmp_path / "capture.pcap"
    capture.write_bytes(signature + b"\x00" * 20)

    result = validate_capture_file(capture)

    assert result["valid"] is True
    assert result["file_format"] == "PCAP"
    assert result["file_name"] == "capture.pcap"


def test_valid_pcapng_file(tmp_path):
    capture = tmp_path / "capture.pcapng"
    capture.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 20)

    result = validate_capture_file(capture)

    assert result["valid"] is True
    assert result["file_format"] == "PCAPNG"


def test_missing_file(tmp_path):
    result = validate_capture_file(tmp_path / "missing.pcap")

    assert result["valid"] is False
    assert result["message"] == "File does not exist."


def test_directory_is_rejected(tmp_path):
    directory = tmp_path / "folder.pcap"
    directory.mkdir()

    result = validate_capture_file(directory)

    assert result["valid"] is False
    assert result["message"] == "The provided path is not a file."


def test_unsupported_extension(tmp_path):
    capture = tmp_path / "capture.txt"
    capture.write_bytes(b"\xd4\xc3\xb2\xa1")

    result = validate_capture_file(capture)

    assert result["valid"] is False
    assert "Unsupported file extension" in result["message"]


def test_empty_capture_file(tmp_path):
    capture = tmp_path / "empty.pcap"
    capture.write_bytes(b"")

    result = validate_capture_file(capture)

    assert result["valid"] is False
    assert result["message"] == "The capture file is empty."


def test_invalid_capture_signature(tmp_path):
    capture = tmp_path / "invalid.pcap"
    capture.write_bytes(b"NOTP" + b"\x00" * 20)

    result = validate_capture_file(capture)

    assert result["valid"] is False
    assert result["message"] == "Invalid capture file signature."


def test_uppercase_extension_is_supported(tmp_path):
    capture = tmp_path / "capture.PCAP"
    capture.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)

    result = validate_capture_file(capture)

    assert result["valid"] is True
    assert result["file_format"] == "PCAP"
