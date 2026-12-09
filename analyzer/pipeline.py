from analyzer.input_handler import validate_capture_file
from analyzer.packet_parser import extract_packets
from analyzer.feature_extractor import extract_features
from analyzer.security_rules import analyze_connections
from analyzer.traffic_aggregator import (
    DEFAULT_WINDOW_SECONDS,
    aggregate_traffic_windows,
)
from analyzer.ml_client import predict_window


def run_analysis(capture_file, limit=None):
    """Run the complete SecureHTTPScope analysis pipeline."""

    # Validate capture
    capture_info = validate_capture_file(capture_file)

    if not capture_info.get("valid"):
        return {
            "success": False,
            "stage": "validation",
            "message": capture_info.get("message", "Invalid capture file."),
        }

    # Extract packets
    try:
        parser_result = extract_packets(
            capture_info["file_path"],
            limit=limit,
        )
    except Exception as error:
        return {
            "success": False,
            "stage": "packet_parsing",
            "message": str(error),
            "capture": capture_info,
        }

    if not parser_result.get("success"):
        return {
            "success": False,
            "stage": "packet_parsing",
            "message": parser_result.get("message", "Packet extraction failed."),
            "capture": capture_info,
        }

    packets = parser_result.get("packets", [])

    # Extract connection features
    try:
        connections = extract_features(packets)
    except Exception as error:
        return {
            "success": False,
            "stage": "feature_extraction",
            "message": str(error),
            "capture": capture_info,
            "packet_count": len(packets),
        }

    # Run security rules
    try:
        findings = analyze_connections(connections)
    except Exception as error:
        return {
            "success": False,
            "stage": "security_analysis",
            "message": str(error),
            "capture": capture_info,
            "packet_count": len(packets),
            "connection_count": len(connections),
        }

    # Aggregate into 10-second windows
    try:
        aggregation = aggregate_traffic_windows(
            packets,
            window_seconds=DEFAULT_WINDOW_SECONDS,
        )
    except Exception as error:
        return {
            "success": False,
            "stage": "traffic_aggregation",
            "message": str(error),
            "capture": capture_info,
            "packet_count": len(packets),
            "connection_count": len(connections),
            "findings": findings,
        }

    # Predict each window
    window_results = []
    ml_errors = []

    for window in aggregation.get("windows", []):
        features = window["features"]

        try:
            ml_result = predict_window(features)

            window_results.append({
                "window_index": window["window_index"],
                "window_start_epoch": window["window_start_epoch"],
                "window_end_epoch": window["window_end_epoch"],
                "features": features,
                "quality": window.get("quality", {}),
                "ml_result": ml_result,
                "ml_available": True,
            })

        except RuntimeError as error:
            message = str(error)
            ml_errors.append(message)

            window_results.append({
                "window_index": window["window_index"],
                "window_start_epoch": window["window_start_epoch"],
                "window_end_epoch": window["window_end_epoch"],
                "features": features,
                "quality": window.get("quality", {}),
                "ml_result": None,
                "ml_available": False,
                "ml_error": message,
            })

    if not window_results:
        ml_status = "not_run"
    elif len(ml_errors) == len(window_results):
        ml_status = "unavailable"
    elif ml_errors:
        ml_status = "partially_available"
    else:
        ml_status = "available"

    return {
        "success": True,
        "message": "Traffic analysis completed.",
        "capture": capture_info,
        "packet_count": len(packets),
        "connection_count": len(connections),
        "window_seconds": DEFAULT_WINDOW_SECONDS,
        "findings": findings,
        "aggregation": aggregation,
        "windows": window_results,
        "ml_status": ml_status,
        "ml_errors": ml_errors,
    }
