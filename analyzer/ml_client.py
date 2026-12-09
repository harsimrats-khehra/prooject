import json
import os
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


DEFAULT_API_URL = "http://127.0.0.1:8000"


def check_ml_api(timeout=5):
    base_url = os.getenv("ML_API_URL", DEFAULT_API_URL).rstrip("/")
    request = Request(
        f"{base_url}/health",
        headers={"Accept": "application/json"},
    )

    try:
        with urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))

    except (HTTPError, URLError, TimeoutError, OSError) as error:
        return {
            "status": "error",
            "message": str(error),
        }


def predict_window(features, timeout=15):
    base_url = os.getenv("ML_API_URL", DEFAULT_API_URL).rstrip("/")
    request = Request(
        f"{base_url}/predict",
        data=json.dumps(features).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))

    except HTTPError as error:
        details = error.read().decode("utf-8", errors="replace")
        raise RuntimeError(
            f"ML API returned HTTP {error.code}: {details}"
        ) from error

    except (URLError, TimeoutError, OSError) as error:
        raise RuntimeError(
            f"Could not connect to ML API: {error}"
        ) from error
