import os
import time
import logging
from typing import Optional

import requests
from zapv2 import ZAPv2

logger = logging.getLogger(__name__)

ZAP_HOST = os.environ.get("ZAP_HOST", "zap")
ZAP_PORT = os.environ.get("ZAP_PORT", "8095")
ZAP_API_KEY = os.environ.get("ZAP_API_KEY", "changeme")

ZAP_BASE = f"http://{ZAP_HOST}:{ZAP_PORT}"


def start_zap(wait: bool = True, timeout: int = 60) -> bool:
    """
    Waits for ZAP API to be ready.
    """
    if not wait:
        return True

    probe_url = f"{ZAP_BASE}/JSON/core/view/version/?apikey={ZAP_API_KEY}"
    deadline = time.time() + float(timeout)

    while time.time() < deadline:
        try:
            r = requests.get(probe_url, timeout=4)
            if r.status_code == 200:
                logger.info("ZAP API is ready at %s", probe_url)
                return True
        except Exception:
            pass
        time.sleep(2)

    raise RuntimeError(
        f"ZAP API did not respond within {timeout} seconds at {probe_url}"
    )


def get_zap_client() -> Optional[ZAPv2]:
    """
    Returns the ZAP client instance with proxy config applied.
    """
    try:
        return ZAPv2(
            apikey=ZAP_API_KEY,
            proxies={
                "http": ZAP_BASE,
                "https": ZAP_BASE,
            },
        )
    except Exception:
        logger.exception("Failed to create ZAP client")
        return None


def send_priming_request(method: str, url: str, headers=None, body=None, verify_ssl=True):
    """
    Sends a request THROUGH ZAP so ZAP records it.
    Supports GET, POST, PUT, DELETE, PATCH.
    """

    method = method.upper()
    headers = headers or {}

    proxies = {
        "http": ZAP_BASE,
        "https": ZAP_BASE,
    }

    # Convert body (dict) → JSON string automatically
    if isinstance(body, dict):
        import json
        body = json.dumps(body)
        headers.setdefault("Content-Type", "application/json")

    try:
        resp = requests.request(
            method=method,
            url=url,
            headers=headers,
            data=body,
            proxies=proxies,
            verify=verify_ssl,
            timeout=60,
            stream=True,  # Don't download body, avoids IncompleteRead/Chunked errors on large responses
        )
        logger.info("Priming request %s %s → %s", method, url, resp.status_code)
        return resp.status_code

    except Exception as exc:
        logger.warning("Priming request failed (non-critical): %s", exc)
        return None
