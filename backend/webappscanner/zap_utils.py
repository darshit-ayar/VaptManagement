# File: backend/webappscanner/zap_utils.py
import os
import time
import logging
import re
import uuid
from typing import Optional, Tuple, Dict, Any, List
from urllib.parse import urlparse
import requests
from requests.exceptions import RequestException
import http.client as http_client

# -----------------------
# CONFIG
# -----------------------
ZAP_HOST = os.getenv("ZAP_HOST", "zap")
ZAP_PORT = os.getenv("ZAP_PORT", "8095")
ZAP_API_BASE = f"http://{ZAP_HOST}:{ZAP_PORT}"
ZAP_API_KEY = os.getenv("ZAP_API_KEY")
if not ZAP_API_KEY:
    raise RuntimeError("ZAP_API_KEY is not set in environment variables")


ZAP_MAX_SCAN_TIME = int(os.getenv("ZAP_MAX_SCAN_TIME", 3600))  # seconds
ZAP_RETRY_ASCAN = int(os.getenv("ZAP_RETRY_ASCAN", 3))
ZAP_JSON_RETRIES = int(os.getenv("ZAP_JSON_RETRIES", 5))
ZAP_JSON_RETRY_BACKOFF = float(os.getenv("ZAP_JSON_RETRY_BACKOFF", 0.6))

# Safety thresholds
ZAP_STALL_TIMEOUT = int(os.getenv("ZAP_STALL_TIMEOUT", 120))  # seconds of no-progress before failing
ZAP_CONN_FAILURE_THRESHOLD = int(os.getenv("ZAP_CONN_FAILURE_THRESHOLD", 4))  # repeated connection failures before failing

BASE_REPORT_DIR = os.getenv("ZAP_REPORTS_ROOT", "zap_reports")
os.makedirs(BASE_REPORT_DIR, exist_ok=True)

logger = logging.getLogger(__name__)
if not logger.handlers:
    h = logging.StreamHandler()
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s: %(message)s"))
    logger.addHandler(h)
logger.setLevel(logging.DEBUG)

# In-memory tracking for progress & timestamps
_LAST_ASCAN_PROGRESS: Dict[str, int] = {}        # scan_id -> last percent
_LAST_PROGRESS_TS: Dict[str, float] = {}         # scan_id -> timestamp when last changed
_CONN_FAILURE_COUNTER: Dict[str, int] = {}       # endpoint key -> consecutive failures


# -----------------------
# INTERNAL HTTP CALLERS — with retries/backoff
# -----------------------
def _zap_get_json(component: str, category: str, action: str, params: Dict[str, Any] = None, timeout: int = 60):
    params = dict(params or {})
    params.setdefault("apikey", ZAP_API_KEY)
    url = f"{ZAP_API_BASE}/JSON/{component}/{category}/{action}/"
    last_exc = None
    for attempt in range(1, ZAP_JSON_RETRIES + 1):
        try:
            r = requests.get(url, params=params, timeout=timeout)
            r.raise_for_status()
            try:
                return r.json()
            except ValueError:
                return r.text
        except (RequestException, http_client.RemoteDisconnected) as e:
            last_exc = e
            logger.debug(f"_zap_get_json attempt {attempt}/{ZAP_JSON_RETRIES} failed for {component}/{category}/{action}: {e}")
            sleep_t = ZAP_JSON_RETRY_BACKOFF * (2 ** (attempt - 1))
            time.sleep(sleep_t)
            continue
        except Exception as e:
            raise RuntimeError(f"JSON API failed: GET {url} params={params} error={e}")
    raise RuntimeError(f"JSON API failed after {ZAP_JSON_RETRIES} attempts: GET {url} params={params} error={last_exc}")


def _zap_post_json(component: str, category: str, action: str, params: Dict[str, Any] = None, timeout: int = 60):
    params = dict(params or {})
    params.setdefault("apikey", ZAP_API_KEY)
    url = f"{ZAP_API_BASE}/JSON/{component}/{category}/{action}/"
    last_exc = None
    for attempt in range(1, ZAP_JSON_RETRIES + 1):
        try:
            r = requests.post(url, data=params, timeout=timeout)
            r.raise_for_status()
            try:
                return r.json()
            except ValueError:
                return r.text
        except (RequestException, http_client.RemoteDisconnected) as e:
            last_exc = e
            logger.debug(f"_zap_post_json attempt {attempt}/{ZAP_JSON_RETRIES} failed for {component}/{category}/{action}: {e}")
            sleep_t = ZAP_JSON_RETRY_BACKOFF * (2 ** (attempt - 1))
            time.sleep(sleep_t)
            continue
        except Exception as e:
            raise RuntimeError(f"JSON POST failed: POST {url} params={params} error={e}")
    raise RuntimeError(f"JSON POST failed after {ZAP_JSON_RETRIES} attempts: POST {url} params={params} error={last_exc}")


def _zap_get_other(component: str, category: str, action: str, params: Dict[str, Any] = None, timeout: int = 120):
    params = dict(params or {})
    params.setdefault("apikey", ZAP_API_KEY)
    url = f"{ZAP_API_BASE}/OTHER/{component}/{category}/{action}/"
    last_exc = None
    for attempt in range(1, ZAP_JSON_RETRIES + 1):
        try:
            r = requests.get(url, params=params, timeout=timeout)
            r.raise_for_status()
            return r.text
        except (RequestException, http_client.RemoteDisconnected) as e:
            last_exc = e
            logger.debug(f"_zap_get_other attempt {attempt}/{ZAP_JSON_RETRIES} failed for {component}/{category}/{action}: {e}")
            sleep_t = ZAP_JSON_RETRY_BACKOFF * (2 ** (attempt - 1))
            time.sleep(sleep_t)
            continue
        except Exception as e:
            raise RuntimeError(f"OTHER API failed: GET {url} params={params} error={e}")
    raise RuntimeError(f"OTHER API failed after {ZAP_JSON_RETRIES} attempts: GET {url} params={params} error={last_exc}")


# -----------------------
# UTILITIES
# -----------------------
def _safe_int(x, default=0):
    try:
        return int(x)
    except Exception:
        try:
            if isinstance(x, dict):
                for v in x.values():
                    return int(v)
        except Exception:
            pass
    return default


def _probe_zap_version() -> Tuple[bool, str]:
    try:
        resp = _zap_get_json("core", "view", "version", {})
        if isinstance(resp, dict):
            return True, str(resp.get("version", resp))
        return True, str(resp)
    except Exception as e:
        return False, f"Version check failed: {e}"


# -----------------------
# CONTEXT MANAGEMENT (STRICT ISOLATION)
# -----------------------
def _make_unique_context_name_from_url(url: str) -> str:
    parsed = urlparse(url)
    scheme = parsed.scheme or "http"
    host = parsed.hostname or "unknown_host"
    port = parsed.port or ("80" if scheme == "http" else "443")
    uid = uuid.uuid4().hex[:8]
    return f"context_{host.replace('.', '_')}_{port}_{uid}"


def _host_subtree_regex_for_url_strict(url: str) -> str:
    parsed = urlparse(url)
    scheme = parsed.scheme or "http"
    host = parsed.hostname
    port = parsed.port
    if port:
        return rf"^{scheme}://{re.escape(host)}:{port}(/.*)?$"
    else:
        return rf"^{scheme}://{re.escape(host)}(:[0-9]+)?(/.*)?$"


def create_strict_context_for_url(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    parsed = urlparse(url)
    host = parsed.hostname
    if not host:
        raise RuntimeError("Could not parse host from URL for context creation")

    context_name = _make_unique_context_name_from_url(url)
    host_regex = _host_subtree_regex_for_url_strict(url)

    try:
        _zap_get_json("context", "action", "newContext", {"contextName": context_name}, timeout=10)
        logger.debug(f"Created new context: {context_name}")
    except Exception as e:
        logger.debug(f"newContext may have failed or already exists: {e}")

    try:
        _zap_get_json("context", "action", "includeInContext", {"contextName": context_name, "regex": host_regex}, timeout=10)
        logger.debug(f"Included strict regex in context {context_name}: {host_regex}")
    except Exception as e:
        logger.debug(f"includeInContext failed (non-fatal): {e}")

    scope_param_candidates = [
        ("booleanInScope", "true"),
        ("inScope", "true"),
        ("boolean", "true"),
    ]
    for param_name, param_value in scope_param_candidates:
        try:
            params = {"contextName": context_name, param_name: param_value}
            _zap_get_json("context", "action", "setContextInScope", params, timeout=5)
            logger.debug(f"Marked context in-scope using param '{param_name}': {context_name}")
            break
        except Exception as e:
            logger.debug(f"setContextInScope with param '{param_name}' failed (try next): {e}")
            time.sleep(0.2)
            continue

    return context_name


# -----------------------
# SPIDER
# -----------------------
def spider_start(url: str, context_name: Optional[str] = None, subtree_only: bool = True) -> str:
    params = {"url": url, "maxChildren": "0"}
    if subtree_only:
        params["subtreeOnly"] = "true"
    if context_name:
        params["contextName"] = context_name
    resp = _zap_get_json("spider", "action", "scan", params, timeout=120)
    if isinstance(resp, dict):
        return str(resp.get("scan") or resp.get("scanId") or next(iter(resp.values())))
    return str(resp)


def spider_status(scan_id: str) -> int:
    params = {"scanId": scan_id}
    for attempt in range(5):
        try:
            resp = _zap_get_json("spider", "view", "status", params)
            if isinstance(resp, dict):
                return _safe_int(resp.get("status") or next(iter(resp.values())))
            return _safe_int(resp)
        except Exception as e:
            logger.warning(f"Spider status failed (attempt {attempt+1}/5): {e}")
            time.sleep(1)
    return 0


# -----------------------
# AJAX SPIDER (for SPAs / JS-heavy sites)
# -----------------------
def ajax_spider_start(url: str, context_name: Optional[str] = None) -> str:
    params = {"url": url}
    if context_name:
        params["contextName"] = context_name
    try:
        resp = _zap_get_json("ajaxSpider", "action", "scan", params, timeout=20)
        if isinstance(resp, dict):
            return str(resp.get("scan") or resp.get("scanId") or next(iter(resp.values())))
        return str(resp)
    except Exception as e:
        logger.debug(f"ajax_spider_start failed: {e}")
        raise


def ajax_spider_status(scan_id: str) -> int:
    try:
        resp = _zap_get_json("ajaxSpider", "view", "status", {"scanId": scan_id})
        if isinstance(resp, dict):
            return _safe_int(resp.get("status") or next(iter(resp.values())))
        return _safe_int(resp)
    except Exception as e:
        logger.debug(f"ajax_spider_status failed: {e}")
        return 0


# -----------------------
# ACTIVE SCAN HELPERS
# -----------------------
def _ascan_list() -> List[Dict[str, Any]]:
    try:
        resp = _zap_get_json("ascan", "view", "scans", {}, timeout=10)
        if isinstance(resp, dict):
            if "scans" in resp and isinstance(resp["scans"], list):
                return resp["scans"]
            for v in resp.values():
                if isinstance(v, list):
                    return v
            return []
        elif isinstance(resp, list):
            return resp
    except Exception as e:
        logger.debug(f"_ascan_list failed: {e}")
    return []


def _ascan_exists(scan_id: str) -> bool:
    try:
        scans = _ascan_list()
        for s in scans:
            sid = None
            if isinstance(s, dict):
                sid = s.get("id") or s.get("scanId") or s.get("scan")
            else:
                sid = str(s)
            if sid is None:
                continue
            if str(sid) == str(scan_id):
                return True
    except Exception as e:
        logger.debug(f"_ascan_exists check failed: {e}")
    return False


def _prime_target(url: str):
    try:
        logger.debug("Priming target with core/action/accessUrl")
        _zap_get_json("core", "action", "accessUrl", {"url": url, "followRedirects": "true"}, timeout=60)
        time.sleep(1.0)
    except Exception as e:
        logger.warning(f"Priming target failed: {e}")


def _select_safe_scanner_ids(preferred_ids: Optional[List[str]] = None,
                             keyword_candidates: Optional[List[str]] = None,
                             max_select: int = 3) -> List[str]:
    """
    Query ZAP for available scanners and return a short list of valid scanner ids.
    Strategy:
      1. If preferred_ids provided, return intersection of available ids and them.
      2. Otherwise, try to pick scanners whose name matches keyword_candidates.
      3. Fallback: return the first `max_select` scanner ids from the list.
    """
    try:
        resp = _zap_get_json("ascan", "view", "scanners", {}, timeout=20)
        scanners = []
        if isinstance(resp, dict):
            # some ZAP versions return {'scanners': [...]}
            if "scanners" in resp and isinstance(resp["scanners"], list):
                scanners = resp["scanners"]
            else:
                # try any list contained in resp
                for v in resp.values():
                    if isinstance(v, list):
                        scanners = v
                        break
        elif isinstance(resp, list):
            scanners = resp

        available = {}
        for s in scanners:
            try:
                sid = str(s.get("id") or s.get("scanId") or s.get("scannerId") or s.get("pluginId") or s.get("scan"))
                name = s.get("name") or s.get("description") or ""
                available[sid] = name
            except Exception:
                continue

        if not available:
            logger.debug("No scanners discovered from ascan/view/scanners")
            return []

        # Preferred ids intersection
        if preferred_ids:
            validated = [sid for sid in preferred_ids if sid in available]
            if validated:
                logger.debug(f"_select_safe_scanner_ids: using preferred intersection: {validated}")
                return validated[:max_select]

        # Keyword matching
        keywords = [k.lower() for k in (keyword_candidates or ["xss", "cross site", "sql injection", "sqli", "csrf", "directory"])]
        matched = []
        for sid, name in available.items():
            lname = (name or "").lower()
            for kw in keywords:
                if kw in lname:
                    matched.append(sid)
                    break
            if len(matched) >= max_select:
                break
        if matched:
            logger.debug(f"_select_safe_scanner_ids: matched by keywords: {matched}")
            return matched[:max_select]

        # Fallback: take the first few scanner ids (deterministic sorted by id)
        sorted_ids = sorted(available.keys(), key=lambda x: int(x) if x.isdigit() else x)
        fallback = sorted_ids[:max_select]
        logger.debug(f"_select_safe_scanner_ids: fallback selection: {fallback}")
        return fallback

    except Exception as e:
        logger.debug(f"_select_safe_scanner_ids failed: {e}")
        return []


def ascan_start(url: str, context_name: Optional[str] = None, in_scope_only: bool = True, mode: str = "safe") -> str:
    """
    Start an active scan.
    mode: "safe" (default, light subset of scanners), "deep" (enable many scanners & increase threads),
          "all" (attempt to enable all discovered scanners).
    """
    params = {
        "url": url,
        "recurse": "true",
        "inScopeOnly": "true" if in_scope_only else "false",
        "scanPolicyName": "",
        "method": "",
        "postData": "",
    }
    if context_name:
        params["contextName"] = context_name

    last_resp = None

    for attempt in range(1, ZAP_RETRY_ASCAN + 1):
        try:
            logger.debug(f"Attempting ascan start (attempt {attempt}/{ZAP_RETRY_ASCAN}) params={params} mode={mode}")

            # ------------------------------------------------------------------
            # SAFE/DEEP tuning – reduces load so the scanner stops dying mid-scan.
            # ------------------------------------------------------------------
            try:
                if mode in ("deep", "all"):
                    # increase threads and durations for deeper scans (best-effort)
                    try:
                        _zap_get_json("ascan", "action", "setOptionThreadPerHost", {"Integer": "6"}, timeout=5)
                        logger.debug("Set ascan threadPerHost = 6 (deep/all mode)")
                    except Exception as e:
                        logger.debug(f"Failed to set threadPerHost (non-fatal): {e}")

                    try:
                        _zap_get_json("ascan", "action", "setOptionMaxRuleDurationInMins",
                                      {"Integer": "20"}, timeout=5)
                        logger.debug("Set ascan max rule duration = 20m (deep/all mode)")
                    except Exception as e:
                        logger.debug(f"Failed to set maxRuleDuration (non-fatal): {e}")

                    try:
                        _zap_get_json("ascan", "action", "setOptionMaxScanDurationInMins",
                                      {"Integer": "720"}, timeout=5)
                        logger.debug("Set ascan max scan duration = 720m (deep/all mode)")
                    except Exception as e:
                        logger.debug(f"Failed to set maxScanDuration (non-fatal): {e}")
                else:
                    # safe default
                    try:
                        _zap_get_json("ascan", "action", "setOptionThreadPerHost", {"Integer": "2"}, timeout=5)
                        logger.debug("Set ascan threadPerHost = 2 (safe mode)")
                    except Exception:
                        pass

                # disable all scanners first in safe mode (best-effort)
                try:
                    if mode == "safe":
                        _zap_get_json("ascan", "action", "disableAllScanners", {}, timeout=5)
                        logger.debug("Disabled all scanners (safe mode)")
                except Exception as e:
                    logger.debug(f"disableAllScanners failed (non-fatal): {e}")

                # Choose which scanners to enable
                if mode == "all":
                    # enable everything discovered (best-effort)
                    resp = _zap_get_json("ascan", "view", "scanners", {}, timeout=20)
                    scanner_ids = []
                    if isinstance(resp, dict):
                        for v in resp.values():
                            if isinstance(v, list):
                                for s in v:
                                    sid = str(s.get("id") or s.get("scanId") or s.get("scannerId") or s.get("pluginId") or s.get("scan"))
                                    if sid:
                                        scanner_ids.append(sid)
                                break
                    elif isinstance(resp, list):
                        for s in resp:
                            sid = str(s.get("id") or s.get("scanId") or s.get("scannerId") or s.get("pluginId") or s.get("scan"))
                            if sid:
                                scanner_ids.append(sid)
                    if scanner_ids:
                        try:
                            ids_str = ",".join(scanner_ids)
                            _zap_get_json("ascan", "action", "enableScanners", {"ids": ids_str}, timeout=20)
                            logger.debug("Enabled all discovered scanners (all mode)")
                        except Exception as e:
                            logger.debug(f"enableScanners(all) failed (non-fatal): {e}")
                else:
                    # deep or safe: select a larger safe subset
                    preferred = ["40012", "40018", "20012"]  # legacy hints
                    max_select = 40 if mode == "deep" else 3
                    safe_ids = _select_safe_scanner_ids(preferred_ids=preferred, keyword_candidates=None, max_select=max_select)
                    if safe_ids:
                        try:
                            ids_str = ",".join(safe_ids)
                            _zap_get_json("ascan", "action", "enableScanners", {"ids": ids_str}, timeout=10)
                            logger.debug(f"Enabled scanner ids: {ids_str}")
                        except Exception as e:
                            logger.debug(f"enableScanners failed for ids={safe_ids} (non-fatal): {e}")
                    else:
                        logger.debug("No valid scanner ids discovered; skipping enableScanners tuning.")
            except Exception as e:
                logger.debug(f"Safe/deep tuning failed (continuing): {e}")
            # ------------------------------------------------------------------

            resp = _zap_get_json("ascan", "action", "scan", params, timeout=180)
            last_resp = resp

            if isinstance(resp, dict):
                val = str(resp.get("scan") or resp.get("scanId") or next(iter(resp.values())))
            else:
                val = str(resp)

            if val in ("0", "None", "", None):
                logger.warning(f"API returned scanId={val} on attempt {attempt}. Priming target and retrying.")
                _prime_target(url)
                time.sleep(2)
                continue

            _LAST_ASCAN_PROGRESS[str(val)] = 0
            _LAST_PROGRESS_TS[str(val)] = time.time()

            for wait_attempt in range(10):
                if _ascan_exists(val):
                    logger.debug(f"ascan id {val} confirmed in scans list")
                    return val
                logger.debug(f"Waiting for scan id {val} to register (wait {wait_attempt+1}/10)")
                time.sleep(1)

            logger.warning(
                f"scan id {val} not found after waiting; priming and retrying."
            )
            _prime_target(url)
            time.sleep(2)
            continue

        except Exception as e:
            logger.warning(f"ascan start attempt {attempt} failed: {e}")
            _prime_target(url)
            time.sleep(2)
            continue

    # diagnostics on final failure
    diag = {}
    try:
        diag["sites"] = _zap_get_json("core", "view", "sites", {}, timeout=20)
    except Exception as e:
        diag["sites_error"] = str(e)

    try:
        diag["hosts"] = _zap_get_json("core", "view", "hosts", {}, timeout=20)
    except Exception as e:
        diag["hosts_error"] = str(e)

    try:
        diag["scanners"] = _zap_get_json("ascan", "view", "scanners", {}, timeout=20)
    except Exception as e:
        diag["scanners_error"] = str(e)

    raise RuntimeError(
        "Failed to start active scan after all retries. "
        f"Last response={last_resp} Diagnostics={diag}"
    )


def ascan_status(scan_id: str) -> int:
    scan_id = str(scan_id)
    now = time.time()

    for attempt in range(5):
        if _ascan_exists(scan_id):
            break
        logger.debug(f"ascan_status: scanId {scan_id} not yet visible in scans list (attempt {attempt+1}/5)")
        time.sleep(1)
    else:
        cached = _LAST_ASCAN_PROGRESS.get(scan_id)
        if cached is not None:
            last_ts = _LAST_PROGRESS_TS.get(scan_id, now)
            if now - last_ts > ZAP_STALL_TIMEOUT:
                raise RuntimeError(
                    f"Scanner appears unstable: scanId {scan_id} not visible and last progress "
                    f"({cached}%) is older than {ZAP_STALL_TIMEOUT}s. Check process/container logs."
                )
            logger.debug(f"ascan_status: scanId {scan_id} not visible but returning cached progress {cached}% (fresh)")
            return cached
        logger.warning(f"ascan_status: scanId {scan_id} does not exist in scans list after waiting.")
        return 0

    params = {"scanId": scan_id}
    consecutive_conn_failures = 0
    for attempt in range(5):
        try:
            resp = _zap_get_json("ascan", "view", "status", params)
            if isinstance(resp, dict):
                pct = _safe_int(resp.get("status") or next(iter(resp.values())))
            else:
                pct = _safe_int(resp)
            prev = _LAST_ASCAN_PROGRESS.get(scan_id)
            _LAST_ASCAN_PROGRESS[scan_id] = pct
            if prev is None or pct != prev:
                _LAST_PROGRESS_TS[scan_id] = now
            else:
                _LAST_PROGRESS_TS.setdefault(scan_id, now)
            return pct
        except Exception as e:
            logger.debug(f"Ascan status call failed (attempt {attempt+1}/5) for scan {scan_id}: {e}")
            consecutive_conn_failures += 1
            time.sleep(1)

    try:
        scans = _ascan_list()
        for s in scans:
            if not isinstance(s, dict):
                continue
            sid = s.get("id") or s.get("scanId") or s.get("scan")
            if sid and str(sid) == scan_id:
                for key in ("progress", "status", "percent", "percentage"):
                    if key in s:
                        pct = _safe_int(s.get(key))
                        _LAST_ASCAN_PROGRESS[scan_id] = pct
                        _LAST_PROGRESS_TS[scan_id] = now
                        logger.debug(f"ascan_status: found progress for {scan_id} in scans list: {pct}% (via key='{key}')")
                        return pct
                for v in s.values():
                    try:
                        n = int(v)
                        _LAST_ASCAN_PROGRESS[scan_id] = n
                        _LAST_PROGRESS_TS[scan_id] = now
                        logger.debug(f"ascan_status: found numeric value for {scan_id} in scans list: {n}%")
                        return n
                    except Exception:
                        continue
    except Exception as e:
        logger.debug(f"ascan_status fallback parse of scans list failed: {e}")

    if consecutive_conn_failures >= ZAP_CONN_FAILURE_THRESHOLD:
        ok, ver = _probe_zap_version()
        if not ok:
            raise RuntimeError(
                f"API has been repeatedly unreachable when checking scan {scan_id} "
                f"(consecutive failures: {consecutive_conn_failures}). Probe failed: {ver}. "
                "This usually indicates the scanner is restarting/crashing or network/container issues. "
                "Check container logs and consider increasing memory or disabling heavy scan rules."
            )

    cached = _LAST_ASCAN_PROGRESS.get(scan_id)
    if cached is not None:
        last_ts = _LAST_PROGRESS_TS.get(scan_id, now)
        if now - last_ts > ZAP_STALL_TIMEOUT:
            raise RuntimeError(
                f"Active scan {scan_id} progress ({cached}%) has not changed for >{ZAP_STALL_TIMEOUT}s. "
                "Scanner may be stalled or unstable. Check logs/container health."
            )
        logger.debug(f"ascan_status: returning cached progress {cached}% for scanId {scan_id}")
        return cached

    logger.error(f"ascan_status: failed to fetch status for scanId {scan_id} and no cached progress found")
    return 0


# -----------------------
# ALERTS + REPORT
# -----------------------
def get_alerts(baseurl: str) -> List[Dict[str, Any]]:
    try:
        resp = _zap_get_json("core", "view", "alerts", {"baseurl": baseurl})
        if isinstance(resp, dict) and "alerts" in resp and isinstance(resp["alerts"], list):
            return resp["alerts"]
        if isinstance(resp, list):
            return resp
    except Exception as e:
        logger.debug(f"get_alerts failed: {e}")
    return []


def get_html_report() -> str:
    return _zap_get_other("core", "other", "htmlreport", {})


def _risk_badge_html(risk: Optional[str]) -> str:
    r = (risk or "").lower()
    color = "#9aa0a6"  # default gray
    if "high" in r:
        color = "#c62828"
    elif "medium" in r:
        color = "#f57c00"
    elif "low" in r:
        color = "#2e7d32"
    elif "inform" in r or "info" in r:
        color = "#607d8b"
    return f"<span style='display:inline-block;padding:4px 8px;border-radius:12px;background:{color};color:white;font-weight:700;font-size:12px'>{risk}</span>"


def _build_minimal_html_report_for_host(target_url: str, alerts: List[Dict[str, Any]]) -> str:
    """
    Build a tidy HTML report that ONLY contains alerts for the target host.
    Centered company name with two logos (left/right) spaced 2cm from the center.
    """
    parsed = urlparse(target_url)
    host = parsed.hostname or target_url
    ts = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())

    # Logo filenames placed in BASE_REPORT_DIR (relative). Change if you use absolute URLs.
    left_logo = "/Users/darshitayar/Desktop/VaptManagement /backend/media/OTlogo.jpg"
    right_logo = "/Users/darshitayar/Desktop/VaptManagement /backend/media/HomeIcon.png"

    rows = []
    for a in alerts:
        rows.append(
            "<tr>"
            f"<td style='white-space:nowrap'>{_risk_badge_html(a.get('risk'))}</td>"
            f"<td>{a.get('alert') or ''}</td>"
            f"<td style='word-break:break-all'>{(a.get('url') or '')}</td>"
            f"<td style='white-space:nowrap'>{(a.get('param') or '')}</td>"
            f"<td style='word-break:break-all'>{(a.get('evidence') or '')}</td>"
            "</tr>"
        )

    table = (
        "<div class='card'><table class='alerts-table'>"
        "<thead><tr><th>Risk</th><th>Alert</th><th>URL</th><th>Param</th><th>Evidence</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></div>" if rows else "<div class='card'><p style='margin:18px 0'>No alerts found for this host.</p></div>"
    )

    html = f"""<html>
    <head>
      <meta charset='utf-8'>
      <title>Security Scan Report - {host}</title>
      <style>
        body{{font-family:Arial,Helvetica,sans-serif;background:#f4f6f8;color:#222;margin:0;padding:20px}}
        .header{{display:flex;align-items:center;justify-content:space-between;padding:18px 24px;border-radius:10px;
                 background:linear-gradient(90deg,#0f1724,#06202b);color:white;box-shadow:0 6px 18px rgba(7,22,34,0.15)}}
        .logo{{height:90px;object-fit:contain}}
        .logo.left{{margin-right:2cm}}
        .logo.right{{margin-left:2cm}}
        .title{{text-align:center;flex:1}}
        .title h1{{margin:0;font-size:28px;letter-spacing:0.6px}}
        .title p{{margin:6px 0 0;color:#d1e8ff;font-size:14px}}
        .container{{max-width:1200px;margin:20px auto}}
        .summary{{display:flex;justify-content:space-between;align-items:center;margin:18px 0}}
        .meta{{color:#6b7280;font-size:13px}}
        .card{{background:white;padding:18px;border-radius:10px;box-shadow:0 8px 20px rgba(16,24,40,0.06);margin-top:12px}}
        .alerts-table{{width:100%;border-collapse:collapse}}
        .alerts-table th{{text-align:left;padding:10px 12px;background:#f1f5f9;color:#0f1724;border-bottom:2px solid #e6eef7}}
        .alerts-table td{{padding:12px;border-bottom:1px dashed #e6eef7;vertical-align:top}}
        .footer{{margin-top:20px;color:#6b7280;font-size:12px;text-align:center}}
        @media print{{ .header {{box-shadow: none}} .logo{{height:70px}} .logo.left{{margin-right:2cm}} .logo.right{{margin-left:2cm}} }}
      </style>
    </head>
    <body>
      <div class='container'>
        <div class='header'>
          <img src="{left_logo}" class="logo left" alt="Left Logo" onerror="this.style.display='none'"/>
          <div class="title">
            <h1>Orange Technolab Pvt. Ltd.</h1>
            <p>ISO 9001 &amp; 27001 Certified Company</p>
            <p style="margin-top:8px;color:#bfe0ff;font-size:13px">Security Scan Report for: <strong style="color:white">{target_url}</strong></p>
          </div>
          <img src="{right_logo}" class="logo right" alt="Right Logo" onerror="this.style.display='none'"/>
        </div>

        <div class="summary">
          <div class="meta">Host: <strong>{host}</strong></div>
          <div class="meta">Generated (UTC): <strong>{ts}</strong></div>
        </div>

        {table}

        <div class="footer card" style="background:transparent;box-shadow:none">
          <p>This report contains alerts filtered only to the scanned host: <strong>{host}</strong>.</p>
        </div>
      </div>
    </body>
    </html>"""
    return html


# -----------------------
# REPORT SANITIZER (ensure scanner name removed)
# -----------------------
def sanitize_zap_report(html: str, target_url: Optional[str] = None) -> str:
    try:
        # remove any explicit scanner names / product strings that may appear in the raw HTML
        html = re.sub(r"(?i)owasp\s*zap", "", html)
        html = re.sub(r"(?i)zap(\s+version)?[:\s]*[\d\.\-]*", "", html)
        html = re.sub(r"(?is)ZAP by.*?<", "<", html)
        html = re.sub(r'(?is)<img[^>]*src="data:image[^>]*">', "", html)
        return html
    except Exception as e:
        logger.error(f"Report sanitizer failed: {e}")
        return html


# -----------------------
# MAIN: deep_scan (strict, single-site)
# -----------------------
def deep_scan(
    url: str,
    scan_id: Optional[int] = None,
    save_alerts_to_db: bool = True,
    timeout_sleep: float = 2.0,
    include_subdomains: bool = False,
    deep_mode: bool = False,
    ascan_mode_override: Optional[str] = None,  # "safe" | "deep" | "all" if caller wants direct control
):
    """
    Performs a spider + active scan restricted to a freshly-created context that only includes
    the target host. Optional flags:
      - include_subdomains: widen context to include subdomains
      - deep_mode: run jquery/ajax spider first and use deeper ascan settings
      - ascan_mode_override: if provided, passed directly to ascan_start (overrides deep_mode)
    Returns (filtered_alerts, report_path).
    """
    try:
        ok, version = _probe_zap_version()
        if not ok:
            return None, f"Could not connect to scanner — {version}"

        logger.debug(f"Connected to scanner version {version}")

        if not url.startswith(("http://", "https://")):
            url = "http://" + url

        # Create a fresh, strict context for this scan (ensures isolation)
        try:
            context_name = create_strict_context_for_url(url)
            logger.debug(f"Using context: {context_name}")
            if include_subdomains and context_name:
                parsed = urlparse(url)
                host = parsed.hostname
                if host:
                    subdomain_regex = rf"^{parsed.scheme}://([a-z0-9\-]+\.)*{re.escape(host)}(:[0-9]+)?(/.*)?$"
                    try:
                        _zap_get_json("context", "action", "includeInContext", {"contextName": context_name, "regex": subdomain_regex})
                        logger.debug(f"Included subdomains in context {context_name}: {subdomain_regex}")
                    except Exception as e:
                        logger.debug(f"Failed to include subdomains in context (non-fatal): {e}")
        except Exception as e:
            logger.warning(f"Context creation failed (continuing without explicit context): {e}")
            context_name = None

        # Use ajax spider for deep_mode (SPA discovery) then classic spider as fallback/complement
        if deep_mode:
            try:
                ajax_id = ajax_spider_start(url, context_name=context_name)
                logger.debug(f"Ajax spider started: {ajax_id}")
                t0_ajax = time.time()
                while True:
                    pct_ajax = ajax_spider_status(ajax_id)
                    logger.debug(f"Ajax Spider status: {pct_ajax}%")
                    if pct_ajax >= 100:
                        break
                    if time.time() - t0_ajax > (ZAP_MAX_SCAN_TIME * 2):
                        return None, "Ajax Spider timeout"
                    time.sleep(timeout_sleep)
            except Exception as e:
                logger.debug(f"Ajax spider failed (falling back to classic spider): {e}")

        # Classic spider (also useful to hit non-JS endpoints)
        try:
            spider_id = spider_start(url, context_name=context_name, subtree_only=(not include_subdomains))
            logger.debug(f"Classic spider started: {spider_id}")
            t0 = time.time()
            while True:
                pct = spider_status(spider_id)
                logger.debug(f"Spider status: {pct}%")
                if pct >= 100:
                    break
                if time.time() - t0 > ZAP_MAX_SCAN_TIME:
                    return None, "Spider timeout"
                time.sleep(timeout_sleep)
        except Exception as e:
            logger.debug(f"Classic spider failed: {e}")

        # Start active scan. Decide mode: caller override > deep_mode flag > safe
        ascan_mode = "safe"
        if ascan_mode_override in ("safe", "deep", "all"):
            ascan_mode = ascan_mode_override
        else:
            ascan_mode = "deep" if deep_mode else "safe"

        try:
            ascan_id = ascan_start(url, context_name=context_name, in_scope_only=True, mode=ascan_mode)
        except Exception as e:
            logger.exception("Active scan failed to start:")
            return None, f"Active scan start failed: {e}"

        logger.debug(f"Active scan started: {ascan_id}")

        t0_ascan = time.time()
        while True:
            try:
                pct = ascan_status(ascan_id)
            except Exception as e:
                logger.exception("Active scan status check failed/raised:")
                return None, f"Active scan status failed: {e}"
            logger.debug(f"Active scan: {pct}%")
            if pct >= 100:
                break
            if time.time() - t0_ascan > ZAP_MAX_SCAN_TIME:
                return None, "Active scan timeout"
            time.sleep(timeout_sleep)

        try:
            alerts = get_alerts(url)
        except Exception:
            alerts = []

        parsed_target = urlparse(url)
        target_host = parsed_target.hostname
        filtered_alerts = []
        for a in (alerts or []):
            try:
                alert_url = a.get("url") or ""
                if alert_url:
                    parsed_a = urlparse(alert_url)
                    if parsed_a.hostname == target_host:
                        filtered_alerts.append(a)
                else:
                    filtered_alerts.append(a)
            except Exception:
                filtered_alerts.append(a)

        # Build and save a minimal HTML report that only contains the filtered alerts for the target host.
        try:
            html = _build_minimal_html_report_for_host(url, filtered_alerts)
            safe_scan_name = f"scan_{scan_id or int(time.time())}.html"
            report_path = os.path.join(BASE_REPORT_DIR, safe_scan_name)
            with open(report_path, "w", encoding="utf-8") as f:
                f.write(html)
        except Exception as e:
            logger.error(f"Failed to write minimal report to disk: {e}")
            report_path = None

        if scan_id and save_alerts_to_db:
            try:
                from .models import WebAppScan, ScanAlert
                scan_obj = WebAppScan.objects.filter(id=scan_id).first()
                if scan_obj:
                    ScanAlert.objects.filter(scan=scan_obj).delete()
                    for a in filtered_alerts:
                        ScanAlert.objects.create(
                            scan=scan_obj,
                            alert_id=str(a.get("id", "")),
                            alert=a.get("alert", ""),
                            risk=a.get("risk", ""),
                            url=a.get("url", ""),
                            param=a.get("param", ""),
                            evidence=a.get("evidence", ""),
                            other=a,
                        )
                    scan_obj.result_json = {"alerts_count": len(filtered_alerts), "raw_alerts": filtered_alerts}
                    scan_obj.html_report_path = report_path
                    scan_obj.save()
            except Exception as e:
                logger.error(f"DB saving failed: {e}")

        return filtered_alerts, report_path

    except Exception as e:
        logger.exception("deep_scan failed:")
        return None, f"deep_scan error: {e}"

