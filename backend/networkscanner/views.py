# backend/networkscanner/views.py
import os
import io
import json
import socket
import ssl
import logging
import re
import time
import shutil
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse

from django.conf import settings
from django.http import JsonResponse, FileResponse
from django.utils import timezone
from django.shortcuts import get_object_or_404

import requests
import whois

logger = logging.getLogger(__name__)

from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

# Try import nmap (python-nmap wrapper). The system nmap binary must also be installed for full scanning.
try:
    import nmap  # python-nmap wrapper
    NM_AVAILABLE = True
except Exception:
    NM_AVAILABLE = False

from reportlab.platypus import (
    SimpleDocTemplate,
    Table,
    TableStyle,
    Spacer,
    Paragraph,
    PageBreak,
    Image,
)
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

from .models import NetworkScan

# -------------------------
# Configuration & Defaults
# -------------------------
MAX_HOSTS_ALLOWED = getattr(settings, "VAPT_MAX_HOSTS_ALLOWED", 1024)
DEFAULT_HTTP_TIMEOUT = getattr(settings, "DOMAIN_SCAN_HTTP_TIMEOUT", 7)
# IMPORTANT: discovery-oriented default (no service-detection) — used when frontend doesn't override
DEFAULT_NMAP_PORTS = getattr(settings, "DOMAIN_SCAN_NMAP_PORTS", "1-1024")
DEFAULT_NMAP_ARGS = getattr(settings, "DOMAIN_SCAN_NMAP_ARGS", "-sS -Pn -T4 --open")
PDF_HOST_ROW_LIMIT = getattr(settings, "VAPT_PDF_HOST_ROW_LIMIT", 200)
EXECUTOR = ThreadPoolExecutor(max_workers=getattr(settings, "VAPT_EXECUTOR_WORKERS", 3))

# Banner/probe timeouts
BANNER_READ_BYTES = 2048
BANNER_TIMEOUT = 1.2
TLS_TIMEOUT = 3.0

# -------------------------
# Helpers
# -------------------------
def normalize_input(raw: str):
    """
    Return (scheme, host, base_url).
    Accepts single host like example.com or http://1.2.3.4:8080
    For CIDR ranges (e.g. 192.168.0.0/24) returns (scheme, cidr, base)
    Rejects lists of hosts separated by comma/space.
    """
    if not raw:
        return None, None, None
    r = raw.strip()

    # If pure CIDR provided, accept it
    cidr_match = re.match(r"^(\d{1,3}\.){3}\d{1,3}/\d{1,2}$", r)
    if cidr_match:
        return "http", r, f"http://{r}"

    # Reject multi-target inputs
    if "," in r or (" " in r and not r.startswith("http")):
        return None, None, None

    if "://" not in r:
        r = "http://" + r
    parsed = urlparse(r)
    scheme = parsed.scheme or "http"
    host = parsed.netloc or parsed.path
    host = host.split("/")[0]
    base = f"{scheme}://{host}"
    return scheme, host, base


def parse_port_spec_to_ranges(ports_spec):
    """
    parse string like "1-1024" or "22,80,443" to list of (start,end) tuples
    """
    if not ports_spec:
        return [(1, 1024)]
    ps = str(ports_spec).strip()
    # Support commas, semicolons
    parts = [p.strip() for p in re.split(r"[;,]", ps) if p.strip()]
    ranges = []
    for p in parts:
        if "-" in p:
            try:
                start, end = p.split("-", 1)
                s = int(start)
                e = int(end)
                if s > e:
                    s, e = e, s
                ranges.append((max(1, s), min(65535, e)))
            except Exception:
                continue
        else:
            try:
                v = int(p)
                if 1 <= v <= 65535:
                    ranges.append((v, v))
            except Exception:
                continue
    if not ranges:
        return [(1, 1024)]
    return ranges


def split_ranges_into_chunks(ranges, chunk_size=128):
    """
    Convert list of (s,e) into chunks like ["1-128","129-256",...]
    """
    chunks = []
    for s, e in ranges:
        current = s
        while current <= e:
            chunk_end = min(e, current + chunk_size - 1)
            if current == chunk_end:
                chunks.append(str(current))
            else:
                chunks.append(f"{current}-{chunk_end}")
            current = chunk_end + 1
    cleaned = [c for c in chunks if c and c.strip()]
    return cleaned


def estimate_nmap_chunks_for_ports(ports_spec, chunk_size=128):
    ranges = parse_port_spec_to_ranges(ports_spec)
    return split_ranges_into_chunks(ranges, chunk_size=chunk_size)


# -------------------------
# TCP connect fallback scanner
# -------------------------
def tcp_port_worker(host, port, timeout=0.6):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return int(port), True, None
    except Exception as e:
        return int(port), False, str(e)


def parse_port_list_from_ranges(ranges, max_ports=3000):
    ports = []
    for s, e in ranges:
        for p in range(max(1, s), min(65535, e) + 1):
            ports.append(p)
            if len(ports) >= max_ports:
                break
        if len(ports) >= max_ports:
            break
    return sorted(set(ports))


def tcp_port_scan(hostname, ports_spec, timeout=0.6, max_workers=200, progress_cb=None):
    """
    Threaded TCP connect scan fallback. Returns list of dicts similar to nmap_summary entries.
    """
    ranges = parse_port_spec_to_ranges(ports_spec)
    ports = parse_port_list_from_ranges(ranges, max_ports=3000)
    if not ports:
        return []

    open_ports = []
    worker_count = min(max_workers, len(ports))
    chunk_notify = max(1, len(ports) // (worker_count * 2))

    with ThreadPoolExecutor(max_workers=worker_count) as ex:
        futures = {ex.submit(tcp_port_worker, hostname, p, timeout): p for p in ports}
        done_count = 0
        for fut in as_completed(futures):
            done_count += 1
            try:
                port, ok, err = fut.result()
            except Exception as e:
                port = futures.get(fut, None)
                ok = False
                err = str(e)
            if ok:
                open_ports.append({"port": int(port), "protocol": "tcp", "state": "open", "name": "", "product": None, "version": None})
            if callable(progress_cb) and (done_count % chunk_notify == 0 or done_count == len(ports)):
                try:
                    progress_cb(1, f"tcp scan {done_count}/{len(ports)} ports for {hostname}")
                except Exception:
                    pass

    open_ports.sort(key=lambda x: int(x.get("port", 0)))
    return open_ports


# -------------------------
# Service banner / TLS probe
# -------------------------
def probe_service_banner(host, port, connect_timeout=BANNER_TIMEOUT, read_timeout=BANNER_TIMEOUT):
    """
    Best-effort banner grab and TLS detection. Returns:
      {'banner': str|None, 'is_tls': bool, 'inferred_service': str|None}
    """
    out = {"banner": None, "is_tls": False, "inferred_service": None}
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(connect_timeout)
        s.connect((host, int(port)))
    except Exception:
        return out

    # Try quick TLS handshake for known TLS ports or if handshake possible
    try:
        if port in (443, 465, 993, 995, 8443, 9443):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                tls_sock = ctx.wrap_socket(s, server_hostname=host, do_handshake_on_connect=True)
                out["is_tls"] = True
                try:
                    cert = tls_sock.getpeercert()
                    if cert:
                        subj = cert.get("subject")
                        out["banner"] = f"TLS cert subject: {subj}"
                except Exception:
                    pass
                try:
                    tls_sock.settimeout(read_timeout)
                    data = tls_sock.recv(BANNER_READ_BYTES)
                    if data:
                        out["banner"] = data.decode("utf-8", errors="ignore").strip()
                except Exception:
                    pass
                try:
                    tls_sock.close()
                except Exception:
                    pass
                return out
            except Exception:
                # TLS handshake failed, fall through to plaintext probe
                try:
                    s.close()
                except Exception:
                    pass
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(connect_timeout)
                try:
                    s.connect((host, int(port)))
                except Exception:
                    return out
    except Exception:
        # ignore TLS probe errors
        pass

    # Plain TCP banner read, with a gentle HTTP probe attempt
    try:
        s.settimeout(read_timeout)
        data = s.recv(BANNER_READ_BYTES)
        if data:
            out["banner"] = data.decode("utf-8", errors="ignore").strip()
    except Exception:
        try:
            # Try minimal HTTP HEAD
            s.settimeout(read_timeout)
            s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            data = s.recv(BANNER_READ_BYTES)
            if data:
                out["banner"] = data.decode("utf-8", errors="ignore").strip()
        except Exception:
            pass
    try:
        s.close()
    except Exception:
        pass

    banner = (out["banner"] or "").lower()
    if banner:
        if "http" in banner or "server:" in banner or "get " in banner:
            out["inferred_service"] = "http"
        elif "smtp" in banner or "esmtp" in banner or "ehlo" in banner or "220" in banner:
            out["inferred_service"] = "smtp"
        elif "imap" in banner:
            out["inferred_service"] = "imap"
        elif "pop3" in banner:
            out["inferred_service"] = "pop3"
        elif "ssh" in banner:
            out["inferred_service"] = "ssh"
        elif "ftp" in banner:
            out["inferred_service"] = "ftp"
        else:
            # extract first token as a fallback service hint
            token = banner.splitlines()[0].strip().split(" ")[0][:80]
            if token:
                out["inferred_service"] = token
    else:
        # fallback by well-known ports
        if port in (80, 8080, 8000, 8443):
            out["inferred_service"] = "http"
        elif port in (25, 587, 465):
            out["inferred_service"] = "smtp"
        elif port in (110, 995):
            out["inferred_service"] = "pop3"
        elif port in (143, 993):
            out["inferred_service"] = "imap"
        elif port == 22:
            out["inferred_service"] = "ssh"

    return out


# -------------------------
# Nmap phase 1 & 2 functions (2-phase scanning)
# -------------------------
def _merge_scan_into(merged_scan, nm_scan_result):
    """
    Merge nm._scan_result['scan'] structure into merged_scan['scan'] safely.
    """
    if not nm_scan_result:
        return
    scan_map = nm_scan_result.get("scan", {}) or {}
    for host_ip, host_data in (scan_map or {}).items():
        if host_ip not in merged_scan["scan"]:
            merged_scan["scan"][host_ip] = {}
        if not isinstance(host_data, dict):
            continue
        for proto_key, proto_data in (host_data or {}).items():
            merged_scan["scan"][host_ip].setdefault(proto_key, {})
            # Case dict: mapping port->info
            if isinstance(proto_data, dict):
                for port_str, info in proto_data.items():
                    try:
                        merged_scan["scan"][host_ip][proto_key][str(port_str)] = info
                    except Exception:
                        continue
            # Case list: list of dicts with 'port' or 'portid'
            elif isinstance(proto_data, list):
                for entry in proto_data:
                    if not isinstance(entry, dict):
                        continue
                    p = entry.get("port") or entry.get("portid")
                    if p is None:
                        continue
                    merged_scan["scan"][host_ip][proto_key][str(p)] = entry
            else:
                logger.debug("Unexpected proto_data type for %s: %s", proto_key, type(proto_data))


def nmap_phase1_discovery(target, ports, chunk_size=128, progress_cb=None, stop_check_cb=None):
    """
    Phase 1: FAST discovery of open ports across chunks. Does NOT perform version detection.
    Returns merged_scan: {"scan": {host_ip: {proto: {port: info}}}}
    """
    merged_scan = {"scan": {}}
    is_cidr = bool(re.match(r"^\d+\.\d+\.\d+\.\d+/\d+$", str(target)))
    nmap_binary = shutil.which("nmap")
    if not NM_AVAILABLE and not nmap_binary:
        # CIDR requires nmap binary at least
        if is_cidr:
            return merged_scan
        # fallback for single host via tcp connect
        try:
            summary = tcp_port_scan(target, ports, timeout=0.6, max_workers=200, progress_cb=progress_cb)
            # convert summary into merged_scan shape under host IP
            try:
                ip = socket.gethostbyname(target)
            except Exception:
                ip = target
            merged_scan["scan"].setdefault(ip, {})
            merged_scan["scan"][ip].setdefault("tcp", {})
            for s in summary:
                p = int(s.get("port")) if isinstance(s, dict) else int(s)
                merged_scan["scan"][ip]["tcp"][str(p)] = {"state": "open"}
            return merged_scan
        except Exception:
            return merged_scan

    # build chunks
    ranges = parse_port_spec_to_ranges(ports)
    chunks = split_ranges_into_chunks(ranges, chunk_size=chunk_size)
    if not chunks:
        chunks = ["1-1024"]

    try:
        nm = nmap.PortScanner()
    except Exception as e:
        logger.warning("nmap.PortScanner init failed for phase1: %s", e)
        return merged_scan

    for idx, chunk in enumerate(chunks, start=1):
        if callable(stop_check_cb) and stop_check_cb():
            logger.info("Discovery stopped by user")
            return merged_scan
        try:
            # discovery: SYN scan if root, else Connect scan
            # Check for root privileges
            try:
                is_root = (os.geteuid() == 0)
            except Exception:
                is_root = False
            
            discovery_args = "-sS -Pn --open -T4" if is_root else "-sT -Pn --open -T4"
            
            nm.scan(hosts=str(target), ports=str(chunk), arguments=discovery_args)
            raw = getattr(nm, "_scan_result", {}) or {}
            _merge_scan_into(merged_scan, raw)
        except Exception as e:
            logger.warning("Phase1 chunk failed for %s ports=%s: %s", target, chunk, e)
            # continue to next chunk
        if callable(progress_cb):
            try:
                progress_cb(1, f"discovery chunk {idx}/{len(chunks)} for {target}")
            except Exception:
                pass

    return merged_scan


def nmap_phase2_services(target, merged_scan, progress_cb=None, stop_check_cb=None):
    """
    Phase 2: Service/version enrichment. Only scans discovered open ports (per-host).
    Merges results back into merged_scan in-place and returns merged_scan.
    """
    if not merged_scan or "scan" not in merged_scan:
        return merged_scan

    nmap_binary = shutil.which("nmap")
    if not NM_AVAILABLE and not nmap_binary:
        # no enrichment possible
        return merged_scan

    try:
        nm = nmap.PortScanner()
    except Exception as e:
        logger.warning("nmap.PortScanner init failed for phase2: %s", e)
        return merged_scan

    hosts = list(merged_scan["scan"].keys())
    for idx, host_ip in enumerate(hosts, start=1):
        if callable(stop_check_cb) and stop_check_cb():
            logger.info("Phase2 stopped by user")
            return merged_scan
        # gather tcp open ports for this host
        proto_map = merged_scan["scan"].get(host_ip, {})
        tcp_ports = []
        if isinstance(proto_map, dict):
            tcp_ports = [int(p) for p in proto_map.get("tcp", {}).keys() if str(p).isdigit()]
        if not tcp_ports:
            if callable(progress_cb):
                try:
                    progress_cb(1, f"phase2 skip {idx}/{len(hosts)} {host_ip}")
                except Exception:
                    pass
            continue

        # prepare ports string
        # group into comma separated sorted
        tcp_ports_sorted = sorted(set(tcp_ports))
        ports_str = ",".join(str(p) for p in tcp_ports_sorted)

        try:
            nm.scan(hosts=str(host_ip), ports=ports_str, arguments="-sV -Pn -T4")
            raw = getattr(nm, "_scan_result", {}) or {}
            _merge_scan_into(merged_scan, raw)
        except Exception as e:
            logger.warning("Phase2 service scan failed for %s ports=%s: %s", host_ip, ports_str, e)

        if callable(progress_cb):
            try:
                progress_cb(1, f"service enrich {idx}/{len(hosts)} for {host_ip}")
            except Exception:
                pass

    return merged_scan


# -------------------------
# Existing do_nmap_scan_single (kept for backwards compatibility)
# -------------------------
def do_nmap_scan_single(target, ports, args, retries=3, retry_sleep=1, chunk_size=128, progress_cb=None, stop_check_cb=None):
    """
    Robust wrapper around python-nmap + system nmap.
    Kept for compatibility but the pipeline now prefers the 2-phase functions above.
    """
    # If target is CIDR and no nmap binary/module -> error
    is_cidr = bool(re.match(r"^\d+\.\d+\.\d+\.\d+/\d+$", str(target)))
    nmap_binary = shutil.which("nmap")

    if not NM_AVAILABLE and not nmap_binary:
        if is_cidr:
            return {"nmap_summary": [], "nmap_raw": {"scan": {}}, "error": "nmap binary or python-nmap required for CIDR scans"}
        # fallback to tcp connect scan for single hosts
        try:
            summary = tcp_port_scan(target, ports, timeout=0.6, max_workers=200, progress_cb=progress_cb)
            return {"nmap_summary": summary, "nmap_raw": {"scan": {}}, "error": None}
        except Exception as e:
            return {"nmap_summary": [], "nmap_raw": {"scan": {}}, "error": f"tcp fallback failed: {e}"}

    # Adjust args if not root
    try:
        running_as_root = (os.geteuid() == 0)
    except Exception:
        running_as_root = False
    safe_args = str(args or DEFAULT_NMAP_ARGS)
    if not running_as_root:
        safe_args = safe_args.replace("-sS", "-sT")

    # If python-nmap present, use its PortScanner wrapper which internally uses nmap binary.
    try:
        nm = nmap.PortScanner()
    except Exception as e:
        logger.warning("Failed to init nmap.PortScanner(): %s", e)
        # If PortScanner fails but nmap binary exists, rely on tcp fallback as last resort
        if not nmap_binary:
            return {"nmap_summary": [], "nmap_raw": {"scan": {}}, "error": f"nmap.PortScanner init failed: {e}"}
        try:
            # As a last attempt, try tcp fallback for single host
            summary = tcp_port_scan(target, ports, timeout=0.6, max_workers=200, progress_cb=progress_cb)
            return {"nmap_summary": summary, "nmap_raw": {"scan": {}}, "error": None}
        except Exception as ee:
            return {"nmap_summary": [], "nmap_raw": {"scan": {}}, "error": f"fallback failed: {ee}"}

    ranges = parse_port_spec_to_ranges(ports)
    chunks = split_ranges_into_chunks(ranges, chunk_size=chunk_size)
    if not chunks:
        chunks = ["1-1024"]

    merged_scan = {"scan": {}}
    last_exc = None

    for idx, port_chunk in enumerate(chunks, start=1):
        if callable(stop_check_cb) and stop_check_cb():
            logger.info("Scan stopped by user during chunk processing")
            return {"nmap_summary": [], "nmap_raw": merged_scan, "error": "Scan stopped by user"}

        attempt_args = safe_args
        chunk_succeeded = False
        for attempt in range(1, retries + 1):
            try:
                nm.scan(hosts=str(target), ports=str(port_chunk), arguments=attempt_args)
                chunk_succeeded = True
                break
            except Exception as e:
                last_exc = e
                logger.warning("nmap chunk attempt %s failed for %s ports=%s: %s", attempt, target, port_chunk, e)
                attempt_args = attempt_args.replace("-T4", "-T3").replace("-T3", "-T2").replace("-sS", "-sT")
                time.sleep(retry_sleep)

        if callable(progress_cb):
            try:
                progress_cb(1, f"nmap chunk {idx}/{len(chunks)} for {target}")
            except Exception:
                pass

        # Merge raw result from nm._scan_result for this chunk
        try:
            raw = getattr(nm, "_scan_result", {}) or {}
            _merge_scan_into(merged_scan, raw)
        except Exception as e:
            logger.exception("Failed to merge nmap chunk result: %s", e)

    # Build final consolidated port list
    final_ports = []
    try:
        for host_ip, host_data in (merged_scan.get("scan", {}) or {}).items():
            if not isinstance(host_data, dict):
                continue
            for proto, ports_dict in (host_data or {}).items():
                if isinstance(ports_dict, dict):
                    for port_str, info in ports_dict.items():
                        # normalize port number
                        try:
                            pnum = int(str(port_str))
                        except Exception:
                            try:
                                pnum = int(info.get("port", 0)) if isinstance(info, dict) else None
                            except Exception:
                                pnum = None
                        if pnum is None:
                            continue

                        # Extract state, name, product, version safely
                        state = None
                        service_name = ""
                        product = None
                        version = None

                        if isinstance(info, dict):
                            # nmap may nest service under 'state' etc.
                            state = info.get("state") or info.get("status") or None
                            if isinstance(state, dict):
                                state = state.get("state") or state.get("name") or None
                            name_candidate = info.get("name")
                            if name_candidate and str(name_candidate).strip() and str(name_candidate).strip().lower() != "unknown":
                                service_name = str(name_candidate)
                            else:
                                svc2 = info.get("service") or info.get("product") or ""
                                service_name = str(svc2) if svc2 else ""
                            product = info.get("product") if isinstance(info.get("product"), str) else info.get("product")
                            version = info.get("version") if isinstance(info.get("version"), str) else info.get("version")
                        elif isinstance(info, str):
                            state = info
                        else:
                            # other shapes
                            state = None

                        final_ports.append(
                            {
                                "port": int(pnum),
                                "protocol": proto,
                                "state": state,
                                "name": service_name,
                                "product": product,
                                "version": version,
                                "raw_info": info,
                            }
                        )
    except Exception:
        logger.exception("Failed building final port list from merged_scan")

    # De-duplicate and sort by port. Prefer 'open' or richer info.
    try:
        unique = {}
        for p in final_ports:
            key = (int(p.get("port", 0)), p.get("protocol", "tcp"))
            existing = unique.get(key)
            if existing is None:
                unique[key] = p
            else:
                prefer_new = False
                if p.get("state") == "open" and existing.get("state") != "open":
                    prefer_new = True
                elif p.get("product") and not existing.get("product"):
                    prefer_new = True
                if prefer_new:
                    unique[key] = p
        final_ports = sorted(unique.values(), key=lambda x: int(x.get("port", 0)))
    except Exception:
        pass

    # If nmap found nothing and target is single host, fallback to tcp connect scan
    if not final_ports and not is_cidr:
        try:
            logger.info("Nmap returned no ports for %s — attempting tcp connect fallback", target)
            fallback_summary = tcp_port_scan(target, ports, timeout=0.6, max_workers=200, progress_cb=progress_cb)
            if fallback_summary:
                return {"nmap_summary": fallback_summary, "nmap_raw": merged_scan, "error": None}
        except Exception:
            pass

    return {"nmap_summary": final_ports, "nmap_raw": merged_scan, "error": None}


# -------------------------
# Probes (HTTP / TLS / WHOIS)
# -------------------------
def http_probe(base_url, timeout=DEFAULT_HTTP_TIMEOUT):
    out = {"status_code": None, "final_url": None, "headers": None, "error": None, "elapsed": None}
    try:
        r = requests.get(base_url, timeout=timeout, allow_redirects=True, headers={"User-Agent": "VAPT-Scanner/1.0"})
        out["status_code"] = r.status_code
        out["final_url"] = r.url
        out["headers"] = {k: str(v)[:2000] for k, v in r.headers.items()}
        out["elapsed"] = getattr(r, "elapsed", None).total_seconds() if getattr(r, "elapsed", None) else None
    except Exception as e:
        out["error"] = str(e)
    return out


def get_tls_info(hostname, port=443, timeout=TLS_TIMEOUT):
    out = {"subject": None, "issuer": None, "notBefore": None, "notAfter": None, "error": None}
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                out["subject"] = cert.get("subject")
                out["issuer"] = cert.get("issuer")
                out["notBefore"] = cert.get("notBefore")
                out["notAfter"] = cert.get("notAfter")
    except Exception as e:
        out["error"] = str(e)
    return out


def fetch_whois(target):
    try:
        data = whois.whois(target)
        return {k: str(v) for k, v in data.items() if v}
    except Exception as e:
        return {"error": str(e)}


# -------------------------
# Per-host scan (single host or CIDR => returns list of host dicts)
# -------------------------
def run_network_scan(target_host, ports, nmap_args, base_url=None, progress_cb=None, stop_check_cb=None):
    """
    Unified scan logic returns LIST of host result dicts:
    [
      {"host": "example.com", "ip": "1.2.3.4", "ports": [...], "http": {...}, "tls": {...}, "whois": {...}},
      ...
    ]
    Implements the 2-phase scanning pipeline:
      1) phase1: discovery (fast, no -sV)
      2) phase2: service enrichment on discovered open ports only
    Falls back to tcp_port_scan() for single-host if nmap isn't available.
    """
    # normalize target (strip protocol if present) to ensure nmap/socket works
    try:
        _, cleaned_host, _ = normalize_input(target_host)
        if cleaned_host:
            target_host = cleaned_host
    except Exception:
        pass

    # detect cidr
    is_cidr = bool(re.match(r"^\d+\.\d+\.\d+\.\d+/\d+$", target_host))

    # Phase 1: discovery
    merged_scan = nmap_phase1_discovery(target_host, ports, chunk_size=128, progress_cb=progress_cb, stop_check_cb=stop_check_cb)

    # If phase1 returned empty and it's a single host, fallback to tcp_port_scan summary
    if (not merged_scan.get("scan")) and not is_cidr:
        # tcp fallback summary as list of dicts
        summary_ports = tcp_port_scan(target_host, ports, timeout=0.6, max_workers=200, progress_cb=progress_cb)
        ip = target_host
        try:
            ip = socket.gethostbyname(target_host)
        except Exception:
            pass

        enriched_ports = []
        for p in summary_ports:
            try:
                port_num = int(p.get("port") if isinstance(p, dict) else p)
            except Exception:
                continue
            name = p.get("name") if isinstance(p, dict) else ""
            state = p.get("state") if isinstance(p, dict) else "open"
            product = p.get("product") if isinstance(p, dict) else None
            version = p.get("version") if isinstance(p, dict) else None

            if not name or (isinstance(name, str) and name.lower().startswith("tcpwrap")) or name.strip() == "":
                try:
                    probe = probe_service_banner(ip, port_num)
                    inferred = probe.get("inferred_service")
                    banner = probe.get("banner")
                    if inferred:
                        name = inferred
                    elif banner:
                        name = (banner.split("\n", 1)[0])[:80]
                except Exception:
                    pass

            enriched_ports.append({"port": port_num, "protocol": "tcp", "state": state, "name": name or "", "product": product, "version": version})

        entry = {
            "host": target_host,
            "ip": ip,
            "ports": enriched_ports,
            "http": None,
            "tls": None,
            "whois": None,
            "error": None
        }

        try:
            entry["http"] = http_probe(f"http://{target_host}")
            entry["tls"] = get_tls_info(target_host)
            if not re.match(r"^(\d{1,3}\.){3}\d{1,3}$", target_host):
                entry["whois"] = fetch_whois(target_host)
        except Exception:
            pass

        return [entry]

    # Phase 2: enrich discovered open ports with -sV per-host
    try:
        merged_scan = nmap_phase2_services(target_host, merged_scan, progress_cb=progress_cb, stop_check_cb=stop_check_cb)
    except Exception:
        logger.exception("Phase2 enrichment failed; continuing with discovery results")

    raw_nmap = merged_scan or {}
    raw_data = raw_nmap.get("scan", {}) or {}

    host_results = []

    # Process merged raw_data which may contain multiple hosts (CIDR or reverse lookup)
    for ip, host_data in raw_data.items():
        host_ports = []

        if not isinstance(host_data, dict):
            continue

        for proto, pdict in host_data.items():
            if not isinstance(pdict, dict):
                continue

            for pnum, pinfo in pdict.items():
                # normalize and extract
                state = None
                name = ""
                product = None
                version = None

                if isinstance(pinfo, dict):
                    # common shapes: {'state':'open', 'name':'http', ...} or nested
                    state = pinfo.get("state") or pinfo.get("status") or None
                    if isinstance(state, dict):
                        state = state.get("state") or state.get("name") or None
                    name_candidate = pinfo.get("name")
                    if name_candidate and str(name_candidate).strip() and str(name_candidate).strip().lower() != "unknown":
                        name = str(name_candidate)
                    else:
                        svc2 = pinfo.get("service") or pinfo.get("product") or ""
                        name = str(svc2) if svc2 else ""
                    product = pinfo.get("product") if isinstance(pinfo.get("product"), str) else pinfo.get("product")
                    version = pinfo.get("version") if isinstance(pinfo.get("version"), str) else pinfo.get("version")
                    # also handle some nmap shapes where service details nested in "service" dict
                    if not name and isinstance(pinfo.get("service"), dict):
                        svc = pinfo.get("service")
                        nm_name = svc.get("name") or svc.get("product") or ""
                        if nm_name:
                            name = str(nm_name)
                        if not product and svc.get("product"):
                            product = svc.get("product")
                        if not version and svc.get("version"):
                            version = svc.get("version")
                elif isinstance(pinfo, str):
                    state = pinfo
                else:
                    # try common list/array shape
                    try:
                        if isinstance(pinfo, (list, tuple)) and pinfo:
                            candidate = pinfo[0]
                            if isinstance(candidate, dict):
                                state = candidate.get("state") or None
                                name = candidate.get("name") or ""
                                product = candidate.get("product") or None
                                version = candidate.get("version") or None
                    except Exception:
                        pass

                try:
                    port_int = int(str(pnum))
                except Exception:
                    try:
                        port_int = int(pinfo.get("port")) if isinstance(pinfo, dict) else None
                    except Exception:
                        port_int = None

                if port_int is None:
                    continue

                # If state missing but we have name/product -> assume open
                if not state and (name or product or version):
                    state = "open"

                needs_probe = False
                if state and str(state).lower() == "open":
                    if not name or str(name).strip() == "" or str(name).lower().startswith("tcpwrap") or str(name).lower() in ("unknown", "filtered"):
                        needs_probe = True
                else:
                    if str(state).lower() in ("open|filtered", "openfiltered", "filtered", ""):
                        needs_probe = True

                inferred_name = name
                inferred_product = product
                inferred_version = version

                if needs_probe:
                    try:
                        probe = probe_service_banner(ip, port_int)
                        if probe.get("inferred_service"):
                            inferred_name = probe.get("inferred_service")
                        elif probe.get("banner"):
                            b = probe.get("banner").splitlines()[0].strip()[:200]
                            if b:
                                inferred_name = inferred_name or b
                        if probe.get("is_tls") and not inferred_name:
                            inferred_name = "https"
                    except Exception:
                        pass

                if str(state).lower() == "open" or needs_probe:
                    host_ports.append({
                        "port": port_int,
                        "protocol": proto,
                        "state": state or "open",
                        "name": inferred_name or "",
                        "product": inferred_product,
                        "version": inferred_version
                    })

        host_ports.sort(key=lambda x: x['port'])

        # extract hostname if available
        hostnames_list = host_data.get('hostnames', []) if isinstance(host_data, dict) else []
        name = ip
        if isinstance(hostnames_list, list) and hostnames_list:
            first_hn = hostnames_list[0]
            if isinstance(first_hn, dict):
                name = first_hn.get('name', ip)
            elif isinstance(first_hn, str):
                name = first_hn
        if not name:
            name = ip

        entry = {
            "host": name,
            "ip": ip,
            "ports": host_ports,
            "http": None,
            "tls": None,
            "whois": None
        }

        # For non-CIDR single-host like scans, do HTTP/TLS probe
        if not is_cidr:
            try:
                entry["http"] = http_probe(f"http://{entry['host']}")
                entry["tls"] = get_tls_info(entry['host'])
            except Exception:
                pass

        # WHOIS for hostnames only
        if not re.match(r"^(\d{1,3}\.){3}\d{1,3}$", name):
            try:
                entry["whois"] = fetch_whois(name)
            except Exception:
                entry["whois"] = {"error": "whois failed"}

        host_results.append(entry)

    return host_results


def run_host_scan(target_host, ports, nmap_args, base_url=None, progress_cb=None):
    """
    Backwards-compatible single-host wrapper returning the first host result.
    """
    results = run_network_scan(target_host, ports, nmap_args, base_url=base_url, progress_cb=progress_cb)
    if results:
        return results[0]
    return {"host": target_host, "ports": [], "error": "No results"}


# -------------------------
# Background runner
# -------------------------
def background_scan_task(scan_id, target_host, ports, nmap_args, user_id=None):
    scan_obj = NetworkScan.objects.filter(id=scan_id).first()
    if not scan_obj:
        logger.error("Missing scan id %s", scan_id)
        return

    try:
        chunk_size = 128
        port_chunks = estimate_nmap_chunks_for_ports(ports, chunk_size=chunk_size)
        chunks_per_host = max(1, len(port_chunks))
        estimated_total_steps = max(1, 1 + chunks_per_host + 2)  # resolve + nmap chunks + http + tls

        scan_obj.status = NetworkScan.STATUS_RUNNING
        scan_obj.progress = 0
        scan_obj.progress_total = estimated_total_steps
        scan_obj.progress_message = "Starting scan..."
        scan_obj.scan_started_at = timezone.now()
        scan_obj.save()

        completed_steps = 0
        host_results = []

        def progress_cb(increment=1, message=None):
            nonlocal completed_steps, scan_obj, host_results
            completed_steps += increment
            if completed_steps > scan_obj.progress_total:
                completed_steps = scan_obj.progress_total
            try:
                scan_obj.progress = completed_steps
                if message:
                    scan_obj.progress_message = str(message)
                scan_obj.hosts = host_results
                scan_obj.total_hosts = len(host_results)
                scan_obj.total_open_ports = sum(len(h.get("ports", [])) for h in host_results)
                scan_obj.save(update_fields=["progress", "progress_message", "hosts", "total_hosts", "total_open_ports"])
            except Exception:
                logger.exception("progress_cb save failed")

        # Resolve
        scan_obj.progress_message = f"Resolving {target_host} ..."
        scan_obj.save(update_fields=["progress_message"])
        try:
            ip = socket.gethostbyname(target_host)
        except Exception:
            ip = target_host
        progress_cb(1, f"resolve {target_host}")

        # Run unified runner (handles CIDR or single-host)
        host_results = run_network_scan(
            target_host,
            ports,
            nmap_args,
            base_url=None,
            progress_cb=progress_cb,
            stop_check_cb=lambda: NetworkScan.objects.filter(id=scan_id).first().status == "stopped"
        )

        # Persist results
        try:
            scan_obj.hosts = host_results
            scan_obj.total_hosts = len(host_results)
            scan_obj.total_open_ports = sum(len(h.get("ports", [])) for h in host_results)
            try:
                scan_obj.raw_nmap_text = json.dumps(host_results)
            except Exception:
                scan_obj.raw_nmap_text = None
            scan_obj.status = NetworkScan.STATUS_COMPLETED
            scan_obj.progress = scan_obj.progress_total
            scan_obj.summary = {"status": "completed", "method": "nmap_cidr" if any(re.match(r"^\d+\.\d+\.\d+\.\d+/\d+$", target_host) for _ in [0]) else "nmap_single"}
            scan_obj.progress_message = "Completed"
            scan_obj.save()
            logger.info("Scan %s completed", scan_id)
        except Exception:
            logger.exception("failed to save host snapshot")
            scan_obj.status = NetworkScan.STATUS_FAILED
            scan_obj.save()

    except Exception as e:
        logger.exception("Background scan %s failed: %s", scan_id, e)
        try:
            scan_obj.status = NetworkScan.STATUS_FAILED
            scan_obj.error_message = str(e)
            scan_obj.progress_message = "Failed"
            scan_obj.save()
        except Exception:
            logger.exception("Unable to save failed scan state")


# -------------------------
# API endpoints
# -------------------------
@api_view(['POST'])
@permission_classes([IsAuthenticated])
def scan_endpoint(request):
    """
    Starts a single-host or CIDR scan. Default ports = DEFAULT_NMAP_PORTS (1-1024).
    Frontend supplies: {"target":"example.com", "ports":"1-1024", "nmap_args":"-sV -Pn"}
    """
    data = request.data

    target_raw = (data.get("target") or "").strip()
    ports = data.get("ports", DEFAULT_NMAP_PORTS)
    nmap_args = data.get("nmap_args", DEFAULT_NMAP_ARGS)

    if not target_raw:
        return JsonResponse({"error": "Target is required"}, status=400)

    scheme, host, base_url = normalize_input(target_raw)
    if not host:
        return JsonResponse({"error": "Invalid target. Provide single host or CIDR (no comma lists)."}, status=400)

    # estimate steps
    try:
        chunk_size = 128
        port_chunks = estimate_nmap_chunks_for_ports(ports, chunk_size=chunk_size)
        chunks_per_host = max(1, len(port_chunks))
        steps_per_host = 1 + chunks_per_host + 2
        estimated_total_steps = max(1, steps_per_host)
    except Exception:
        estimated_total_steps = 4

    try:
        scan_obj = NetworkScan.objects.create(
            user=request.user,
            target_raw=target_raw,
            normalized_target=str(host),
            created_at=timezone.now(),
            scan_started_at=timezone.now(),
            status=NetworkScan.STATUS_PENDING,
            progress=0,
            progress_total=estimated_total_steps,
            progress_message="Queued",
            total_hosts=0,
            total_open_ports=0,
            hosts=[],
            summary={"status": "queued"},
        )
    except Exception as e:
        logger.exception("Failed to create NetworkScan record")
        return JsonResponse({"error": "failed to create scan record", "details": str(e)}, status=500)

    try:
        EXECUTOR.submit(background_scan_task, scan_obj.id, host, ports, nmap_args, getattr(request.user, "id", None))
    except Exception as e:
        logger.exception("Failed to schedule background job")
        scan_obj.status = NetworkScan.STATUS_FAILED
        scan_obj.error_message = str(e)
        scan_obj.save()
        return JsonResponse({"error": "failed to schedule scan", "details": str(e)}, status=500)

    return JsonResponse({"scan_id": scan_obj.id, "message": "scan started"}, status=202)


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def scan_status(request, scan_id):
    scan = get_object_or_404(NetworkScan, id=scan_id, user=request.user)
    return Response(
        {
            "scan_id": scan.id,
            "status": scan.status,
            "progress": scan.progress,
            "progress_total": scan.progress_total,
            "progress_message": scan.progress_message,
            "total_hosts": scan.total_hosts,
            "total_open_ports": scan.total_open_ports,
            "created_at": scan.created_at.isoformat() if scan.created_at else None,
        }
    )


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def get_scan_result(request, scan_id):
    scan = get_object_or_404(NetworkScan, id=scan_id, user=request.user)
    return Response(
        {
            "scan_id": scan.id,
            "target_raw": scan.target_raw,
            "normalized_target": scan.normalized_target,
            "status": scan.status,
            "created_at": scan.created_at.isoformat() if scan.created_at else None,
            "scan_started_at": scan.scan_started_at.isoformat() if scan.scan_started_at else None,
            "progress": scan.progress,
            "progress_total": scan.progress_total,
            "progress_message": scan.progress_message,
            "total_hosts": scan.total_hosts,
            "total_open_ports": scan.total_open_ports,
            "hosts": scan.hosts or [],
            "summary": scan.summary or {},
            "error_message": scan.error_message,
        }
    )


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def history_endpoint(request):
    try:
        limit = int(request.GET.get("limit", 50))
    except Exception:
        limit = 50

    scans = NetworkScan.objects.filter(user=request.user).order_by("-created_at")[:limit]
    data = [
        {
            "id": s.id,
            "target_raw": s.target_raw,
            "normalized_target": s.normalized_target,
            "status": s.status,
            "total_hosts": s.total_hosts,
            "total_open_ports": s.total_open_ports,
            "created_at": s.created_at.isoformat() if s.created_at else None,
        }
        for s in scans
    ]
    return Response(data)


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def past_endpoint(request):
    scans = NetworkScan.objects.filter(user=request.user).order_by("-created_at")[:10]
    data = [
        {
            "id": s.id,
            "target_raw": s.target_raw,
            "normalized_target": s.normalized_target,
            "status": s.status,
            "total_hosts": s.total_hosts,
            "total_open_ports": s.total_open_ports,
            "created_at": s.created_at.isoformat() if s.created_at else None,
        }
        for s in scans
    ]
    return Response(data)


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def download_scan_json(request, scan_id):
    scan = get_object_or_404(NetworkScan, id=scan_id, user=request.user)
    data = {
        "id": scan.id,
        "target_raw": scan.target_raw,
        "normalized_target": scan.normalized_target,
        "status": scan.status,
        "created_at": scan.created_at.isoformat() if scan.created_at else None,
        "scan_started_at": scan.scan_started_at.isoformat() if scan.scan_started_at else None,
        "hosts": scan.hosts or [],
        "summary": scan.summary or {},
        "total_hosts": scan.total_hosts,
        "total_open_ports": scan.total_open_ports,
    }
    response = JsonResponse(data, safe=False)
    response["Content-Disposition"] = f'attachment; filename="scan_{scan.id}_{(scan.normalized_target or "target").replace("/", "_")}.json"'
    return response


# -------------------------
# PDF generator (keeps existing layout)
# -------------------------
def generate_scan_pdf_response(scan_obj):
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=30, leftMargin=30, topMargin=40, bottomMargin=60)
    styles = getSampleStyleSheet()

    key_style = ParagraphStyle("key_style", parent=styles["BodyText"], fontName="Helvetica-Bold", fontSize=9, leading=11)
    val_style = ParagraphStyle("val_style", parent=styles["BodyText"], fontName="Helvetica", fontSize=9, leading=11)
    title_style = styles["Title"]
    heading_style = styles["Heading3"]
    normal = styles["Normal"]

    elems = []

    logo_left_path = os.path.join(settings.MEDIA_ROOT, "OTlogo.jpg")
    logo_right_path = os.path.join(settings.MEDIA_ROOT, "HomeIcon.png")

    def _safe_img(path, w, h):
        try:
            if path and os.path.exists(path):
                return Image(path, width=w, height=h)
        except Exception:
            pass
        return Paragraph("", normal)

    left_logo = _safe_img(logo_left_path, 55, 55)
    right_logo = _safe_img(logo_right_path, 70, 70)

    usable_width = doc.pagesize[0] - doc.leftMargin - doc.rightMargin
    header_col_widths = [70, usable_width - 140, 70]
    header_table = Table(
        [[left_logo, Paragraph("<b>Orange Technolab Pvt Ltd<br/>ISO 9001 & 27001 Certified<br/>Company</b>", heading_style), right_logo]],
        colWidths=header_col_widths,
    )
    header_table.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("ALIGN", (1, 0), (1, 0), "CENTER")]))
    elems.append(header_table)
    elems.append(Spacer(1, 12))

    elems.append(Paragraph(f"Deep Network Scan Report — {scan_obj.target_raw}", title_style))
    elems.append(Spacer(1, 8))

    # Meta table
    meta = [
        [Paragraph("Scan ID", key_style), Paragraph(str(scan_obj.id), val_style)],
        [Paragraph("Target", key_style), Paragraph(str(scan_obj.target_raw or "-"), val_style)],
        [Paragraph("Status", key_style), Paragraph(str(scan_obj.status or "-"), val_style)],
        [Paragraph("Scan started", key_style), Paragraph(scan_obj.scan_started_at.isoformat() if scan_obj.scan_started_at else "-", val_style)],
        [Paragraph("Total hosts", key_style), Paragraph(str(scan_obj.total_hosts or 0), val_style)],
        [Paragraph("Total open ports", key_style), Paragraph(str(scan_obj.total_open_ports or 0), val_style)],
    ]
    key_col = min(220, int(usable_width * 0.35))
    val_col = usable_width - key_col
    mtable = Table(meta, colWidths=[key_col, val_col])
    mtable.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.grey), ("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
    elems.append(mtable)
    elems.append(Spacer(1, 12))

    hosts = scan_obj.hosts or []
    for idx, h in enumerate(hosts):
        elems.append(Paragraph(f"Host {idx+1}: {h.get('host') or h.get('ip')}", heading_style))
        elems.append(Paragraph(f"IP: {h.get('ip','-')}", normal))
        http = h.get("http", {})
        if http and http.get("status_code"):
            elems.append(Paragraph(f"HTTP: {http.get('status_code')} {http.get('final_url','')}", normal))
        tls = h.get("tls", {})
        if tls and tls.get("notBefore"):
            elems.append(Paragraph(f"TLS: valid from {tls.get('notBefore')} to {tls.get('notAfter')}", normal))
        elems.append(Spacer(1, 6))

        ports_list = h.get("ports") or []
        if not ports_list:
            elems.append(Paragraph("No open ports found.", normal))
        else:
            table_data = [
                [
                    Paragraph("Port", key_style),
                    Paragraph("Proto", key_style),
                    Paragraph("State", key_style),
                    Paragraph("Name", key_style),
                    Paragraph("Product/Version", key_style),
                ]
            ]
            for p in ports_list[:PDF_HOST_ROW_LIMIT]:
                product_version = ""
                if p.get("product"):
                    product_version = str(p.get("product"))
                    if p.get("version"):
                        product_version += " " + str(p.get("version"))
                table_data.append(
                    [
                        Paragraph(str(p.get("port", "")), val_style),
                        Paragraph(str(p.get("protocol", "")), val_style),
                        Paragraph(str(p.get("state", "")), val_style),
                        Paragraph(str(p.get("name", "") or p.get("service", "")), val_style),
                        Paragraph(product_version, val_style),
                    ]
                )

            col_w1 = 50
            col_w2 = 60
            col_w3 = 60
            col_w4 = int(usable_width * 0.35)
            col_w5 = usable_width - (col_w1 + col_w2 + col_w3 + col_w4)
            if col_w5 < 80:
                col_w5 = 80
                col_w4 = usable_width - (col_w1 + col_w2 + col_w3 + col_w5)
            pt = Table(table_data, colWidths=[col_w1, col_w2, col_w3, col_w4, col_w5], repeatRows=1)
            pt.setStyle(
                TableStyle(
                    [
                        ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
                        ("BACKGROUND", (0, 0), (-1, 0), colors.whitesmoke),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ]
                )
            )
            elems.append(pt)

        elems.append(Spacer(1, 12))
        if (idx + 1) % 2 == 0:
            elems.append(PageBreak())

    def _footer(canvas, doc):
        canvas.saveState()
        footer_text = "www.orangetechnolab.com"
        canvas.setFont("Helvetica", 9)
        canvas.setFillColor(colors.black)
        canvas.drawCentredString(doc.pagesize[0] / 2.0, 24, footer_text)
        canvas.restoreState()

    doc.build(elems, onFirstPage=_footer, onLaterPages=_footer)
    buffer.seek(0)
    filename = f"scan_{scan_obj.id}_{(scan_obj.target_raw or 'target').replace('/', '_')}.pdf"
    return FileResponse(buffer, as_attachment=True, filename=filename, content_type="application/pdf")


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def download_scan_pdf(request, scan_id):
    scan = get_object_or_404(NetworkScan, id=scan_id, user=request.user)
    return generate_scan_pdf_response(scan)


@api_view(['POST', 'DELETE'])
@permission_classes([IsAuthenticated])
def clear_history(request):
    NetworkScan.objects.filter(user=request.user).delete()
    return Response({"status": "cleared"})


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def stop_scan(request, scan_id):
    scan = get_object_or_404(NetworkScan, id=scan_id, user=request.user)
    if scan.status in [NetworkScan.STATUS_PENDING, NetworkScan.STATUS_RUNNING]:
        scan.status = "stopped"
        scan.progress_message = "Stopping..."
        scan.save()
        return JsonResponse({"message": "Scan stop requested"}, status=200)
    return JsonResponse({"message": "Scan execution already finished or stopped"}, status=200)
