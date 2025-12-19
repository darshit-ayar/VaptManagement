# backend/networkscanner/views.py
import os
import io
import json
import socket
import ssl
import logging
import re
import time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse

from django.conf import settings
from django.http import JsonResponse, FileResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST, require_http_methods
from django.utils import timezone
from django.shortcuts import get_object_or_404

import requests
import dns.resolver
import whois

logger = logging.getLogger(__name__)

from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

# Try import nmap (python-nmap). The system nmap binary must also be installed for full scanning.
try:
    import nmap  # python-nmap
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

# safety caps (single-host context)
MAX_HOSTS_ALLOWED = getattr(settings, "VAPT_MAX_HOSTS_ALLOWED", 1024)

# defaults (user requested default 1-1024)
DEFAULT_HTTP_TIMEOUT = getattr(settings, "DOMAIN_SCAN_HTTP_TIMEOUT", 7)
DEFAULT_NMAP_PORTS = getattr(settings, "DOMAIN_SCAN_NMAP_PORTS", "1-1024")
DEFAULT_NMAP_ARGS = getattr(settings, "DOMAIN_SCAN_NMAP_ARGS", "-sS -sV -Pn -T4")
PDF_HOST_ROW_LIMIT = getattr(settings, "VAPT_PDF_HOST_ROW_LIMIT", 200)

EXECUTOR = ThreadPoolExecutor(max_workers=getattr(settings, "VAPT_EXECUTOR_WORKERS", 3))


# -------------------------
# helpers
# -------------------------
def normalize_input(raw: str):
    """
    Return (scheme, host, base_url).
    Accepts: example.com, http://example.com, https://1.2.3.4:8080/path
    Rejects: CIDR, comma lists and multi-host input (single host only).
    """
    if not raw:
        return None, None, None
    r = raw.strip()
    # Prevent CIDR / ranges / comma lists or whitespace-separated multi-targets
    if re.search(r"^\d+\.\d+\.\d+\.\d+/\d+$", r) or ("," in r) or (" " in r and not r.startswith("http")):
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
    # ensure uniqueness and remove empties
    cleaned = [c for c in chunks if c and c.strip()]
    return cleaned


def estimate_nmap_chunks_for_ports(ports_spec, chunk_size=128):
    ranges = parse_port_spec_to_ranges(ports_spec)
    chunks = split_ranges_into_chunks(ranges, chunk_size=chunk_size)
    return chunks


# -------------------------
# simple threaded TCP connect fallback scanner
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
# nmap wrapper (robust, handles dict/list formats)
# -------------------------
def do_nmap_scan_single(target, ports, args, retries=3, retry_sleep=1, chunk_size=128, progress_cb=None):
    """
    Uses python-nmap + system nmap when available.
    - Splits ports into chunks, runs nmap for each chunk.
    - Merges raw results and returns consistent summary list.
    - If nmap unavailable, falls back to tcp connect scan.
    """
    # If nmap python module or binary is not available, fallback to tcp connect scan
    if not NM_AVAILABLE:
        logger.warning("python-nmap not available, using tcp connect fallback")
        try:
            summary = tcp_port_scan(target, ports, timeout=0.6, max_workers=200, progress_cb=progress_cb)
            return {"nmap_summary": summary, "nmap_raw": None, "error": None}
        except Exception as e:
            return {"nmap_summary": [], "nmap_raw": None, "error": f"tcp fallback failed: {e}"}

    # prepare args (downgrade -sS to -sT if not running as root)
    try:
        running_as_root = (os.geteuid() == 0)
    except Exception:
        running_as_root = False
    safe_args = str(args or DEFAULT_NMAP_ARGS)
    if not running_as_root:
        safe_args = safe_args.replace("-sS", "-sT")

    nm = nmap.PortScanner()
    last_exc = None
    ranges = parse_port_spec_to_ranges(ports)
    chunks = split_ranges_into_chunks(ranges, chunk_size=chunk_size)
    if not chunks:
        chunks = ["1-1024"]

    merged_scan = {"scan": {}}

    for idx, port_chunk in enumerate(chunks, start=1):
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
                # degrade aggressiveness then retry, but don't fail the whole scan
                attempt_args = attempt_args.replace("-T4", "-T3").replace("-T3", "-T2").replace("-sS", "-sT")
                time.sleep(retry_sleep)

        # progress
        try:
            if callable(progress_cb):
                progress_cb(1, f"nmap chunk {idx}/{len(chunks)} for {target}")
        except Exception:
            logger.exception("progress_cb invocation failed")

        # merge results from this chunk into merged_scan safely (support both dict/list formats)
        try:
            raw = getattr(nm, "_scan_result", {}) or {}
            scan_map = raw.get("scan", {}) or {}
            for host_ip, host_data in (scan_map or {}).items():
                if host_ip not in merged_scan["scan"]:
                    merged_scan["scan"][host_ip] = {}
                if not isinstance(host_data, dict):
                    # unexpected host_data format; skip
                    continue
                for proto_key, proto_data in (host_data or {}).items():
                    # prepare container for this proto
                    merged_scan["scan"][host_ip].setdefault(proto_key, {})
                    # Case A: proto_data is dict mapping port->info
                    if isinstance(proto_data, dict):
                        for port_str, info in proto_data.items():
                            try:
                                # store raw info, string key
                                merged_scan["scan"][host_ip][proto_key][str(port_str)] = info
                            except Exception:
                                continue
                    # Case B: proto_data is list of entries like [{"port":80,...}, ...]
                    elif isinstance(proto_data, list):
                        for entry in proto_data:
                            if not isinstance(entry, dict):
                                continue
                            p = entry.get("port")
                            if p is None:
                                # some lists use "portid" key
                                p = entry.get("portid")
                            if p is None:
                                continue
                            merged_scan["scan"][host_ip][proto_key][str(p)] = entry
                    else:
                        # unknown proto_data format: log and skip, do not crash
                        logger.debug("Unexpected proto_data type for %s: %s", proto_key, type(proto_data))
        except Exception as e:
            logger.exception("Failed to merge nmap chunk result: %s", e)

    # Build final consolidated port list across hosts/protocols
    final_ports = []
    try:
        for host_ip, host_data in (merged_scan.get("scan", {}) or {}).items():
            if not isinstance(host_data, dict):
                continue
            for proto, ports_dict in (host_data or {}).items():
                # ports_dict should be a dict mapping port->info after merging above
                if isinstance(ports_dict, dict):
                    for port_str, info in ports_dict.items():
                        # info can be dict or other; handle robustly
                        try:
                            pnum = int(str(port_str))
                        except Exception:
                            # sometimes entry uses a 'port' key inside info when port_str is non-numeric
                            try:
                                pnum = int(info.get("port", 0)) if isinstance(info, dict) else None
                            except Exception:
                                pnum = None
                        if pnum is None:
                            continue

                        # Service name resolution
                        service = ""
                        if isinstance(info, dict):
                            # prefer explicit 'name' if non-empty, otherwise 'service'
                            name_candidate = info.get("name")
                            if name_candidate and str(name_candidate).strip() and str(name_candidate).strip().lower() != "unknown":
                                service = str(name_candidate)
                            else:
                                svc2 = info.get("service") or info.get("product") or ""
                                service = str(svc2) if svc2 else ""
                            product = info.get("product") if isinstance(info.get("product"), str) else info.get("product")
                            version = info.get("version") if isinstance(info.get("version"), str) else info.get("version")
                            state = info.get("state") or info.get("status") or None
                        else:
                            # info is not dict (rare) — best-effort
                            product = None
                            version = None
                            state = None
                        final_ports.append(
                            {
                                "port": int(pnum),
                                "protocol": proto,
                                "state": state,
                                "name": service,
                                "product": product,
                                "version": version,
                            }
                        )
                else:
                    # ports_dict unexpected - skip
                    continue
    except Exception:
        logger.exception("Failed building final port list from merged_scan")

    # De-duplicate and sort by port
    try:
        unique = {}
        for p in final_ports:
            key = (int(p.get("port", 0)), p.get("protocol", "tcp"))
            # prefer 'open' state if duplicates
            existing = unique.get(key)
            if existing is None:
                unique[key] = p
            else:
                # choose one with more info
                if (p.get("state") == "open" and existing.get("state") != "open") or (p.get("product") and not existing.get("product")):
                    unique[key] = p
        final_ports = sorted(unique.values(), key=lambda x: int(x.get("port", 0)))
    except Exception:
        pass

    # If nmap produced no results, optionally fallback to tcp connect scan to double-check
    if not final_ports:
        try:
            logger.info("nmap returned no ports for %s — attempting tcp connect fallback", target)
            fallback_summary = tcp_port_scan(target, ports, timeout=0.6, max_workers=200, progress_cb=progress_cb)
            if fallback_summary:
                return {"nmap_summary": fallback_summary, "nmap_raw": merged_scan, "error": None}
        except Exception:
            pass

    return {"nmap_summary": final_ports, "nmap_raw": merged_scan, "error": None if final_ports is not None else "no result"}


# -------------------------
# probes (HTTP / TLS / WHOIS)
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


def get_tls_info(hostname, port=443, timeout=6):
    out = {"subject": None, "issuer": None, "notBefore": None, "notAfter": None, "error": None}
    try:
        ctx = ssl.create_default_context()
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
# per-host job
# -------------------------
def run_host_scan(target_host, ports, nmap_args, base_url=None, progress_cb=None):
    entry = {"host": target_host, "ports": [], "ip": None, "http": None, "tls": None, "whois": None, "error": None}
    try:
        entry["ip"] = socket.gethostbyname(target_host)
    except Exception:
        entry["ip"] = target_host

    nmap_result = do_nmap_scan_single(target_host, ports, nmap_args, progress_cb=progress_cb)
    if nmap_result.get("error"):
        entry["nmap_error"] = nmap_result.get("error")
    entry["ports"] = nmap_result.get("nmap_summary", [])

    # HTTP probe
    try:
        probe_url = base_url or f"http://{target_host}"
        entry["http"] = http_probe(probe_url)
    except Exception as e:
        entry["http"] = {"error": str(e)}

    # TLS
    entry["tls"] = get_tls_info(target_host)
    # WHOIS
    if not re.match(r"^(\d{1,3}\.){3}\d{1,3}$", target_host):
        entry["whois"] = fetch_whois(target_host)
    return entry


# -------------------------
# background runner
# -------------------------
def background_scan_task(scan_id, target_host, ports, nmap_args, user_id=None):
    scan_obj = NetworkScan.objects.filter(id=scan_id).first()
    if not scan_obj:
        logger.error("Missing scan id %s", scan_id)
        return

    try:
        # estimate steps
        chunk_size = 128
        port_chunks = estimate_nmap_chunks_for_ports(ports, chunk_size=chunk_size)
        chunks_per_host = max(1, len(port_chunks))
        steps_per_host = 1 + chunks_per_host + 2  # resolve + nmap chunks + http + tls
        estimated_total_steps = max(1, steps_per_host)

        scan_obj.status = NetworkScan.STATUS_RUNNING
        scan_obj.progress = 0
        scan_obj.progress_total = estimated_total_steps
        scan_obj.progress_message = "Starting scan..."
        scan_obj.scan_started_at = timezone.now()
        scan_obj.save()

        host_results = []
        completed_steps = 0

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

        # Single host scanning
        scan_obj.progress_message = f"Scanning {target_host} ..."
        scan_obj.save(update_fields=["progress_message"])

        # Resolve
        try:
            ip = socket.gethostbyname(target_host)
        except Exception:
            ip = target_host
        progress_cb(1, f"resolve {target_host}")

        # Nmap (or fallback)
        nmap_res = do_nmap_scan_single(target_host, ports, nmap_args, progress_cb=progress_cb)
        entry = {
            "host": target_host,
            "ip": ip,
            "ports": nmap_res.get("nmap_summary", []),
            "http": None,
            "tls": None,
            "whois": None,
            "error": None,
        }
        if nmap_res.get("error"):
            entry["error"] = nmap_res.get("error")

        # HTTP
        try:
            entry["http"] = http_probe(f"http://{target_host}")
        except Exception as e:
            entry["http"] = {"error": str(e)}
        progress_cb(1, f"http {target_host}")

        # TLS
        entry["tls"] = get_tls_info(target_host)
        progress_cb(1, f"tls {target_host}")

        # WHOIS (if hostname)
        if not re.match(r"^(\d{1,3}\.){3}\d{1,3}$", target_host):
            entry["whois"] = fetch_whois(target_host)

        host_results.append(entry)
        try:
            scan_obj.hosts = host_results
            scan_obj.total_hosts = len(host_results)
            scan_obj.total_open_ports = sum(len(h.get("ports", [])) for h in host_results)
            scan_obj.save(update_fields=["hosts", "total_hosts", "total_open_ports"])
        except Exception:
            logger.exception("failed to save host snapshot")

        # finalise
        scan_obj.status = NetworkScan.STATUS_COMPLETED
        scan_obj.progress = scan_obj.progress_total
        scan_obj.summary = {"status": "completed", "method": "nmap_single" if NM_AVAILABLE else "tcp_fallback"}
        try:
            scan_obj.raw_nmap_text = json.dumps(host_results)
        except Exception:
            scan_obj.raw_nmap_text = None
        scan_obj.progress_message = "Completed"
        scan_obj.save()
        logger.info("Scan %s completed", scan_id)
    except Exception as e:
        logger.exception("Background scan %s failed", scan_id)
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
    Starts a single-host scan. Default ports = DEFAULT_NMAP_PORTS (1-1024),
    but frontend can override by sending 'ports' in payload (e.g. "1-65535" or "22,80,443").
    """
    data = request.data

    target_raw = (data.get("target") or "").strip()
    ports = data.get("ports", DEFAULT_NMAP_PORTS)
    nmap_args = data.get("nmap_args", DEFAULT_NMAP_ARGS)

    if not target_raw:
        return JsonResponse({"error": "Target is required"}, status=400)

    scheme, host, base_url = normalize_input(target_raw)
    if not host:
        return JsonResponse({"error": "Invalid target. CIDR, ranges, or multiple targets are not allowed."}, status=400)

    # estimate steps based on chunks for progress
    try:
        chunk_size = 128
        port_chunks = estimate_nmap_chunks_for_ports(ports, chunk_size=chunk_size)
        chunks_per_host = max(1, len(port_chunks))
        steps_per_host = 1 + chunks_per_host + 2  # resolve + nmap chunks + http + tls
        estimated_total_steps = max(1, steps_per_host)
    except Exception:
        estimated_total_steps = 4

    # create scan record
    try:
        scan_obj = NetworkScan.objects.create(
            user=request.user,
            target_raw=target_raw,
            normalized_target=str(host),
            created_at=timezone.now(),
            scan_started_at=timezone.now(),  # ensure not-null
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
