# backend/apiscanner/views.py
import io
import os
import re
import threading
import time
import requests
from django.utils import timezone
from django.http import FileResponse
from rest_framework.decorators import api_view
from rest_framework.response import Response
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, Image
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .models import APIScan
from .serializers import APIScanSerializer

from . import zap_launcher

# small mapping for CWE -> suggestion. Expand as needed.
CWE_SUGGESTIONS = {
    "79": "Validate and sanitize all user inputs to prevent XSS.",
    "89": "Use parameterized queries or ORM to prevent SQL injection.",
    "200": "Avoid returning sensitive info in responses; mask or restrict access.",
    "352": "Use CSRF tokens for every state-changing request.",
    "22": "Validate and restrict file paths to prevent path traversal.",
}


def extract_cves(text):
    if not text:
        return []
    return re.findall(r"(CVE-\d{4}-\d{4,7})", text, flags=re.IGNORECASE)


def get_suggestion_from_cwe(cweid, zap_solution=""):
    if not cweid:
        return zap_solution or "No suggestion available"
    return CWE_SUGGESTIONS.get(str(cweid), zap_solution or "Refer to OWASP guidance")


def _update_progress(scan_obj: APIScan, stage: str, status: str):
    # Use model method for atomic update patterns
    scan_obj.update_progress(stage, status)


def _run_scan_thread(scan_id: int, target: str):
    """
    Background worker to run ZAP spider and active scan, collect alerts,
    and save results to the APIScan object.
    """
    try:
        scan = APIScan.objects.get(id=scan_id)
    except APIScan.DoesNotExist:
        return

    scan.status = "running"
    scan.progress = []
    scan.results = []
    scan.error = ""
    scan.finished_at = None
    scan.save(update_fields=["status", "progress", "results", "error", "finished_at"])

    try:
        # Ensure ZAP is available (start it if necessary)
        if not zap_launcher.start_zap(wait=True):
             raise Exception("ZAP failed to respond")
        
        zap = zap_launcher.get_zap_client()
        if not zap:
             raise Exception("Failed to get ZAP client")
        
        # 1) Try OpenAPI Import (Best for Swagger/OpenAPI definitions)
        openapi_imported = False
        # 1) Try OpenAPI Import (Best for Swagger/OpenAPI definitions)
        openapi_imported = False
        try:
            # Check if openapi addon is available and try to import the URL
            # The 'openapi' component might raise error if add-on not installed or logic fails
            if hasattr(zap, 'openapi'):
                print(f"DEBUG: Attempting OpenAPI import for {target}")
                
                # ROBUST STRATEGY: Manual Download -> Shared Volume -> Import File
                # This avoids ZAP's 'import_url' hanging on network/SSL issues.
                try:
                    # 1. Download file using Python (reliable)
                    headers = {'User-Agent': 'Mozilla/5.0'}
                    # We accept JSON or YAML, requests handles content detection usually
                    resp = requests.get(target, headers=headers, verify=False, timeout=30)
                    resp.raise_for_status()
                    
                    # 2. Save to shared volume
                    # /app/zap_transfer is mounted to host ./zap_transfer
                    # ZAP sees it at /zap/transfer
                    filename = f"scan_{scan_id}_def"
                    # Simple extension check or default to json
                    if target.endswith(".yaml") or target.endswith(".yml"):
                        filename += ".yaml"
                    else:
                        filename += ".json" # Default to json

                    host_shared_path = "/app/zap_transfer"
                    zap_shared_path = "/zap/transfer"
                    
                    # Ensure dir exists (it should via docker volume)
                    if not os.path.exists(host_shared_path):
                        os.makedirs(host_shared_path, exist_ok=True)
                        
                    local_file_path = os.path.join(host_shared_path, filename)
                    with open(local_file_path, "wb") as f:
                        f.write(resp.content)
                        
                    # 3. Tell ZAP to import the file from ITS perspective
                    zap_target_path = os.path.join(zap_shared_path, filename)

                    # Use timeout thread just in case ZAP hangs on file parsing too
                    def _do_import_file():
                        try:
                            zap.openapi.import_file(zap_target_path)
                            return True
                        except Exception:
                            return False

                    t_imp = threading.Thread(target=_do_import_file)
                    t_imp.start()
                    t_imp.join(timeout=60) # 60s timeout
                    
                    if t_imp.is_alive():
                         # Check if it actually worked in the background?
                         try:
                             # If sites > 0, it probably imported something
                             if len(zap.core.sites) > 0:
                                 openapi_imported = True
                                 _update_progress(scan, "openapi_import", "success")
                             else:
                                 _update_progress(scan, "openapi_import", "skipped_timeout")
                         except:
                             _update_progress(scan, "openapi_import", "skipped_timeout")
                    else:
                         openapi_imported = True
                         _update_progress(scan, "openapi_import", "success")
                         
                except Exception as e:
                     # Log only significant errors to dashboard
                     _update_progress(scan, "openapi_import", "failed")

            else:
                 pass # No openapi addon

        except Exception:
             pass # General fail safety

        # 2) Prime the target (Essential for single endpoints like .json)
        # zap.urlopen is passive. We use send_priming_request to force traffic through the proxy.
        try:
            # Verify=False is CRITICAL here because we are proxying through ZAP, 
            # which re-encrypts traffic with its own self-signed CA.
            zap_launcher.send_priming_request("GET", target, verify_ssl=False)
        except Exception:
            # ignore; network error will be caught by spider/ascan if persistent
            pass
        _update_progress(scan, "open_url", "done")

        # 2) Spider
        try:
            spider_id = zap.spider.scan(target)
        except Exception:
            spider_id = None

        if spider_id:
            while True:
                # Check for stop signal
                scan.refresh_from_db()
                if scan.status == "stopped":
                    try:
                        zap.spider.stop(spider_id)
                    except Exception:
                        pass
                    _update_progress(scan, "spider", "stopped")
                    return

                try:
                    status = int(zap.spider.status(spider_id))
                except Exception as e:
                    # If ZAP returns error (e.g. scan ID not found because it finished/cancelled), 
                    # assume finished if we had a valid ID before.
                    if "DOES_NOT_EXIST" in str(e):
                        status = 100
                    else:
                        status = 0
                
                _update_progress(scan, "spider", f"{status}%")
                if status >= 100:
                    break
                time.sleep(1)
        else:
            _update_progress(scan, "spider", "skipped")

        _update_progress(scan, "spider", "done")

        # 3) Active scan
        try:
            ascan_id = zap.ascan.scan(target)
        except Exception:
            ascan_id = None

        if ascan_id:
            while True:
                # check stop
                scan.refresh_from_db()
                if scan.status == "stopped":
                    try:
                        zap.ascan.stop(ascan_id)
                    except Exception:
                        pass
                    _update_progress(scan, "active_scan", "stopped")
                    return

                try:
                    status = int(zap.ascan.status(ascan_id))
                except Exception as e:
                    if "DOES_NOT_EXIST" in str(e):
                         status = 100
                    else:
                         status = 0
                
                # Try to get the currently running active scan rule for better UX
                rule_info = ""
                try:
                    # scan_progress returns: [ { "Host": "...", "Plugin": [ { "status": "RUNNING", "label": "..." } ] } ] 
                    # OR distinct structure depending on ZAP version. safely inspect.
                    # We will try a simpler approach if possible, but traversing the JSON is standard.
                    raw_prog = zap.ascan.scan_progress(ascan_id)
                    # It typically returns a list of hosts.
                    if isinstance(raw_prog, list) and len(raw_prog) > 0:
                        plugins = raw_prog[0].get("Plugin", [])
                        for p in plugins:
                            if p.get("status") == "RUNNING":
                                rule_info = f" - {p.get('label')}"
                                break
                    # Sometimes it returns a direct dict
                    elif isinstance(raw_prog, dict):
                         # Try finding plugins in values
                         pass 
                except Exception:
                    pass

                _update_progress(scan, "active_scan", f"{status}%{rule_info}")
                if status >= 100:
                    break
                time.sleep(2)
        else:
            _update_progress(scan, "active_scan", "skipped")

        _update_progress(scan, "active_scan", "done")

        # 4) Gather alerts
        # Wrap in timeout to prevent hanging at 100%
        alerts = []
        try:
            # Helper to run alerts with timeout
            result_container = {"alerts": []}
            def _get_alerts():
                try:
                    # Try specific URL first
                    result_container["alerts"] = zap.core.alerts(baseurl=target)
                except Exception:
                    # Fallback to all alerts
                    try:
                        result_container["alerts"] = zap.core.alerts()
                    except Exception:
                        result_container["alerts"] = []

            t_alerts = threading.Thread(target=_get_alerts)
            t_alerts.start()
            t_alerts.join(timeout=30)
            
            if t_alerts.is_alive():
                # Timed out
                alerts = []
            else:
                alerts = result_container["alerts"]

        except Exception:
            alerts = []

        results = []
        seen = set()
        for a in alerts:
            # normalize key access
            alert_name = a.get("alert") or ""
            url = a.get("url") or a.get("uri") or ""
            param = a.get("param") or ""
            description = a.get("description") or ""
            reference = a.get("reference") or ""
            solution = a.get("solution") or ""
            risk = a.get("risk") or ""
            cweid = a.get("cweid") or ""

            # dedupe simple
            fingerprint = (alert_name, url, param)
            if fingerprint in seen:
                continue
            seen.add(fingerprint)

            # extract CVE
            cves = extract_cves(reference + " " + description)
            cve = cves[0] if cves else ""

            priority = "low"
            if "high" in risk.lower():
                priority = "high"
            elif "medium" in risk.lower():
                priority = "medium"
            else:
                priority = "low"

            suggestion = get_suggestion_from_cwe(cweid, solution)

            res = {
                "alert": alert_name,
                "risk": risk,
                "priority": priority,
                "cve": cve,
                "url": url,
                "param": param,
                "cweid": cweid,
                "description": description,
                "solution": solution,
                "reference": reference,
                "suggestion": suggestion,
            }
            results.append(res)

        # save results in one go
        scan.results = results
        scan.status = "finished"
        scan.finished_at = timezone.now()
        scan.save(update_fields=["results", "status", "finished_at"])

    except Exception as exc:
        import traceback
        traceback.print_exc()
        print(f"DEBUG: SCAN THREAD CRASHED: {exc}")
        scan.status = "error"
        scan.error = str(exc)
        scan.finished_at = timezone.now()
        scan.save(update_fields=["status", "error", "finished_at"])


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def start_api_scan(request):
    """
    POST { "target": "https://api.example.com", "name": "optional name" }
    -> returns scan_id
    """
    target = (request.data.get("target") or "").strip()
    name = (request.data.get("name") or "").strip()
    if not target:
        return Response({"error": "target is required"}, status=400)

    scan = APIScan.objects.create(
        user=request.user,
        target=target,
        name=name,
        status="pending"
    )
    # launch background thread
    t = threading.Thread(target=_run_scan_thread, args=(scan.id, target), daemon=True)
    t.start()

    return Response({"scan_id": str(scan.id), "status": "started"})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def scan_status(request, scan_id):
    try:
        scan = APIScan.objects.get(id=scan_id, user=request.user)
    except APIScan.DoesNotExist:
        return Response({"error": "not found"}, status=404)
    data = {
        "scan_id": str(scan.id),
        "status": scan.status,
        "progress": scan.progress,
        "error": scan.error,
        "created_at": scan.created_at,
        "finished_at": scan.finished_at,
    }
    return Response(data)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def scan_results(request, scan_id):
    try:
        scan = APIScan.objects.get(id=scan_id, user=request.user)
    except APIScan.DoesNotExist:
        return Response({"error": "not found"}, status=404)
    return Response({"scan_id": str(scan.id), "results": scan.results, "created_at": scan.created_at, "finished_at": scan.finished_at})


from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated

@api_view(["GET"])
@permission_classes([IsAuthenticated])
def past_scans(request):
    """
    Returns list of past finished scans, newest first.
    """
    if request.user.is_authenticated:
        scans = APIScan.objects.filter(status="finished", user=request.user).order_by("-created_at")
    else:
        scans = APIScan.objects.none()
    serializer = APIScanSerializer(scans, many=True)
    return Response(serializer.data)


from vaptmanagement.pdf_generator import generate_pdf_report

@api_view(["GET"])
def download_pdf_report(request, scan_id):
    """
    Generates a PDF report using the unified modern generator.
    """
    try:
        scan = APIScan.objects.get(id=scan_id)
    except APIScan.DoesNotExist:
        return Response({"error": "not found"}, status=404)

    results = scan.results or []
    
    # Transform findings to standardized format
    formatted_results = []
    for r in results:
        formatted_results.append({
            "severity": r.get("priority", "Info") if r.get("priority") else r.get("risk", "Info"), # API scan uses 'priority' sometimes or 'risk'. 'priority' in my logic was derived from risk.
            "title": r.get("alert", "Unknown Issue"),
            "url": r.get("url", ""),
            "description": r.get("description", ""),
            "solution": r.get("solution", "") or r.get("suggestion", "")
        })

    meta = {
        "target": scan.target,
        "date": scan.finished_at.strftime("%Y-%m-%d %H:%M:%S") if scan.finished_at else "Unknown",
        "scan_type": "API Security Scan"
    }

    buffer = io.BytesIO()
    try:
        generate_pdf_report(meta, formatted_results, buffer)
        buffer.seek(0)
        return FileResponse(buffer, as_attachment=True, filename=f"api_scan_{scan_id}.pdf", content_type="application/pdf")
    except Exception as e:
        import logging
        logging.getLogger(__name__).error(f"PDF Gen Error: {e}")
        return Response({"error": "Failed to generate PDF", "details": str(e)}, status=500)


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def stop_api_scan(request, scan_id):
    try:
        scan = APIScan.objects.get(id=scan_id, user=request.user)
    except APIScan.DoesNotExist:
        return Response({"error": "not found"}, status=404)

    if scan.status in ["running", "pending", "started"]:
        scan.status = "stopped"
        scan.save()
        return Response({"status": "stopped"})
    
    return Response({"status": scan.status, "message": "Scan not running"})
