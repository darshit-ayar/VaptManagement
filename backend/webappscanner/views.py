import threading
import os
import logging
from django.utils import timezone
from django.http import FileResponse
from django.views.decorators.csrf import csrf_exempt
from django.utils.decorators import method_decorator

from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status

from .models import WebAppScan
from .serializers import WebAppScanSerializer
from .zap_utils import deep_scan

logger = logging.getLogger(__name__)


def _background_scan(scan_id: int):
    try:
        scan = WebAppScan.objects.get(id=scan_id)
    except WebAppScan.DoesNotExist:
        logger.warning(f"_background_scan: scan id {scan_id} not found")
        return

    try:
        scan.status = "scanning"
        scan.progress = 5
        scan.save()

        alerts, report_path = deep_scan(scan.target_url, scan_id=scan.id)

        if alerts is None:
            # deep_scan returned (None, error_message)
            scan.status = "error"
            scan.error_message = report_path or "Unknown error from ZAP utilities"
            logger.error(f"Scan {scan_id} failed: {scan.error_message}")
        else:
            scan.status = "completed"
            scan.result_json = {
                "alerts_count": len(alerts),
                "raw_alerts": alerts
            }
            scan.html_report_path = report_path or scan.html_report_path

        scan.progress = 100

    except Exception as e:
        # log stacktrace (so you see it in terminal)
        logger.exception(f"Unhandled exception during background scan {scan_id}:")
        scan.status = "error"
        scan.error_message = str(e)
        scan.progress = 100

    finally:
        scan.finished_at = timezone.now()
        scan.save()


@method_decorator(csrf_exempt, name="dispatch")
class StartScanView(APIView):
    """
    POST /api/webappscanner/scan/
    body: { "target": "https://example.com" }
    """
    def post(self, request, *args, **kwargs):
        url = request.data.get("target")
        if not url:
            return Response({"error": "target URL is required"}, status=status.HTTP_400_BAD_REQUEST)

        scan = WebAppScan.objects.create(
            target_url=url,
            status="pending",
            progress=0
        )

        # start background thread
        threading.Thread(target=_background_scan, args=(scan.id,), daemon=True).start()

        return Response({"scan_id": scan.id}, status=status.HTTP_201_CREATED)


class ScanStatusView(APIView):
    """
    GET /api/webappscanner/status/<scan_id>/
    Returns a consistent JSON payload:
    {
      status: "pending|scanning|finished|error",
      results: [...],
      progress: [{stage, status}, ...],
      details: "error message (if any)",
      scan_id: <id>,
      target: "...",
      started_at: "...",
      finished_at: "..." (or null)
    }
    """
    def get(self, request, scan_id, *args, **kwargs):
        try:
            scan = WebAppScan.objects.get(id=scan_id)
        except WebAppScan.DoesNotExist:
            return Response({"error": "Scan not found"}, status=status.HTTP_404_NOT_FOUND)

        # Normalize status (frontend expects 'finished')
        status_val = scan.status
        if status_val == "completed":
            status_val = "finished"

        # Build results array (always present)
        results = []
        if scan.result_json and isinstance(scan.result_json, dict):
            # Prefer raw_alerts if available
            if "raw_alerts" in scan.result_json:
                results = scan.result_json["raw_alerts"] or []
            elif "alerts" in scan.result_json:
                results = scan.result_json["alerts"] or []

        # Ensure we always provide a 'details' field for errors
        details = scan.error_message or ""

        # Build progress array expected by frontend
        progress = [
            {"stage": "open_url", "status": "done" if status_val in ("scanning", "finished") else 0},
            {"stage": "spider", "status": "done" if status_val in ("scanning", "finished") else 0},
            {"stage": "active_scan", "status": scan.progress or 0},
        ]

        payload = {
            "status": status_val,
            "results": results,
            "progress": progress,
            "details": details,
            "scan_id": scan.id,
            "target": scan.target_url,
            "started_at": scan.started_at,
            "finished_at": scan.finished_at,
        }

        return Response(payload, status=status.HTTP_200_OK)


class ScanHistoryView(APIView):
    def get(self, request, *args, **kwargs):
        # order by started_at (exists on your model)
        scans = WebAppScan.objects.order_by("-started_at")
        serialized = WebAppScanSerializer(scans, many=True).data
        
        history = []
        for s in serialized:
            history.append({
                "id": s["id"],
                "target": s.get("target_url"),
                "status": "finished" if s.get("status") == "completed" else s.get("status"),
                "created_at": s.get("started_at"),
            })

        return Response(history, status=status.HTTP_200_OK)


class DownloadPDFView(APIView):
    def get(self, request, pk, *args, **kwargs):
        try:
            scan = WebAppScan.objects.get(id=pk)
        except WebAppScan.DoesNotExist:
            return Response({"error": "Scan not found"}, status=status.HTTP_404_NOT_FOUND)

        if not scan.html_report_path or not os.path.exists(scan.html_report_path):
            return Response({"error": "Report not available"}, status=status.HTTP_404_NOT_FOUND)

        try:
            return FileResponse(
                open(scan.html_report_path, "rb"),
                filename=f"scan_{pk}.html",
                as_attachment=True
            )
        except Exception as e:
            logger.exception("Failed to serve report file:")
            return Response({"error": "Could not read report file", "details": str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
