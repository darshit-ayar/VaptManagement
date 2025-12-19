# backend/apiscanner/views.py
import io
import os
import re
import threading
import time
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
        zap_launcher.start_zap(wait=True)
        zap = zap_launcher.get_zap_client()

        # 1) Open target (best-effort)
        try:
            zap.urlopen(target)
        except Exception:
            # ignore; not fatal
            pass
        _update_progress(scan, "open_url", "done")

        # 2) Spider
        try:
            spider_id = zap.spider.scan(target)
        except Exception:
            spider_id = None

        if spider_id:
            while True:
                try:
                    status = int(zap.spider.status(spider_id))
                except Exception:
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
                try:
                    status = int(zap.ascan.status(ascan_id))
                except Exception:
                        status = 0
                _update_progress(scan, "active_scan", f"{status}%")
                if status >= 100:
                    break
                time.sleep(2)
        else:
            _update_progress(scan, "active_scan", "skipped")

        _update_progress(scan, "active_scan", "done")

        # 4) Gather alerts
        alerts = []
        try:
            alerts = zap.core.alerts(baseurl=target)
        except Exception:
            try:
                alerts = zap.core.alerts()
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


@api_view(["GET"])
def download_pdf_report(request, scan_id):
    """
    Generates a PDF report with:
    - header (left/right logos)
    - footer with legend and page number (footer text = www.orangetechnolab.com)
    - wrapped table cells (Paragraphs) so long lines don't overflow margins
    """
    try:
        scan = APIScan.objects.get(id=scan_id)
    except APIScan.DoesNotExist:
        return Response({"error": "not found"}, status=404)

    results = scan.results or []
    buffer = io.BytesIO()

    # Document and styles
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=30,
        leftMargin=30,
        topMargin=40,
        bottomMargin=60,
    )
    styles = getSampleStyleSheet()
    from reportlab.lib.styles import ParagraphStyle  # local import to avoid editing top imports

    normal = styles["Normal"]
    title_style = styles.get("Title", styles["Heading1"])
    heading_style = styles.get("Heading3", styles["Heading3"])

    # small cell style to wrap long lines
    table_cell_style = ParagraphStyle(
        "table_cell_style",
        parent=styles.get("BodyText", normal),
        fontName="Helvetica",
        fontSize=8.5,
        leading=11,
    )

    elements = []



    from django.conf import settings
    import os

    # Logo paths: prefer env vars; fallback to your absolute paths (same as webapp scanner)
    logo_left_path = os.path.join(settings.MEDIA_ROOT, "OTlogo.jpg")

    logo_right_path = os.path.join(settings.MEDIA_ROOT, "HomeIcon.png")

    left_img = None
    right_img = None
    try:
        if logo_left_path and os.path.exists(logo_left_path):
            left_img = Image(logo_left_path, width=55, height=55)
    except Exception:
        left_img = None
    try:
        if logo_right_path and os.path.exists(logo_right_path):
            right_img = Image(logo_right_path, width=70, height=70)
    except Exception:
        right_img = None

    # Header table
    usable_width = doc.pagesize[0] - doc.leftMargin - doc.rightMargin
    header_cells = [
        left_img or Paragraph("", normal),
        Paragraph("<b>Orange Technolab Pvt. Ltd.<br/> ISO 9001 & 27001 Certified Company<br/></b>", styles["Heading3"]),
        right_img or Paragraph("", normal),
    ]
    header_table = Table([header_cells], colWidths=[70, usable_width - 70 - 70, 70])
    header_table.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]))
    elements.append(header_table)
    elements.append(Spacer(1, 14))

    # Meta
    elements.append(Spacer(1, 6))
    elements.append(Paragraph(f"<b>Target:</b> {scan.target}", normal))
    elements.append(Paragraph(f"<b>Scan ID:</b> {scan.id}", normal))
    elements.append(Paragraph(f"<b>Created:</b> {scan.created_at}", normal))
    if scan.finished_at:
        elements.append(Paragraph(f"<b>Finished:</b> {scan.finished_at}", normal))
    elements.append(Spacer(1, 12))

    if not results:
        elements.append(Paragraph("No vulnerabilities found or scan still running.", normal))
    else:
        # Table header + wrapped body cells
        table_data = [["Vulnerability", "CVE", "Priority", "URL/Path", "Suggestion"]]
        for r in results:
            vuln = r.get("alert", "") or ""
            cve = r.get("cve", "") or ""
            priority = r.get("priority", "") or ""
            url = r.get("url", "") or ""
            suggestion = (r.get("suggestion", "") or (r.get("solution") or "")) or ""

            table_data.append([
                Paragraph(str(vuln), table_cell_style),
                Paragraph(str(cve), table_cell_style),
                Paragraph(str(priority), table_cell_style),
                Paragraph(str(url), table_cell_style),
                Paragraph(str(suggestion), table_cell_style),
            ])

        # Compute column widths safely so they don't exceed usable_width
        left_w = 140
        cve_w = 70
        pr_w = 60
        right_w = 120
        remaining = usable_width - (left_w + cve_w + pr_w + right_w)
        url_w = max(90, remaining) if remaining > 0 else 90

        # If we've still exceeded usable_width, shrink url column
        total = left_w + cve_w + pr_w + url_w + right_w
        if total > usable_width:
            url_w = max(80, url_w - (total - usable_width))

        col_widths = [left_w, cve_w, pr_w, url_w, right_w]

        table = Table(table_data, colWidths=col_widths, repeatRows=1)
        table_style = TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0d1b2a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("ALIGN", (0, 0), (-1, -1), "LEFT"),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, 0), 10),
            ("FONTSIZE", (0, 1), (-1, -1), 9),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
        ])

        # color priority rows
        for i, row in enumerate(table_data[1:], start=1):
            try:
                pr_text = row[2].text if hasattr(row[2], "text") else ""
            except Exception:
                pr_text = ""
            pr = (pr_text or "").lower()
            if "high" in pr:
                bg = colors.HexColor("#fb948b")
            elif "medium" in pr:
                bg = colors.HexColor("#f9e6a8")
            else:
                bg = colors.HexColor("#dff6c5")
            table_style.add("BACKGROUND", (0, i), (-1, i), bg)

        table.setStyle(table_style)
        elements.append(table)

    # Footer (legend + centered text + page number)
    def add_page(canvas, doc):
        canvas.saveState()
        footer_text = "www.orangetechnolab.com"
        canvas.setFont("Helvetica", 9)
        canvas.setFillColor(colors.black)
        canvas.drawCentredString(doc.pagesize[0] / 2, 24, footer_text)

        block_size = 8
        start_x = doc.pagesize[0] - doc.rightMargin - 160
        start_y = 40
        canvas.setFillColor(colors.HexColor("#fb948b"))
        canvas.rect(start_x, start_y, block_size, block_size, fill=1, stroke=0)
        canvas.setFillColor(colors.black)
        canvas.setFont("Helvetica", 7)
        canvas.drawString(start_x + block_size + 6, start_y, "High")
        canvas.setFillColor(colors.HexColor("#f9e6a8"))
        canvas.rect(start_x, start_y + block_size + 6, block_size, block_size, fill=1, stroke=0)
        canvas.setFillColor(colors.black)
        canvas.drawString(start_x + block_size + 6, start_y + block_size + 6, "Medium")
        canvas.setFillColor(colors.HexColor("#dff6c5"))
        canvas.rect(start_x, start_y + 2 * (block_size + 6), block_size, block_size, fill=1, stroke=0)
        canvas.setFillColor(colors.black)
        canvas.drawString(start_x + block_size + 6, start_y + 2 * (block_size + 6), "Low")

        # page number on right
        try:
            page_num_text = f"Page {canvas.getPageNumber()}"
            canvas.drawRightString(doc.pagesize[0] - doc.rightMargin, 24, page_num_text)
        except Exception:
            pass

        canvas.restoreState()

    # Build and return
    doc.build(elements, onFirstPage=add_page, onLaterPages=add_page)
    buffer.seek(0)
    return FileResponse(buffer, as_attachment=True, filename=f"api_scan_report_{scan_id}.pdf", content_type="application/pdf")
