import socket
import requests
from urllib.parse import urlparse
import json
import io
import logging
import os

from django.http import JsonResponse, FileResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_http_methods
from django.utils import timezone
from django.shortcuts import get_object_or_404

from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image, KeepTogether
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

from .models import DomainScan

logger = logging.getLogger(__name__)

from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response


def _normalize_domain(raw_domain: str):
    parsed = urlparse(raw_domain if "://" in raw_domain else f"http://{raw_domain}")
    scheme = parsed.scheme or "http"
    domain = parsed.netloc or parsed.path
    base_url = f"{scheme}://{domain}"
    return scheme, domain, base_url


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def scan_domain(request):
    """
    POST /api/domainscanner/scan/
    Body JSON: { "domain": "example.com", "download_pdf": true|false }
    Always saves a DomainScan row; returns JSON or PDF.
    """
    data = request.data

    raw_domain = data.get("domain")
    if not raw_domain:
        return JsonResponse({"error": "Domain is required"}, status=400)

    scheme, domain, base_url = _normalize_domain(raw_domain)

    scan_obj = DomainScan.objects.create(
        user=request.user,
        domain=domain,
        scheme=scheme,
        base_url=base_url,
        status=DomainScan.STATUS_RUNNING,
        scan_started_at=timezone.now(),
        results={"input": raw_domain},
    )

    result = {"input": raw_domain, "domain": domain, "scheme": scheme, "base_url": base_url}

    # Resolve IP
    try:
        ip = socket.gethostbyname(domain)
        result["ip"] = ip
        scan_obj.ip = ip
        scan_obj.save(update_fields=["ip"])
    except Exception as e:
        result["ip_error"] = str(e)
        scan_obj.error_message = str(e)
        scan_obj.save(update_fields=["error_message"])

    # HTTP probe
    try:
        resp = requests.get(base_url, timeout=6, allow_redirects=True, headers={"User-Agent": "DomainScanner/1.0"})
        result["status_code"] = resp.status_code
        # convert headers to normal dict (truncate long values)
        headers = {k: (v if isinstance(v, str) else str(v)) for k, v in resp.headers.items()}
        result["headers"] = headers
        scan_obj.status_code = resp.status_code
        scan_obj.headers = headers
        scan_obj.results = result
        scan_obj.save(update_fields=["status_code", "headers", "results"])
    except Exception as e:
        result["http_error"] = str(e)
        scan_obj.error_message = (scan_obj.error_message or "") + "\nHTTP error: " + str(e)
        scan_obj.results = result
        scan_obj.save(update_fields=["error_message", "results"])

    # finalize status
    scan_obj.status = DomainScan.STATUS_COMPLETED if not scan_obj.error_message else DomainScan.STATUS_FAILED
    scan_obj.results = result
    scan_obj.save(update_fields=["status", "results"])

    # If PDF requested, build and return PDF
    if data.get("download_pdf"):
        try:
            buffer = io.BytesIO()
            doc = SimpleDocTemplate(
                buffer,
                pagesize=letter,
                rightMargin=30,
                leftMargin=30,
                topMargin=40,
                bottomMargin=40,
            )
            styles = getSampleStyleSheet()
            # compact paragraph style for table cells (wraps long text)
            table_cell_style = ParagraphStyle(
                "table_cell_style",
                parent=styles.get("BodyText"),
                fontName="Helvetica",
                fontSize=9,
                leading=11,
            )
            key_cell_style = ParagraphStyle(
                "key_cell_style",
                parent=styles.get("BodyText"),
                fontName="Helvetica-Bold",
                fontSize=9,
                leading=11,
            )
            title_style = styles.get("Title")
            heading_style = styles.get("Heading3")
            normal = styles["Normal"]

            elements = []
            from django.conf import settings
            import os
            # Optional logos (safe fallback)
            LOGO_RIGHT_PATH = os.path.join(settings.MEDIA_ROOT, "HomeIcon.png")
            LOGO_LEFT_PATH = os.path.join(settings.MEDIA_ROOT, "OTlogo.jpg")

            def _safe_image(path, width, height):
                try:
                    if path and os.path.exists(path):
                        return Image(path, width=width, height=height)
                except Exception:
                    pass
                return Paragraph("", normal)

            logo_left = _safe_image(LOGO_LEFT_PATH, 55, 55)
            logo_right = _safe_image(LOGO_RIGHT_PATH, 70, 70)

            # Header table: compute usable page width so we never overflow margins
            usable_width = doc.pagesize[0] - doc.leftMargin - doc.rightMargin
            header_cols = [70, usable_width - 140, 70]
            header_table = Table(
                [[logo_left, Paragraph("<b>Orange Technolab Pvt. Ltd.<br/> ISO 9001 & 27001 Certified Company<br/></b>", styles["Heading3"]),logo_right]],
                colWidths=header_cols,
                hAlign="LEFT",
            )
            header_table.setStyle(
                TableStyle(
                    [
                        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                        ("ALIGN", (1, 0), (1, 0), "CENTER"),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
                    ]
                )
            )
            elements.append(header_table)
            elements.append(Spacer(1, 12))

            # Title & meta
            elements.append(Paragraph(f"Domain: {domain}", title_style))
            elements.append(Spacer(1, 8))

            # Build meta table using Paragraphs so values wrap
            meta_rows = [
                [Paragraph("Input", key_cell_style), Paragraph(raw_domain, table_cell_style)],
                [Paragraph("Base URL", key_cell_style), Paragraph(base_url, table_cell_style)],
                [Paragraph("IP", key_cell_style), Paragraph(result.get("ip", "-"), table_cell_style)],
                [Paragraph("Status Code", key_cell_style), Paragraph(str(result.get("status_code", "-")), table_cell_style)],
                [Paragraph("Saved Scan ID", key_cell_style), Paragraph(str(scan_obj.id), table_cell_style)],
                [Paragraph("Scan Time", key_cell_style), Paragraph((scan_obj.created_at.isoformat() if scan_obj.created_at else "-"), table_cell_style)],
            ]
            # columns: first 30-35% for keys, rest for values
            key_col_w = min(200, int(usable_width * 0.35))
            value_col_w = usable_width - key_col_w
            meta_table = Table(meta_rows, colWidths=[key_col_w, value_col_w], hAlign="LEFT")
            meta_table.setStyle(
                TableStyle(
                    [
                        ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
                        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                        ("LEFTPADDING", (0, 0), (-1, -1), 6),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                    ]
                )
            )
            elements.append(meta_table)
            elements.append(Spacer(1, 12))

            # HTTP headers table (if any). Wrap long header values.
            headers = result.get("headers") or {}
            if headers:
                elements.append(Paragraph("HTTP Headers", heading_style))
                headers_data = [[Paragraph("Header", key_cell_style), Paragraph("Value", key_cell_style)]]
                for k, v in headers.items():
                    headers_data.append([Paragraph(str(k), table_cell_style), Paragraph(str(v), table_cell_style)])

                # allocate roughly 30% to header name, 70% to value
                hdr_key_w = min(200, int(usable_width * 0.30))
                hdr_val_w = usable_width - hdr_key_w
                headers_table = Table(headers_data, colWidths=[hdr_key_w, hdr_val_w], hAlign="LEFT")
                headers_table.setStyle(
                    TableStyle(
                        [
                            ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
                            ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
                            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                            ("LEFTPADDING", (0, 0), (-1, -1), 6),
                            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                        ]
                    )
                )
                elements.append(headers_table)
                elements.append(Spacer(1, 8))

            # Footer callback
            def _footer(canvas, doc):
                canvas.saveState()
                footer_text = "www.orangetechnolab.com"
                canvas.setFont("Helvetica", 9)
                canvas.drawCentredString(doc.pagesize[0] / 2.0, 18, footer_text)
                canvas.restoreState()

            # Build PDF
            doc.build(elements, onFirstPage=_footer, onLaterPages=_footer)
            buffer.seek(0)
            filename = f"{domain}_report.pdf"
            return FileResponse(buffer, as_attachment=True, filename=filename)
        except Exception as pdf_e:
            logger.exception("Failed to generate PDF")
            return JsonResponse({"error": "PDF generation failed", "details": str(pdf_e)}, status=500)

    # Return JSON result
    return JsonResponse({"scan_id": scan_obj.id, "result": result})



@api_view(['GET'])
@permission_classes([IsAuthenticated])
def past_scans(request):
    """
    GET /api/domainscanner/past/
    Returns latest scans (up to 50)
    """
    scans = DomainScan.objects.filter(user=request.user).order_by("-created_at")[:50]
    data = [
        {
            "id": s.id,
            "domain": s.domain,
            "ip": s.ip,
            "status": s.status,
            "status_code": s.status_code,
            "created_at": s.created_at,
        }
        for s in scans
    ]
    return Response(data)


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def get_scan(request, scan_id):
    s = get_object_or_404(DomainScan, id=scan_id, user=request.user)
    return Response({
        "id": s.id,
        "domain": s.domain,
        "ip": s.ip,
        "status": s.status,
        "status_code": s.status_code,
        "results": s.results,
        "created_at": s.created_at,
    })


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def download_scan_json(request, scan_id):
    s = get_object_or_404(DomainScan, id=scan_id, user=request.user)
    payload = {
        "id": s.id,
        "domain": s.domain,
        "ip": s.ip,
        "status_code": s.status_code,
        "status": s.status,
        "created_at": s.created_at.isoformat() if s.created_at else None,
        "results": s.results,
    }
    resp = JsonResponse(payload)
    resp["Content-Disposition"] = f'attachment; filename="domainscan_{s.id}_{s.domain}.json"'
    return resp


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def download_scan_pdf(request, scan_id):
    s = get_object_or_404(DomainScan, id=scan_id, user=request.user)
    # create a tiny PDF containing scan metadata + headers (reuse approach from scan_domain)
    try:
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=letter,
            rightMargin=30,
            leftMargin=30,
            topMargin=40,
            bottomMargin=40,
        )
        styles = getSampleStyleSheet()
        table_cell_style = ParagraphStyle(
            "table_cell_style",
            parent=styles.get("BodyText"),
            fontName="Helvetica",
            fontSize=9,
            leading=11,
        )
        key_cell_style = ParagraphStyle(
            "key_cell_style",
            parent=styles.get("BodyText"),
            fontName="Helvetica-Bold",
            fontSize=9,
            leading=11,
        )
        title_style = styles["Title"]
        heading_style = styles["Heading3"]
        normal = styles["Normal"]

        elements = []

        from django.conf import settings
        import os
        # Optional logos (safe fallback)
        LOGO_RIGHT_PATH = os.path.join(settings.MEDIA_ROOT, "HomeIcon.png")
        LOGO_LEFT_PATH = os.path.join(settings.MEDIA_ROOT, "OTlogo.jpg")

        def _safe_image(path, width, height):
            try:
                if path and os.path.exists(path):
                    return Image(path, width=width, height=height)
            except Exception:
                pass
            return Paragraph("", normal)

        logo_left = _safe_image(LOGO_LEFT_PATH, 55, 55)
        logo_right = _safe_image(LOGO_RIGHT_PATH, 70, 70)

        # Header table: compute usable page width so we never overflow margins
        usable_width = doc.pagesize[0] - doc.leftMargin - doc.rightMargin
        header_cols = [70, usable_width - 140, 70]
        header_table = Table(
            [[logo_left, Paragraph("<b>Orange Technolab Pvt. Ltd.<br/> ISO 9001 & 27001 Certified Company<br/></b>", styles["Heading3"]),logo_right]],
            colWidths=header_cols,
            hAlign="LEFT",
        )
        header_table.setStyle(
            TableStyle(
                [
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("ALIGN", (1, 0), (1, 0), "CENTER"),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
                ]
            )
        )
        elements.append(header_table)
        elements.append(Spacer(1, 12))

        elements.append(Paragraph(f"Domain Scan Report — {s.domain}", title_style))
        elements.append(Spacer(1, 12))

        usable_width = doc.pagesize[0] - doc.leftMargin - doc.rightMargin
        key_col_w = min(200, int(usable_width * 0.35))
        val_col_w = usable_width - key_col_w

        meta_rows = [
            [Paragraph("Scan ID", key_cell_style), Paragraph(str(s.id), table_cell_style)],
            [Paragraph("Domain", key_cell_style), Paragraph(s.domain or "-", table_cell_style)],
            [Paragraph("IP", key_cell_style), Paragraph(s.ip or "-", table_cell_style)],
            [Paragraph("Status", key_cell_style), Paragraph(s.status or "-", table_cell_style)],
            [Paragraph("Status Code", key_cell_style), Paragraph(str(s.status_code or "-"), table_cell_style)],
            [Paragraph("Scanned At", key_cell_style), Paragraph(s.created_at.isoformat() if s.created_at else "-", table_cell_style)],
        ]
        meta_table = Table(meta_rows, colWidths=[key_col_w, val_col_w])
        meta_table.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
                                        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                                        ("LEFTPADDING", (0, 0), (-1, -1), 6),
                                        ("RIGHTPADDING", (0, 0), (-1, -1), 6)]))
        elements.append(meta_table)
        elements.append(Spacer(1, 12))

        headers = s.headers or {}
        if headers:
            elements.append(Paragraph("HTTP Headers", heading_style))
            headers_data = [[Paragraph("Header", key_cell_style), Paragraph("Value", key_cell_style)]]
            for k, v in headers.items():
                headers_data.append([Paragraph(str(k), table_cell_style), Paragraph(str(v), table_cell_style)])

            hdr_key_w = min(200, int(usable_width * 0.30))
            hdr_val_w = usable_width - hdr_key_w
            headers_table = Table(headers_data, colWidths=[hdr_key_w, hdr_val_w])
            headers_table.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
                                               ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                                               ("LEFTPADDING", (0, 0), (-1, -1), 6),
                                               ("RIGHTPADDING", (0, 0), (-1, -1), 6)]))
            elements.append(headers_table)

        def _footer(canvas, doc):
            canvas.saveState()
            footer_text = "DomainScanner"
            canvas.setFont("Helvetica", 9)
            canvas.drawCentredString(doc.pagesize[0] / 2.0, 18, footer_text)
            canvas.restoreState()

        doc.build(elements, onFirstPage=_footer, onLaterPages=_footer)
        buffer.seek(0)
        return FileResponse(buffer, as_attachment=True, filename=f"domainscan_{s.id}_{s.domain}.pdf")
    except Exception as e:
        logger.exception("download_scan_pdf failed")
        return JsonResponse({"error": str(e)}, status=500)
