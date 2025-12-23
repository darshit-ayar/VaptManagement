
import socket
import requests
import io
import logging
import os
from urllib.parse import urlparse
from django.utils import timezone
from .models import DomainScan
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from django.conf import settings

logger = logging.getLogger(__name__)

def normalize_domain(raw_domain: str):
    parsed = urlparse(raw_domain if "://" in raw_domain else f"http://{raw_domain}")
    scheme = parsed.scheme or "http"
    domain = parsed.netloc or parsed.path
    base_url = f"{scheme}://{domain}"
    return scheme, domain, base_url

def perform_domain_scan(raw_domain: str, user=None):
    """
    Executes the domain scan logic: IP resolution and HTTP probe.
    Returns the created DomainScan object.
    """
    scheme, domain, base_url = normalize_domain(raw_domain)

    scan_obj = DomainScan.objects.create(
        user=user,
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
    
    return scan_obj

def generate_domain_pdf_buffer(scan_obj):
    """
    Generates a PDF report for a DomainScan object and returns the BytesIO buffer.
    """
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

    elements.append(Paragraph(f"Domain Scan Report — {scan_obj.domain}", title_style))
    elements.append(Spacer(1, 12))

    # Meta Table
    key_col_w = min(200, int(usable_width * 0.35))
    val_col_w = usable_width - key_col_w

    meta_rows = [
        [Paragraph("Scan ID", key_cell_style), Paragraph(str(scan_obj.id), table_cell_style)],
        [Paragraph("Domain", key_cell_style), Paragraph(scan_obj.domain or "-", table_cell_style)],
        [Paragraph("IP", key_cell_style), Paragraph(scan_obj.ip or "-", table_cell_style)],
        [Paragraph("Status", key_cell_style), Paragraph(scan_obj.status or "-", table_cell_style)],
        [Paragraph("Status Code", key_cell_style), Paragraph(str(scan_obj.status_code or "-"), table_cell_style)],
        [Paragraph("Scanned At", key_cell_style), Paragraph(scan_obj.created_at.isoformat() if scan_obj.created_at else "-", table_cell_style)],
    ]
    meta_table = Table(meta_rows, colWidths=[key_col_w, val_col_w])
    meta_table.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
                                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                                    ("RIGHTPADDING", (0, 0), (-1, -1), 6)]))
    elements.append(meta_table)
    elements.append(Spacer(1, 12))

    # Headers Table
    headers = scan_obj.headers or {}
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
        footer_text = "www.orangetechnolab.com"
        canvas.setFont("Helvetica", 9)
        canvas.drawCentredString(doc.pagesize[0] / 2.0, 18, footer_text)
        canvas.restoreState()

    doc.build(elements, onFirstPage=_footer, onLaterPages=_footer)
    buffer.seek(0)
    return buffer
