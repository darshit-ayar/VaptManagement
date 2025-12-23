# backend/sslscanner/views.py
import socket
import ssl
import datetime
import traceback
import io
import base64
import logging
import os
from django.http import HttpResponse
from rest_framework.decorators import api_view
from rest_framework.response import Response
from rest_framework import status
from rest_framework.decorators import permission_classes
from rest_framework.permissions import IsAuthenticated

# Try to import cryptography
try:
    from cryptography import x509
    from cryptography.x509.oid import NameOID, ExtensionOID
    from cryptography.hazmat.backends import default_backend
    HAS_CRYPTO = True
except Exception:
    HAS_CRYPTO = False

# PDF libraries
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet

from django.conf import settings

# Local models/serializers (your project already has these)
from .models import SSLScan
from .serializers import SSLScanSerializer

logger = logging.getLogger(__name__)

from django.conf import settings
import os

LOGO_RIGHT_PATH = os.path.join(settings.MEDIA_ROOT, "HomeIcon.png")
LOGO_LEFT_PATH = os.path.join(settings.MEDIA_ROOT, "OTlogo.jpg")



def _normalize_domain(raw: str) -> str:
    if not isinstance(raw, str):
        return ""
    domain = raw.strip()
    if "://" in domain:
        domain = domain.split("://", 1)[1]
    domain = domain.split("/", 1)[0]
    # strip possible port if provided by user
    if ":" in domain:
        domain = domain.split(":", 1)[0]
    return domain


def _connect_and_get_der(domain: str, port: int = 443, timeout: float = 5.0):
    """
    Robust TLS connection with IPv4 preference and fast-fail.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    last_exc = None

    try:
        # Force IPv4 first (huge reliability boost)
        infos = socket.getaddrinfo(
            domain,
            port,
            family=socket.AF_INET,
            type=socket.SOCK_STREAM
        )
    except Exception as e:
        raise ConnectionError(f"DNS resolution failed: {e}")

    for af, socktype, proto, canonname, sa in infos:
        try:
            with socket.create_connection(sa, timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain) as ss:
                    der = ss.getpeercert(binary_form=True)
                    tls_version = ss.version()
                    negotiated_cipher = ss.cipher()
                    pycert = ss.getpeercert()
                    return der, tls_version, negotiated_cipher, pycert
        except Exception as e:
            last_exc = e
            continue

    raise ConnectionError(f"TLS handshake failed: {last_exc}")


def _parse_cert_with_cryptography(der_bytes):
    """
    Returns dict with:
      subject_cn, issuer, not_before_dt, not_after_dt, not_before, not_after, san, raw_cert
    """
    cert = x509.load_der_x509_certificate(der_bytes, default_backend())

    # Subject CN
    subject_cn = ""
    try:
        vals = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        subject_cn = vals[0].value if vals else ""
    except Exception:
        subject_cn = ""

    # Issuer (prefer O or CN)
    issuer_name = ""
    try:
        vals = cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
        issuer_name = vals[0].value if vals else ""
    except Exception:
        try:
            vals2 = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
            issuer_name = vals2[0].value if vals2 else ""
        except Exception:
            issuer_name = ""

    not_before_dt = cert.not_valid_before
    not_after_dt = cert.not_valid_after

    # SANs
    san = []
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        san = ext.value.get_values_for_type(x509.DNSName)
    except Exception:
        san = []

    # signature algorithm and key info
    sig_algo = None
    key_size = None
    try:
        if cert.signature_hash_algorithm is not None:
            sig_algo = cert.signature_hash_algorithm.name
    except Exception:
        sig_algo = None

    try:
        pubkey = cert.public_key()
        # RSA/ecc introspection
        if hasattr(pubkey, "key_size"):
            key_size = getattr(pubkey, "key_size", None)
    except Exception:
        key_size = None

    return {
        "subject_cn": subject_cn,
        "issuer": issuer_name,
        "not_before_dt": not_before_dt,
        "not_after_dt": not_after_dt,
        "not_before": not_before_dt.isoformat() if isinstance(not_before_dt, datetime.datetime) else None,
        "not_after": not_after_dt.isoformat() if isinstance(not_after_dt, datetime.datetime) else None,
        "san": san,
        "raw_cert": cert,
        "sig_algo": sig_algo,
        "key_size": key_size,
    }


def _parse_cert_fallback(pycert):
    """
    Fallback using ssl.getpeercert() dict. We keep strings and None for datetimes.
    """
    subject = pycert.get("subject", ())
    issuer = pycert.get("issuer", ())

    def extract_first_name(tuples):
        for t in tuples:
            if isinstance(t, (tuple, list)) and len(t) and isinstance(t[0], (tuple, list)):
                try:
                    return dict(t[0]).get("commonName") or dict(t[0]).get("organizationName") or ""
                except Exception:
                    continue
        return ""

    subject_cn = extract_first_name(subject)
    issuer_name = extract_first_name(issuer)
    not_before = pycert.get("notBefore")
    not_after = pycert.get("notAfter")
    san = [x[1] for x in pycert.get("subjectAltName", []) if x[0].lower() == "dnsname"]

    return {
        "subject_cn": subject_cn,
        "issuer": issuer_name,
        "not_before_dt": None,
        "not_after_dt": None,
        "not_before": not_before,
        "not_after": not_after,
        "san": san,
        "raw_cert": None,
        "sig_algo": None,
        "key_size": None,
    }


def _check_supported_tls_versions(domain: str, port: int = 443, timeout: float = 3.0):
    """
    Try to connect forcing specific TLS versions. Returns list like ['TLSv1.3','TLSv1.2'].
    Behavior depends on system OpenSSL. Best-effort.
    """
    supported = []
    candidates = []
    if hasattr(ssl, "TLSVersion"):
        tv = ssl.TLSVersion
        candidates = [
            (tv.TLSv1_3, "TLSv1.3"),
            (tv.TLSv1_2, "TLSv1.2"),
            (tv.TLSv1_1, "TLSv1.1"),
            (tv.TLSv1,   "TLSv1.0"),
        ]
    else:
        # older Python fallback
        candidates = [(None, "TLSv1.2"), (None, "TLSv1.1"), (None, "TLSv1.0")]

    for ver_obj, label in candidates:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            if ver_obj is not None and hasattr(ctx, "minimum_version"):
                ctx.minimum_version = ctx.maximum_version = ver_obj
            s = socket.create_connection((domain, port), timeout=timeout)
            ss = ctx.wrap_socket(s, server_hostname=domain)
            # handshake succeeded
            try:
                ss.close()
            except Exception:
                pass
            supported.append(label)
        except Exception:
            continue

    # uniquify preserving order
    seen = set()
    out = []
    for v in supported:
        if v not in seen:
            seen.add(v)
            out.append(v)
    return out


def _generate_vulns(parsed_cert, tls_version_str, supported_tls_versions, negotiated_cipher, domain):
    """
    Create vulnerability list from parsed cert / negotiated cipher / tls versions.
    """
    vulns = []
    now = datetime.datetime.utcnow()

    # parse not_after (prefer datetime)
    not_after_dt = parsed_cert.get("not_after_dt")
    if not isinstance(not_after_dt, datetime.datetime):
        not_after_str = parsed_cert.get("not_after")
        if isinstance(not_after_str, str):
            try:
                # try common formats
                not_after_dt = datetime.datetime.fromisoformat(not_after_str)
            except Exception:
                try:
                    # attempt openssl style parsing
                    not_after_dt = datetime.datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
                except Exception:
                    not_after_dt = None
        else:
            not_after_dt = None

    if isinstance(not_after_dt, datetime.datetime):
        days_left = (not_after_dt - now).days
        if days_left < 0:
            vulns.append({"id": "CERT-EXPIRED", "priority": "high", "desc": f"Certificate expired {abs(days_left)} days ago", "suggestion": "Renew certificate"})
        elif days_left <= 30:
            vulns.append({"id": "CERT-EXPIRES-SOON", "priority": "medium", "desc": f"Certificate expires in {days_left} days", "suggestion": "Rotate certificate soon"})

    # Deprecated TLS support (server accepts)
    for v in supported_tls_versions:
        if v in ("TLSv1.0", "TLSv1.1"):
            vulns.append({"id": "TLS-DEPRECATED", "priority": "high", "desc": f"Server accepts deprecated TLS version {v}", "suggestion": "Disable TLS 1.0/1.1 on server"})

    # Inform if TLS1.3 missing
    if "TLSv1.3" not in supported_tls_versions and "TLSv1.2" in supported_tls_versions:
        vulns.append({"id": "TLS-NO-1.3", "priority": "low", "desc": "Server supports TLSv1.2 but not TLSv1.3", "suggestion": "Consider enabling TLS1.3"})

    # missing SAN but has CN
    san = parsed_cert.get("san") or []
    subject_cn = parsed_cert.get("subject_cn") or ""
    if not san and subject_cn:
        vulns.append({"id": "CERT-NO-SAN", "priority": "low", "desc": "Certificate uses CN but has no SAN entries", "suggestion": "Reissue with SAN"})

    # self-signed detection
    raw = parsed_cert.get("raw_cert")
    try:
        if raw is not None:
            if raw.issuer == raw.subject:
                vulns.append({"id": "CERT-SELF-SIGNED", "priority": "high", "desc": "Certificate appears to be self-signed", "suggestion": "Use CA-signed certificate"})
    except Exception:
        pass

    # signature algorithm issues (SHA1)
    sig_algo = parsed_cert.get("sig_algo")
    if sig_algo and "sha1" in sig_algo.lower():
        vulns.append({"id": "SIG-SHA1", "priority": "high", "desc": f"Certificate signature uses weak hash algorithm: {sig_algo}", "suggestion": "Re-issue certificate signed with SHA-256 or stronger"})

    # small RSA key
    key_size = parsed_cert.get("key_size")
    if key_size and isinstance(key_size, int) and key_size < 2048:
        vulns.append({"id": "WEAK-KEY", "priority": "high", "desc": f"Public key size is {key_size} bits (too small)", "suggestion": "Use RSA 2048+ or ECDSA with safe curve"})

    # hostname mismatch (best-effort)
    mismatch = True
    if san:
        for s in san:
            if s == domain or (s.startswith("*.") and domain.endswith(s[2:])):
                mismatch = False
                break
    else:
        if subject_cn:
            if subject_cn == domain or (subject_cn.startswith("*.") and domain.endswith(subject_cn[2:])):
                mismatch = False

    if mismatch:
        vulns.append({"id": "CERT-HOST-MISMATCH", "priority": "low", "desc": "Certificate hostname does not match scanned domain", "suggestion": "Ensure certificate SAN/CN includes the domain"})

    # negotiated cipher checks (best-effort)
    if negotiated_cipher:
        # negotiated_cipher tuple: (name, protocol_version, secret_bits) or similar
        try:
            cipher_name = negotiated_cipher[0] if isinstance(negotiated_cipher, (list, tuple)) else str(negotiated_cipher)
            cipher_name_low = cipher_name.lower()
            # common weak indicators
            weak_indicators = ["rc4", "des", "3des", "export", "null", "anon"]
            for wi in weak_indicators:
                if wi in cipher_name_low:
                    vulns.append({"id": "WEAK-CIPHER", "priority": "high", "desc": f"Server negotiated weak cipher: {cipher_name}", "suggestion": "Disable weak ciphers and TLS_RSA ciphersuites"})
                    break
        except Exception:
            pass

    return vulns


def _generate_pdf(domain, parsed, tls_version, supported_versions, vulns, negotiated_cipher):
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=letter, rightMargin=30, leftMargin=30, topMargin=40, bottomMargin=40
    )
    styles = getSampleStyleSheet()
    normal = styles["Normal"]
    title_style = styles["Title"]
    elements = []

    # logos
    def _safe_image(path, w, h):
        try:
            if path:
                return Image(path, width=w, height=h)
        except Exception:
            return Paragraph("", normal)
        return Paragraph("", normal)

    logo_left = _safe_image(LOGO_LEFT_PATH, 55, 55)
    logo_right = _safe_image(LOGO_RIGHT_PATH, 70, 70)

    header_table = Table([
        [logo_left,
         Paragraph("<b>Orange Technolab Pvt Ltd<br/>ISO 9001 & 27001 Certified<br/>Company</b>", styles["Heading4"]),
         logo_right]
    ], colWidths=[70, 360, 70])
    header_table.setStyle(TableStyle([
        ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
        ("LEFTPADDING", (1,0), (1,0), 10),
        ("RIGHTPADDING", (1,0), (1,0), 10),
    ]))
    elements.append(header_table)
    elements.append(Spacer(1, 12))

    elements.append(Paragraph(f"<b>Target:</b> {domain}", title_style))
    elements.append(Spacer(1, 6))
    elements.append(Paragraph(f"<b>Handshake TLS version:</b> {tls_version or 'unknown'}", normal))
    elements.append(Paragraph(f"<b>Negotiated cipher:</b> {negotiated_cipher or 'unknown'}", normal))
    elements.append(Spacer(1, 12))

    cert_data = [
        ['Field', 'Value'],
        ['Issuer', parsed.get('issuer') or ''],
        ['Subject (CN)', parsed.get('subject_cn') or ''],
        ['Valid From', parsed.get('not_before') or 'N/A'],
        ['Valid To', parsed.get('not_after') or 'N/A'],
        ['Supported TLS Versions', ', '.join(supported_versions) or 'N/A'],
        ['Subject Alternative Names', ', '.join(parsed.get('san') or []) or 'N/A'],
        ['Signature Algorithm', parsed.get('sig_algo') or 'N/A'],
        ['Public Key Size', str(parsed.get('key_size') or 'N/A')],
    ]
    table = Table(cert_data, colWidths=[150, 350])
    table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0f172a')),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 10),
        ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#ffffff')),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.black),
        ('VALIGN', (0,0), (-1,-1), 'TOP'),
    ]))
    elements.append(table)
    elements.append(Spacer(1, 12))

    elements.append(Paragraph("<b>Vulnerabilities / Findings</b>", styles['Heading2']))
    if vulns:
        for v in vulns:
            elements.append(
                Paragraph(
                    f"<b>[{v.get('priority','INFO').upper()}]</b> {v.get('desc')}. Suggestion: {v.get('suggestion','-')}",
                    normal
                )
            )
            elements.append(Spacer(1, 6))
    else:
        elements.append(Paragraph("No obvious vulnerabilities detected by this scanner.", normal))

    def add_page(canvas, doc):
        canvas.saveState()
        # simple footer
        footer_text = "www.orangetechnolab.com"
        canvas.setFont("Helvetica", 9)
        canvas.setFillColor(colors.black)
        canvas.drawCentredString(doc.pagesize[0]/2, 20, footer_text)
        canvas.restoreState()

    doc.build(elements, onFirstPage=add_page, onLaterPages=add_page)
    buffer.seek(0)
    return buffer


def save_scan_history(domain, status, result_dict, pdf_base64, user=None):
    try:
        return SSLScan.objects.create(
            user=user,
            domain=domain,
            status=status,
            expiry_date=result_dict.get("valid_to"),
            issuer=result_dict.get("issuer"),
            tls_version=result_dict.get("tls_version"),
            pdf_report=pdf_base64,
            result_json=result_dict
        )
    except Exception:
        logger.exception("Failed to save SSL scan history")
        return None


@api_view(["POST"])
def scan_ssl(request):
    """
    POST payload:
      { "domain": "example.com", "port": 443 }
    Returns JSON and base64-encoded PDF (in pdf_base64).
    """
    try:
        domain_raw = request.data.get("domain", "") or ""
        port = int(request.data.get("port", 443) or 443)
        if not domain_raw:
            return Response({"error": "Domain required"}, status=400)

        domain = _normalize_domain(domain_raw)
        if not domain:
            return Response({"error": "Could not parse domain"}, status=400)

        # --- Real certificate fetch ---
        try:
            der, tls_version, negotiated_cipher, pycert = _connect_and_get_der(domain, port=port, timeout=6.0)
        except ConnectionError as ce:
            return Response({"error": f"Connection failed: {ce}"}, status=502)
        except Exception as e:
            logger.exception("Handshake failed")
            return Response({"error": f"Handshake failed: {e}"}, status=502)

        parsed = None
        if HAS_CRYPTO and der:
            try:
                parsed = _parse_cert_with_cryptography(der)
            except Exception:
                logger.exception("Cryptography parsing failed; falling back")
                parsed = None

        if parsed is None:
            # fallback to ssl dict if available
            if pycert:
                parsed = _parse_cert_fallback(pycert)
            else:
                parsed = {
                    "issuer": "",
                    "subject_cn": "",
                    "not_before": None,
                    "not_after": None,
                    "san": [],
                    "not_before_dt": None,
                    "not_after_dt": None,
                    "raw_cert": None,
                    "sig_algo": None,
                    "key_size": None,
                }

        # supported TLS versions (best-effort enumeration)
        supported_versions = _check_supported_tls_versions(domain, port=port, timeout=3.0)

        # Generate findings
        vulns = _generate_vulns(parsed, tls_version, supported_versions, negotiated_cipher, domain)

        # Build readable result
        readable_result = {
            "domain": domain,
            "port": port,
            "issuer": parsed.get("issuer"),
            "subject": parsed.get("subject_cn"),
            "subject_alt_names": parsed.get("san"),
            "valid_from": parsed.get("not_before"),
            "valid_to": parsed.get("not_after"),
            "tls_version": tls_version,
            "supported_tls_versions": supported_versions,
            "negotiated_cipher": negotiated_cipher,
            "vulnerabilities": vulns
        }

        # Generate PDF and base64
        pdf_buffer = _generate_pdf(domain, parsed, tls_version, supported_versions, vulns, negotiated_cipher)
        pdf_base64 = base64.b64encode(pdf_buffer.getvalue()).decode("utf-8")

        # Save history (associate user if available)
        scan_obj = save_scan_history(domain, "success", readable_result, pdf_base64, user=getattr(request, "user", None) if request.user and request.user.is_authenticated else None)

        return Response({
            "result": readable_result, 
            "pdf_base64": pdf_base64,
            "scan_id": scan_obj.id if scan_obj else None
        })
    except Exception as exc:
        traceback.print_exc()
        logger.exception("Unexpected error in scan_ssl")
        return Response({"error": f"Unexpected error: {exc}"}, status=500)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def download_ssl_report(request, pk):
    try:
        scan = SSLScan.objects.get(id=pk, user=request.user)
    except SSLScan.DoesNotExist:
        return Response({"error": "Scan not found"}, status=404)

    if not scan.pdf_report:
        return Response({"error": "No report available"}, status=404)

    try:
        pdf_bytes = base64.b64decode(scan.pdf_report)
        response = HttpResponse(pdf_bytes, content_type='application/pdf')
        response['Content-Disposition'] = f'attachment; filename="ssl_scan_{pk}.pdf"'
        return response
    except Exception:
        return Response({"error": "Failed to generate report"}, status=500)




@api_view(["GET"])
@permission_classes([IsAuthenticated])
def get_scan_history(request):
    if request.user.is_authenticated:
        scans = SSLScan.objects.filter(user=request.user).order_by("-scan_date")[:50]
    else:
        scans = SSLScan.objects.none()
    serializer = SSLScanSerializer(scans, many=True)
    return Response(serializer.data)
