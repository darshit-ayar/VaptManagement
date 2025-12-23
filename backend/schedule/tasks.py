from celery import shared_task
from django.core.mail import send_mail, EmailMultiAlternatives
from django.conf import settings
from django.utils import timezone
from .models import ScheduledScan, EmailVerification
import logging
from datetime import timedelta
import json
import base64
import io

logger = logging.getLogger(__name__)

# Import domain scanner utils
from domainscanner.utils import perform_domain_scan, generate_domain_pdf_buffer

# Import network scanner logic
from networkscanner.models import NetworkScan
from networkscanner.views import run_network_scan, generate_scan_pdf_response

# Import API scanner logic
from apiscanner.models import APIScan
from apiscanner.views import _run_scan_thread, download_pdf_report

# Import SSL scanner logic
from sslscanner.models import SSLScan
from sslscanner.views import (
    _connect_and_get_der, _parse_cert_with_cryptography, _parse_cert_fallback,
    _check_supported_tls_versions, _generate_vulns, _generate_pdf, save_scan_history,
    _normalize_domain, HAS_CRYPTO
)

# Import WebApp scanner logic
from webappscanner.models import WebAppScan
from webappscanner.zap_utils import deep_scan
from vaptmanagement.pdf_generator import generate_pdf_report

@shared_task
def send_verification_email_task(email, token):
    """Sends the verification code/link to the user."""
    subject = "TrustGrid - Verify your email for Scheduled Scans"
    message = f"Your verification code is: {token}\n\nPlease enter this code in the TrustGrid dashboard to enable scheduled scans."
    
    try:
        send_mail(subject, message, settings.DEFAULT_FROM_EMAIL, [email])
        logger.info(f"Verification email sent to {email}")
    except Exception as e:
        logger.error(f"Failed to send email to {email}: {e}")

@shared_task
def check_due_scans():
    """Periodic task to find scans that need to run."""
    now = timezone.now()
    due_scans = ScheduledScan.objects.filter(is_active=True, next_run__lte=now)
    
    for scan in due_scans:
        execute_scan.delay(scan.id)
        
        # Update next_run based on frequency
        if scan.frequency == 'daily':
            # We want to add 1 day, but respect user TZ for DST correctness (usually +1 day in UTC is fine but logic below re-localizes)
            next_date = now + timedelta(days=1)
        elif scan.frequency == 'weekly':
            next_date = now + timedelta(weeks=1)
        elif scan.frequency == 'monthly':
            next_date = now + timedelta(days=30)
            
        # Respect scheduled_time and timezone if set
        if scan.scheduled_time:
            tz_name = getattr(scan, 'timezone', 'UTC') # fallback if migration lag
            try:
                from zoneinfo import ZoneInfo
                user_tz = ZoneInfo(tz_name)
            except Exception:
                from datetime import timezone as dt_timezone
                user_tz = dt_timezone.utc
            
            # Convert 'now' (server time) to user timezone to determine "today" in user land
            now_in_tz = now.astimezone(user_tz)
            
            # Calculate next target date relative to "next_date" projected from now
            # Actually, simpler: take next_run (which just executed) and add frequency? 
            # But the loop calculates next_run from 'now'. 
            # If we rely on 'now', we project forward.
            
            # Project 'next_date' to user timezone date
            next_date_in_tz = next_date.astimezone(user_tz)
            
            from datetime import datetime
            target_dt_naive = datetime.combine(next_date_in_tz.date(), scan.scheduled_time)
            
            # ZoneInfo objects don't have localize(), use replace()
            target_dt = target_dt_naive.replace(tzinfo=user_tz)
            
            # Ensure it's in future relative to now_in_tz (it should be due to +1 day)
            if target_dt <= now_in_tz:
                 target_dt += timedelta(days=1) # Failsafe
                 
            scan.next_run = target_dt
        else:
            scan.next_run = next_date
        
        scan.last_run = now
        scan.save()
        logger.info(f"Triggered scan {scan.id} for {scan.target}. Next run: {scan.next_run}")

@shared_task
def execute_scan(scan_id):
    """Executes the specific scan types for the scheduled object."""
    try:
        scan_schedule = ScheduledScan.objects.get(id=scan_id)
    except ScheduledScan.DoesNotExist:
        return

    logger.info(f"Starting execution of scheduled scan {scan_id} on {scan_schedule.target}")
    
    # Set running status
    scan_schedule.is_running = True
    scan_schedule.save(update_fields=['is_running'])
    
    try:
        # Store references to generated files/results
        attachments = []
        summary_lines = []

        # 1. Domain Scan
        if scan_schedule.scan_type_domain:
            try:
                # Execute scan
                domain_scan_obj = perform_domain_scan(scan_schedule.target, user=scan_schedule.user)
                summary_lines.append(f"Domain Scan: {domain_scan_obj.status} (IP: {domain_scan_obj.ip})")
                
                # Generate PDF
                pdf_buffer = generate_domain_pdf_buffer(domain_scan_obj)
                filename = f"domain_report_{domain_scan_obj.domain}.pdf"
                attachments.append({'filename': filename, 'content': pdf_buffer.getvalue(), 'mimetype': 'application/pdf'})
                
            except Exception as e:
                logger.error(f"Domain scan failed: {e}")
                summary_lines.append(f"Domain Scan: Failed ({str(e)})")

        # 2. WebApp Scan
        if scan_schedule.scan_type_webapp:
            try:
                # Create WebAppScan record
                webapp_scan_obj = WebAppScan.objects.create(
                    user=scan_schedule.user,
                    target_url=scan_schedule.target,
                    status="scanning",
                    progress=0,
                    started_at=timezone.now()
                )
                
                # Execute scan synchronously (Warning: can be long running)
                alerts, report_path = deep_scan(webapp_scan_obj.target_url, scan_id=webapp_scan_obj.id)
                
                if alerts is None:
                    # Error occurred
                    webapp_scan_obj.status = "error"
                    webapp_scan_obj.error_message = report_path or "Unknown error"
                    webapp_scan_obj.save()
                    summary_lines.append(f"WebApp Scan: Failed ({webapp_scan_obj.error_message})")
                else:
                    # Success
                    webapp_scan_obj.status = "completed"
                    webapp_scan_obj.result_json = {
                        "alerts_count": len(alerts),
                        "raw_alerts": alerts
                    }
                    webapp_scan_obj.html_report_path = report_path or webapp_scan_obj.html_report_path
                    webapp_scan_obj.progress = 100
                    webapp_scan_obj.finished_at = timezone.now()
                    webapp_scan_obj.save()
                    
                    summary_lines.append(f"WebApp Scan: Completed ({len(alerts)} alerts)")
                    
                    # Generate PDF Report
                    # Parse alerts for PDF generator
                    results = []
                    for alert in alerts:
                        results.append({
                            "severity": alert.get("risk", "Info"),
                            "title": alert.get("alert", "Unknown Vulnerability"),
                            "url": alert.get("url", ""),
                            "description": alert.get("description", ""),
                            "solution": alert.get("solution", "")
                        })

                    meta = {
                        "target": webapp_scan_obj.target_url,
                        "date": webapp_scan_obj.finished_at.strftime("%Y-%m-%d %H:%M:%S") if webapp_scan_obj.finished_at else "Unknown",
                        "scan_type": "Web Application Scan"
                    }
                    
                    pdf_buffer = io.BytesIO()
                    generate_pdf_report(meta, results, pdf_buffer)
                    
                    filename = f"webapp_report_{webapp_scan_obj.id}.pdf"
                    attachments.append({'filename': filename, 'content': pdf_buffer.getvalue(), 'mimetype': 'application/pdf'})
            
            except Exception as e:
                logger.error(f"WebApp scan failed: {e}")
                summary_lines.append(f"WebApp Scan: Failed ({str(e)})")

        # 3. Network Scan
        if scan_schedule.scan_type_network:
            try:
                # Use specific network target if available, else fallback to main target
                target = scan_schedule.network_target if scan_schedule.network_target else scan_schedule.target
                ports = scan_schedule.network_ports if scan_schedule.network_ports else "1-1024"

                # Create NetworkScan record to track history
                network_scan_obj = NetworkScan.objects.create(
                    user=scan_schedule.user,
                    target_raw=target,
                    normalized_target=target, # simplified
                    created_at=timezone.now(),
                    scan_started_at=timezone.now(),
                    status=NetworkScan.STATUS_RUNNING,
                    progress=0,
                    progress_total=100,
                    progress_message="Scheduled execution",
                    total_hosts=0,
                    total_open_ports=0,
                    hosts=[],
                    summary={"status": "running"},
                )

                # Execute run_host_scan with unprivileged connect scan (-sT) to avoid permission issues
                # -F: Fast mode (fewer ports) or default. actually let's use the ports variable.
                # using -sT (connect) -Pn (no ping) -T4 (speed)
                result_list = run_network_scan(target, ports=ports, nmap_args="-sT -sV -Pn -T4")
                
                # Update record
                network_scan_obj.hosts = result_list
                network_scan_obj.total_hosts = len(result_list)
                network_scan_obj.total_open_ports = sum(len(h.get("ports", [])) for h in result_list)
                network_scan_obj.status = NetworkScan.STATUS_COMPLETED
                network_scan_obj.progress = 100
                network_scan_obj.progress_message = "Completed"
                network_scan_obj.save()

                summary_lines.append(f"Network Scan: Completed ({network_scan_obj.total_open_ports} open ports on {target})")

                # Generate PDF
                resp = generate_scan_pdf_response(network_scan_obj)
                pdf_content = b"".join(resp.streaming_content)
                
                filename = f"network_report_{network_scan_obj.id}.pdf"
                attachments.append({'filename': filename, 'content': pdf_content, 'mimetype': 'application/pdf'})

            except Exception as e:
                logger.error(f"Network scan failed: {e}")
                summary_lines.append(f"Network Scan: Failed ({str(e)})")

        # 4. API Scan
        if scan_schedule.scan_type_api:
            try:
                api_scan_obj = APIScan.objects.create(
                    user=scan_schedule.user, 
                    target=scan_schedule.target, 
                    name=f"Scheduled Scan {timezone.now()}",
                    status="pending"
                )
                
                # Run synchronously
                _run_scan_thread(api_scan_obj.id, scan_schedule.target)
                
                # Reload to get final status
                api_scan_obj.refresh_from_db()
                summary_lines.append(f"API Scan: {api_scan_obj.status} ({len(api_scan_obj.results or [])} issues)")

                # Transform findings for unified PDF generator
                results = api_scan_obj.results or []
                formatted_results = []
                for r in results:
                    formatted_results.append({
                        # API scan stores 'priority' (derived from risk) or raw 'risk'
                        "severity": r.get("priority", "Info") if r.get("priority") else r.get("risk", "Info"),
                        "title": r.get("alert", "Unknown Issue"),
                        "url": r.get("url", ""),
                        "description": r.get("description", ""),
                        "solution": r.get("solution", "") or r.get("suggestion", "")
                    })

                meta = {
                    "target": api_scan_obj.target,
                    "date": api_scan_obj.finished_at.strftime("%Y-%m-%d %H:%M:%S") if api_scan_obj.finished_at else timezone.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "scan_type": "API Security Scan"
                }

                pdf_buffer = io.BytesIO()
                generate_pdf_report(meta, formatted_results, pdf_buffer)
                
                filename = f"api_report_{api_scan_obj.id}.pdf"
                attachments.append({'filename': filename, 'content': pdf_buffer.getvalue(), 'mimetype': 'application/pdf'})

            except Exception as e:
                logger.error(f"API scan failed: {e}")
                summary_lines.append(f"API Scan: Failed ({str(e)})")

        # 5. SSL Scan
        if scan_schedule.scan_type_ssl:
            try:
                domain = _normalize_domain(scan_schedule.target)
                der, tls_version, negotiated_cipher, pycert = _connect_and_get_der(domain, port=443, timeout=6.0)
                
                parsed = None
                if HAS_CRYPTO and der:
                    try:
                        parsed = _parse_cert_with_cryptography(der)
                    except Exception:
                        parsed = None
                
                if parsed is None:
                    if pycert:
                        parsed = _parse_cert_fallback(pycert)
                    else:
                        parsed = {}

                supported_versions = _check_supported_tls_versions(domain)
                vulns = _generate_vulns(parsed, tls_version, supported_versions, negotiated_cipher, domain)
                
                readable_result = {
                    "domain": domain,
                    "issuer": parsed.get("issuer"),
                    "vulnerabilities": vulns
                }
                
                pdf_buffer = _generate_pdf(domain, parsed, tls_version, supported_versions, vulns, negotiated_cipher)
                pdf_base64 = base64.b64encode(pdf_buffer.getvalue()).decode("utf-8")
                
                # Save history
                save_scan_history(domain, "success", readable_result, pdf_base64, user=scan_schedule.user)
                
                filename = f"ssl_report_{domain}.pdf"
                attachments.append({'filename': filename, 'content': pdf_buffer.getvalue(), 'mimetype': 'application/pdf'})
                
                summary_lines.append(f"SSL Scan: Completed ({len(vulns)} issues)")
                
            except Exception as e:
                logger.error(f"SSL scan failed: {e}")
                summary_lines.append(f"SSL Scan: Failed ({str(e)})")


        full_summary = "<br>".join(summary_lines)
        
        # Send Report Email with attachments
        send_scan_report_email(scan_schedule.email, scan_schedule.target, full_summary, attachments)

    except Exception as e:
        logger.error(f"Global execution error for scan {scan_id}: {e}")
    finally:
        scan_schedule.is_running = False
        scan_schedule.save(update_fields=['is_running'])


def send_scan_report_email(to_email, target, summary, attachments=None):
    """Helper function to send email (called synchronously from execute_scan to keep attachments in memory)."""
    try:
        subject = f"Security Scan Report: {target}"
        html_content = f"""
        <h1>Scan Execution Report</h1>
        <p>Target: <strong>{target}</strong></p>
        <p>Date: {timezone.now().strftime('%Y-%m-%d %H:%M')}</p>
        <hr>
        <h3>Summary</h3>
        <p>{summary}</p>
        <p>Find detailed reports attached.</p>
        <p><a href="http://localhost:3000/">Log in to TrustGrid</a> to view full details.</p>
        """
        
        msg = EmailMultiAlternatives(subject, "Please view HTML version.", settings.DEFAULT_FROM_EMAIL, [to_email])
        msg.attach_alternative(html_content, "text/html")
        
        if attachments:
            for att in attachments:
                msg.attach(att['filename'], att['content'], att['mimetype'])
        
        msg.send()
        logger.info(f"Report email sent to {to_email}")
        
    except Exception as e:
        logger.error(f"Failed to send report email: {e}")
