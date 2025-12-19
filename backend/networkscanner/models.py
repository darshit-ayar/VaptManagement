from django.db import models
from django.conf import settings
from django.utils import timezone



class NetworkScan(models.Model):
    """Stores each scan session (CIDR/IP/domain) with status and progress."""
    STATUS_PENDING = "pending"
    STATUS_RUNNING = "running"
    STATUS_COMPLETED = "completed"
    STATUS_FAILED = "failed"

    STATUS_CHOICES = [
        (STATUS_PENDING, "Pending"),
        (STATUS_RUNNING, "Running"),
        (STATUS_COMPLETED, "Completed"),
        (STATUS_FAILED, "Failed"),
    ]

    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL)
    target_raw = models.CharField(max_length=512, help_text="Raw user input - domain, IP or CIDR")
    normalized_target = models.CharField(max_length=255, blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True)
    scan_started_at = models.DateTimeField(default=timezone.now)

    # status/progress fields (for polling)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default=STATUS_PENDING)
    progress = models.IntegerField(default=0)        # numerator (completed)
    progress_total = models.IntegerField(default=0)  # denominator (total tasks)
    progress_message = models.CharField(max_length=512, blank=True, default="")

    # summary fields
    total_hosts = models.IntegerField(default=0)
    total_open_ports = models.IntegerField(default=0)

    # full results (list of per-host dicts)
    hosts = models.JSONField(default=list, blank=True)  # list of per-host dicts with keys host, ip, ports, http, tls, whois
    summary = models.JSONField(default=dict, blank=True)  # high-level summary
    raw_nmap_text = models.TextField(blank=True, null=True)  # fallback raw output text

    error_message = models.TextField(blank=True, null=True)

    def __str__(self):
        return f"Scan {self.id} - {self.target_raw} @ {self.created_at.strftime('%Y-%m-%d %H:%M:%S')}"


class HostResult(models.Model):
    """Normalized per-host entry (one row per discovered host)."""
    network_scan = models.ForeignKey(NetworkScan, null=True, blank=True, on_delete=models.CASCADE, related_name="host_results")
    host = models.CharField(max_length=255)
    ip = models.GenericIPAddressField(null=True, blank=True)
    ports = models.JSONField(default=list, blank=True)  # list of {port,protocol,state,name,product}
    http = models.JSONField(default=dict, blank=True)
    tls = models.JSONField(default=dict, blank=True)
    whois = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.host} ({self.ip})"
