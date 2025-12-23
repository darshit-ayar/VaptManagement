from django.db import models
from django.conf import settings

class WebAppScan(models.Model):
    STATUS_CHOICES = (
        ("pending", "Pending"),
        ("scanning", "Scanning"),
        ("completed", "Completed"),
        ("stopped", "Stopped by User"),
        ("error", "Error"),
    )


    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="webapp_scans")
    target_url = models.CharField(max_length=500)
    started_at = models.DateTimeField(auto_now_add=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    progress = models.IntegerField(default=0)  # 0..100
    status = models.CharField(max_length=50, choices=STATUS_CHOICES, default="pending")
    result_json = models.JSONField(null=True, blank=True)
    html_report_path = models.CharField(max_length=500, null=True, blank=True)
    error_message = models.TextField(null=True, blank=True)

    def __str__(self):
        return f"{self.id} - {self.target_url}"


class ScanAlert(models.Model):
    """
    Stores individual alerts returned by ZAP for a scan.
    """
    scan = models.ForeignKey(WebAppScan, related_name="alerts", on_delete=models.CASCADE)
    alert_id = models.CharField(max_length=200, null=True, blank=True)
    alert = models.CharField(max_length=500)
    risk = models.CharField(max_length=50, null=True, blank=True)
    url = models.CharField(max_length=1000, null=True, blank=True)
    param = models.CharField(max_length=500, null=True, blank=True)
    evidence = models.TextField(null=True, blank=True)
    other = models.JSONField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.scan_id} - {self.alert} ({self.risk})"
