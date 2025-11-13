from django.db import models
from django.utils import timezone


class WebAppScanResult(models.Model):
    """
    Each row represents a single alert detected by a web app scan.
    Multiple rows share the same scan_id.
    """
    scan_id = models.CharField(max_length=200, db_index=True)
    target = models.URLField()
    alert = models.CharField(max_length=255, null=True, blank=True)
    risk = models.CharField(max_length=100, null=True, blank=True)
    confidence = models.CharField(max_length=100, null=True, blank=True)
    url = models.TextField(null=True, blank=True)
    param = models.CharField(max_length=255, null=True, blank=True)
    cweid = models.CharField(max_length=100, null=True, blank=True)
    wascid = models.CharField(max_length=100, null=True, blank=True)
    description = models.TextField(null=True, blank=True)
    solution = models.TextField(null=True, blank=True)
    reference = models.TextField(null=True, blank=True)
    evidence = models.TextField(null=True, blank=True)
    suggestion = models.TextField(null=True, blank=True)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        indexes = [
            models.Index(fields=["scan_id"]),
            models.Index(fields=["-created_at"]),
        ]
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.target} ({self.scan_id}) - {self.alert or 'No Alert'}"
