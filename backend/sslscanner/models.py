from django.db import models
from django.conf import settings

class SSLScan(models.Model):
    """Stores details of an SSL/TLS scan for a given domain."""
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name='ssl_scans'
    )
    domain = models.CharField(max_length=255)
    scan_date = models.DateTimeField(auto_now_add=True)
    status = models.CharField(max_length=50)
    expiry_date = models.CharField(max_length=100, null=True, blank=True)
    issuer = models.CharField(max_length=255, null=True, blank=True)
    tls_version = models.CharField(max_length=100, null=True, blank=True)
    pdf_report = models.TextField(null=True, blank=True)
    result_json = models.JSONField(null=True, blank=True)

    def __str__(self):
        return f"{self.domain} ({self.scan_date.strftime('%Y-%m-%d %H:%M:%S')})"
