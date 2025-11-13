from django.contrib import admin
from .models import SSLScan

@admin.register(SSLScan)
class SSLScanAdmin(admin.ModelAdmin):
    list_display = ("id", "domain", "status", "tls_version", "expiry_date", "scan_date")
    search_fields = ("domain", "issuer", "tls_version")
    list_filter = ("status", "tls_version", "scan_date")
    readonly_fields = ("scan_date", "result_json", "pdf_report")
