from django.contrib import admin
from .models import WebAppScan, ScanAlert

@admin.register(WebAppScan)
class WebAppScanAdmin(admin.ModelAdmin):
    list_display = ("id", "target_url", "status", "progress", "started_at", "finished_at")
    readonly_fields = ("started_at", "finished_at", "result_json", "html_report_path", "error_message")
    search_fields = ("target_url", "status")

@admin.register(ScanAlert)
class ScanAlertAdmin(admin.ModelAdmin):
    list_display = ("id", "scan", "alert", "risk", "url", "param", "created_at")
    search_fields = ("alert", "url", "param")
