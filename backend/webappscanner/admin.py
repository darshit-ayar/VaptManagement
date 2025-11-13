from django.contrib import admin
from .models import WebAppScanResult


@admin.register(WebAppScanResult)
class WebAppScanResultAdmin(admin.ModelAdmin):
    list_display = ("scan_id", "target", "alert", "risk", "confidence", "created_at")
    list_filter = ("risk", "confidence", "created_at")
    search_fields = ("scan_id", "target", "alert", "cweid", "wascid")
    ordering = ("-created_at",)
