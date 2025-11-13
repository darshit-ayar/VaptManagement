from django.contrib import admin
from .models import DomainScan, HostResult


class HostResultInline(admin.TabularInline):
    model = HostResult
    extra = 0
    readonly_fields = ("host", "ip", "ports", "http", "tls", "whois", "created_at")
    fields = ("host", "ip", "ports", "http", "tls", "whois", "created_at")
    can_delete = False


@admin.register(DomainScan)
class DomainScanAdmin(admin.ModelAdmin):
    list_display = (
        "id",
        "target_raw",
        "status",
        "progress",
        "total_hosts",
        "total_open_ports",
        "created_at",
    )
    search_fields = ("target_raw",)
    list_filter = ("status", "created_at")
    readonly_fields = ("created_at", "scan_started_at", "hosts", "summary", "raw_nmap_text", "progress", "progress_total", "progress_message")
    inlines = [HostResultInline]


@admin.register(HostResult)
class HostResultAdmin(admin.ModelAdmin):
    list_display = ("id", "host", "ip", "domain_scan", "created_at")
    search_fields = ("host", "ip")
    list_filter = ("created_at",)
    readonly_fields = ("created_at",)
