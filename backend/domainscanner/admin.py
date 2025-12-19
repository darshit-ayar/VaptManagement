from django.contrib import admin
from .models import DomainScan


@admin.register(DomainScan)
class DomainScanAdmin(admin.ModelAdmin):
    def get_queryset(self, request):
        qs = super().get_queryset(request)
        if request.user.is_superuser:
            return qs
        return qs.filter(user=request.user)


    list_display = ("id", "domain", "ip", "status_code", "status", "created_at")
    search_fields = ("domain", "ip", "results")
    list_filter = ("status", "created_at")
    readonly_fields = ("created_at", "updated_at", "scan_started_at", "results", "headers", "error_message")
    fieldsets = (
        (None, {
            "fields": ("user", "domain", "scheme", "base_url", "ip", "status_code", "status")
        }),
        ("Details", {
            "fields": ("headers", "results", "error_message")
        }),
        ("Timestamps", {
            "fields": ("scan_started_at", "created_at", "updated_at")
        }),
    )
