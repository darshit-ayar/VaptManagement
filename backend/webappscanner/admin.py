from django.contrib import admin
from .models import WebAppScan, ScanAlert

@admin.register(WebAppScan)
class WebAppScanAdmin(admin.ModelAdmin):
    def get_queryset(self, request):
        qs = super().get_queryset(request)
        if request.user.is_superuser:
            return qs
        return qs.filter(user=request.user)

    def save_model(self, request, obj, form, change):
        if not obj.pk:
            obj.user = request.user
        super().save_model(request, obj, form, change)


    list_display = ("id", "target_url", "status", "progress", "started_at", "finished_at")
    readonly_fields = ("started_at", "finished_at", "result_json", "html_report_path", "error_message")
    search_fields = ("target_url", "status")

@admin.register(ScanAlert)
class ScanAlertAdmin(admin.ModelAdmin):
    list_display = ("id", "scan", "alert", "risk", "url", "param", "created_at")
    search_fields = ("alert", "url", "param")
