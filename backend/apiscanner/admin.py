# apiscanner/admin.py
from django.contrib import admin
from .models import APIScan

@admin.register(APIScan)
class APIScanAdmin(admin.ModelAdmin):
    def get_queryset(self, request):
        qs = super().get_queryset(request)
        if request.user.is_superuser:
            return qs
        return qs.filter(user=request.user)

    def save_model(self, request, obj, form, change):
        if not obj.pk:
            obj.user = request.user
        super().save_model(request, obj, form, change)


    list_display = ("id", "name", "target", "status", "created_at", "finished_at")
    readonly_fields = ("progress", "results", "created_at", "finished_at", "status", "error")
    search_fields = ("target", "name", "id")
    ordering = ("-created_at",)
