# apiscanner/admin.py
from django.contrib import admin
from .models import APIScan

@admin.register(APIScan)
class APIScanAdmin(admin.ModelAdmin):
    list_display = ("id", "name", "target", "status", "created_at", "finished_at")
    readonly_fields = ("progress", "results", "created_at", "finished_at", "status", "error")
    search_fields = ("target", "name", "id")
    ordering = ("-created_at",)
