# apiscanner/apps.py
from django.apps import AppConfig

class ApiscannerConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "apiscanner"
    verbose_name = "API Scanner"
