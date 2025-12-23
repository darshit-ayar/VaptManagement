# backend/networkscanner/urls.py
from django.urls import path
from . import views

urlpatterns = [
    path("scan/", views.scan_endpoint, name="scan-endpoint"),
    path("scan-status/<int:scan_id>/", views.scan_status, name="scan-status"),
    path("scan-result/<int:scan_id>/", views.get_scan_result, name="scan-result"),
    path("history/", views.history_endpoint, name="scan-history"),
    path("past/", views.past_endpoint, name="past-scans"),
    path("download-json/<int:scan_id>/", views.download_scan_json, name="download-scan-json"),
    path("download-pdf/<int:scan_id>/", views.download_scan_pdf, name="download-scan-pdf"),
    path("stop/<int:scan_id>/", views.stop_scan, name="stop-scan"),
    path("clear-history/", views.clear_history, name="clear-scan-history"),
]
