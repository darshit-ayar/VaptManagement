from django.urls import path
from .views import (
    StartScanView,
    ScanStatusView,
    ScanHistoryView,
    DownloadPDFView,
)

urlpatterns = [
    path("scan/", StartScanView.as_view(), name="start-scan"),
    path("status/<int:scan_id>/", ScanStatusView.as_view(), name="scan-status"),
    path("history/", ScanHistoryView.as_view(), name="scan-history"),
    path("download-pdf/<int:pk>/", DownloadPDFView.as_view(), name="download-pdf"),
]
