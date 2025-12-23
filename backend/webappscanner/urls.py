from django.urls import path
from .views import (
    StartScanView,
    ScanStatusView,
    ScanHistoryView,
    DownloadPDFView,
    StopScanView,
)

urlpatterns = [
    path("scan/", StartScanView.as_view(), name="start-scan"),
    path("status/<int:scan_id>/", ScanStatusView.as_view(), name="scan-status"),
    path("history/", ScanHistoryView.as_view(), name="scan-history"),
    path("stop/<int:scan_id>/", StopScanView.as_view(), name="stop-scan"),
    path("download-pdf/<int:pk>/", DownloadPDFView.as_view(), name="download-pdf"),
]
