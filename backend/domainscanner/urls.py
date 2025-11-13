from django.urls import path
from . import views

app_name = "domainscanner"

urlpatterns = [
    path("scan/", views.scan_domain, name="scan_domain"),
    path("past/", views.past_scans, name="past_scans"),
    path("<int:scan_id>/", views.get_scan, name="get_scan"),
    path("<int:scan_id>/download_json/", views.download_scan_json, name="download_scan_json"),
    path("<int:scan_id>/download_pdf/", views.download_scan_pdf, name="download_scan_pdf"),
]
