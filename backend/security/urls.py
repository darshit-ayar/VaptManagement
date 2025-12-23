from django.urls import path
from .views import diagnose_disease
from .views import ScanHistoryListView, ScanHistoryCreateView
from .views import password_entries, password_entry_detail
from .views import DashboardSummaryView, ScannerStatsView, ScannerHistoryView

urlpatterns = [
    path("diagnose/", diagnose_disease, name="diagnose-disease"),
    path('history/', ScanHistoryListView.as_view(), name='scan-history'),
    path('history/create/', ScanHistoryCreateView.as_view(), name='scan-history-create'),
    path('passwords/', password_entries, name='password-list-create'),
    path('passwords/<int:pk>/', password_entry_detail, name='password-edit-delete'),
    
    # Dashboard API
    path('dashboard/summary/', DashboardSummaryView.as_view(), name='dashboard-summary'),
    path('dashboard/stats/<str:scan_type>/', ScannerStatsView.as_view(), name='dashboard-stats'),
    path('dashboard/history/<str:scan_type>/', ScannerHistoryView.as_view(), name='dashboard-history'),
]
