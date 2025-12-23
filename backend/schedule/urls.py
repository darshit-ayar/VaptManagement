from django.urls import path, include
from rest_framework.routers import DefaultRouter
from .views import ScheduledScanViewSet, VerifyEmailView, ConfirmEmailView

router = DefaultRouter()
router.register(r'scans', ScheduledScanViewSet, basename='scheduled-scans')

urlpatterns = [
    path('', include(router.urls)),
    path('verify-email/', VerifyEmailView.as_view(), name='verify-email'),
    path('confirm-email/', ConfirmEmailView.as_view(), name='confirm-email'),
]
