from django.urls import path, include
from rest_framework.routers import DefaultRouter
from .views import RegisterView, get_user, SessionHistoryViewSet, LogoutView, CustomTokenObtainPairView, CreateUserView, UserManagementViewSet
from rest_framework_simplejwt.views import (
    TokenRefreshView,
)

router = DefaultRouter()
router.register(r'session-history', SessionHistoryViewSet, basename='session-history')
router.register(r'users', UserManagementViewSet, basename='admin-users')

urlpatterns = [
    path('register/', RegisterView.as_view(), name='register'),
    path('login/', CustomTokenObtainPairView.as_view(), name='login'),
    path('create-user/', CreateUserView.as_view(), name='create-user'),
    path('logout/', LogoutView.as_view(), name='logout'),
    path('token/refresh/', TokenRefreshView.as_view(), name='token_refresh'),
    path('user/', get_user, name='user'),
    path('', include(router.urls)),
]
