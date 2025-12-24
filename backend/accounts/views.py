from rest_framework.response import Response
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from django.contrib.auth import authenticate
from .serializers import RegisterSerializer, UserSerializer, UserSessionLogSerializer
from .utils import get_tokens_for_user 
from rest_framework_simplejwt.views import TokenObtainPairView
from rest_framework.decorators import api_view, permission_classes
from django.contrib.auth.models import User
from rest_framework import generics, permissions, viewsets, status
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework.decorators import action
from django.contrib.auth.signals import user_logged_in, user_logged_out
from .models import UserSessionLog
from .serializers import RegisterSerializer, UserSerializer, UserSessionLogSerializer, CustomTokenObtainPairSerializer


class CustomTokenObtainPairView(TokenObtainPairView):
    serializer_class = CustomTokenObtainPairSerializer

class RegisterView(generics.CreateAPIView):
    queryset = User.objects.all()
    serializer_class = RegisterSerializer

class CreateUserView(generics.CreateAPIView):
    queryset = User.objects.all()
    serializer_class = RegisterSerializer
    permission_classes = [permissions.IsAuthenticated, permissions.IsAdminUser]

class UserViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = User.objects.all()
    serializer_class = UserSerializer
    permission_classes = [permissions.IsAuthenticated]

    @action(detail=False, methods=['get'])
    def me(self, request):
        serializer = self.get_serializer(request.user)
        return Response(serializer.data)

class UserManagementViewSet(viewsets.ModelViewSet):
    """
    Admin-only viewset to manage users: list, create, update, delete.
    Also provides session history for specific users.
    """
    permission_classes = [permissions.IsAdminUser]

    def get_serializer_class(self):
        if self.action == 'create':
            return RegisterSerializer
        return UserSerializer

    def perform_create(self, serializer):
        user = serializer.save()
        
        # Handle Superuser creation (Only Master Admin can do this)
        from rest_framework.exceptions import PermissionDenied

        # Handle Superuser creation (Only Master Admin can do this)
        # Check if is_superuser was requested
        is_superuser_req = self.request.data.get('is_superuser')
        # Handle boolean or string 'true'
        if is_superuser_req and str(is_superuser_req).lower() == 'true':
            # Check permissions
            is_master = False
            if hasattr(self.request.user, 'userprofile') and self.request.user.userprofile.is_master_admin:
                is_master = True
            
            if is_master:
                user.is_superuser = True
                user.is_staff = True
                user.save()
            else:
                # STRICT VALIDATION: If not Master Admin, trying to create superuser is FORBIDDEN
                # Delete the partially created user to avoid orphaned records or invalid state
                user.delete() 
                raise PermissionDenied("Permission Denied: Only Master Admins can create superusers.")
        
        # Explicitly set created_by
        # Ensure profile exists (signal should create it, but good to be safe)
        if hasattr(user, 'userprofile'):
            user.userprofile.created_by = self.request.user
            user.userprofile.save()

    def get_queryset(self):
        # Strict visibility logic with Master Admin Exception:
        
        # 0. If Master Admin -> See ALL (User.objects.all())
        # 1. See Self
        # 2. See Users created by Self
        
        if hasattr(self.request.user, 'userprofile') and self.request.user.userprofile.is_master_admin:
            return User.objects.all()

        from django.db.models import Q
        return User.objects.filter(
            Q(pk=self.request.user.pk) | 
            Q(userprofile__created_by=self.request.user)
        ).distinct()

    @action(detail=True, methods=['get'])
    def history(self, request, pk=None):
        user = self.get_object()
        # Fetch session logs for this user
        logs = UserSessionLog.objects.filter(user=user).order_by('-login_time')
        # We can reuse UserSessionLogSerializer
        serializer = UserSessionLogSerializer(logs, many=True)
        return Response(serializer.data)

class SessionHistoryViewSet(viewsets.ReadOnlyModelViewSet):
    serializer_class = UserSessionLogSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_queryset(self):
        return UserSessionLog.objects.filter(user=self.request.user).order_by('-login_time')

    def list(self, request, *args, **kwargs):
        queryset = self.get_queryset()[:5]
        serializer = self.get_serializer(queryset, many=True)
        return Response(serializer.data)

class LogoutView(APIView):
    permission_classes = [permissions.IsAuthenticated]

    def post(self, request):
        # Trigger the Django logout signal manually to record the time
        user_logged_out.send(sender=request.user.__class__, request=request, user=request.user)
        return Response({"status": "logged out"}, status=status.HTTP_200_OK)

@api_view(['GET'])
@permission_classes([permissions.IsAuthenticated])
def get_user(request):
    serializer = UserSerializer(request.user)
    return Response(serializer.data)

from django.views.decorators.csrf import csrf_exempt
from rest_framework import status

@api_view(['POST'])
@csrf_exempt
def register_user(request):
    serializer = RegisterSerializer(data=request.data)
    if serializer.is_valid():
        serializer.save()
        return Response(serializer.data, status=status.HTTP_201_CREATED)
    else:
        print(serializer.errors)  # 🔥 This will show the exact error in console
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


@api_view(['POST'])
def login_user(request):
    username = request.data.get("username")
    password = request.data.get("password")

    user = authenticate(username=username, password=password)
    if user:
        tokens = get_tokens_for_user(user)
        return Response({
            "user": UserSerializer(user).data,
            "tokens": tokens,
            "message": "Login successful!"
        })
    return Response({"error": "Invalid credentials"}, status=400)

@api_view(['GET'])
@permission_classes([IsAuthenticated])
def profile_user(request):
    return Response(UserSerializer(request.user).data)
