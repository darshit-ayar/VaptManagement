from rest_framework import viewsets, status, views
from rest_framework.decorators import action # Moved to top
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated, AllowAny
from .models import ScheduledScan, EmailVerification
from .tasks import send_verification_email_task, execute_scan # Added execute_scan here
from django.utils import timezone
from datetime import timedelta
from rest_framework.serializers import ModelSerializer
from rest_framework import serializers 
import uuid

# --- Serializers ---
class ScheduledScanSerializer(ModelSerializer):
    class Meta:
        model = ScheduledScan
        fields = '__all__'
        read_only_fields = ['user', 'last_run', 'next_run', 'created_at']

# --- Views ---

class VerifyEmailView(views.APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        email = request.data.get('email')
        if not email:
            return Response({'error': 'Email is required'}, status=status.HTTP_400_BAD_REQUEST)
        
        # Create or update verification record
        verification, created = EmailVerification.objects.update_or_create(
            email=email,
            defaults={
                'token': uuid.uuid4(),
                'is_verified': False,
                'expires_at': timezone.now() + timedelta(hours=24)
            }
        )
        
        # Send email task
        send_verification_email_task.delay(email, str(verification.token))
        
        return Response({'message': 'Verification code sent to email.'})

class ConfirmEmailView(views.APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        email = request.data.get('email')
        token = request.data.get('token')
        
        if not email or not token:
            return Response({'error': 'Email and Token required'}, status=status.HTTP_400_BAD_REQUEST)
        
        try:
            record = EmailVerification.objects.get(email=email)
            if str(record.token) == str(token):
                if record.is_expired:
                    return Response({'error': 'Token expired'}, status=status.HTTP_400_BAD_REQUEST)
                
                record.is_verified = True
                record.save()
                return Response({'message': 'Email verified successfully', 'verified': True})
            else:
                return Response({'error': 'Invalid token'}, status=status.HTTP_400_BAD_REQUEST)
        except EmailVerification.DoesNotExist:
            return Response({'error': 'Verification record not found'}, status=status.HTTP_404_NOT_FOUND)

class ScheduledScanViewSet(viewsets.ModelViewSet):
    permission_classes = [IsAuthenticated]
    serializer_class = ScheduledScanSerializer

    def get_queryset(self):
        return ScheduledScan.objects.filter(user=self.request.user)

    def _calculate_initial_next_run(self, scheduled_time, tz_name):
        now = timezone.now()
        if not scheduled_time:
            return now
            
        try:
            from zoneinfo import ZoneInfo
            user_tz = ZoneInfo(tz_name)
        except Exception:
            # Fallback to UTC if zoneinfo fails or invalid tz_name
            from datetime import timezone as dt_timezone
            user_tz = dt_timezone.utc
        
        now_in_tz = now.astimezone(user_tz)
        from datetime import datetime
        target_dt_naive = datetime.combine(now_in_tz.date(), scheduled_time)
        # Handle timezone awareness for ZoneInfo (or fallback UTC)
        # ZoneInfo objects don't have localize(), use replace()
        target_dt = target_dt_naive.replace(tzinfo=user_tz)
        
        if target_dt < now_in_tz:
            from datetime import timedelta
            target_dt += timedelta(days=1)
            
        return target_dt

    def perform_create(self, serializer):
        email = serializer.validated_data.get('email')
        try:
            EmailVerification.objects.get(email=email, is_verified=True)
        except EmailVerification.DoesNotExist:
            raise serializers.ValidationError({"email": "Email not verified. Please verify email first."})

        scheduled_time = serializer.validated_data.get('scheduled_time')
        tz_name = serializer.validated_data.get('timezone', 'UTC')
        next_run = self._calculate_initial_next_run(scheduled_time, tz_name)
        print(f"DEBUG: Creating schedule. Time: {scheduled_time}, TZ: {tz_name}. Next Run: {next_run}")
        serializer.save(user=self.request.user, next_run=next_run)

    def perform_update(self, serializer):
        # Update next_run if time/tz changed
        scheduled_time = serializer.validated_data.get('scheduled_time')
        tz_name = serializer.validated_data.get('timezone', 'UTC')
        
        # If fields are not present in validated_data (partial update), use existing instance values
        # logic: if incoming data has time/tz, recalc.
        instance = serializer.instance
        
        # Check if relevant fields are changing
        new_time = scheduled_time if 'scheduled_time' in serializer.validated_data else instance.scheduled_time
        new_tz = tz_name if 'timezone' in serializer.validated_data else instance.timezone
        
        # We always recalc next_run to be safe if these change, or even if they don't (resets manual run drift if any)
        # But only if we have a time.
        if new_time:
             next_run = self._calculate_initial_next_run(new_time, new_tz)
             print(f"DEBUG: Updating schedule. Time: {new_time}, TZ: {new_tz}. Next Run: {next_run}")
             serializer.save(next_run=next_run)
        else:
             serializer.save()

    @action(detail=True, methods=['post'])
    def run_now(self, request, pk=None):
        """Manually trigger a scan for testing."""
        scan = self.get_object()
        # In eager mode, this runs synchronously.
        execute_scan.delay(scan.id)
        return Response({'status': 'Scan started (check email/terminal)'})
