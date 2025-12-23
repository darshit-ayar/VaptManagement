from django.db import models
from django.contrib.auth.models import User
import uuid
from django.utils import timezone
from datetime import timedelta

class EmailVerification(models.Model):
    email = models.EmailField(unique=True)
    token = models.UUIDField(default=uuid.uuid4, editable=False)
    is_verified = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()

    def save(self, *args, **kwargs):
        if not self.expires_at:
            self.expires_at = timezone.now() + timedelta(hours=24)
        super().save(*args, **kwargs)
    
    @property
    def is_expired(self):
        return timezone.now() > self.expires_at

class ScheduledScan(models.Model):
    FREQUENCY_CHOICES = [
        ('daily', 'Daily'),
        ('weekly', 'Weekly'),
        ('monthly', 'Monthly'),
    ]

    user = models.ForeignKey(User, on_delete=models.CASCADE)
    target = models.CharField(max_length=500) # URL or IP
    email = models.EmailField() # specific email for this schedule? or use verified email?
    # Request says: "Only activate scheduling after email is verified". 
    # We can link to EmailVerification or just trust the Verified email state.
    # Let's simple store the email and validate it on create.
    
    frequency = models.CharField(max_length=20, choices=FREQUENCY_CHOICES, default='weekly')
    scheduled_time = models.TimeField(null=True, blank=True)
    timezone = models.CharField(max_length=50, default='UTC') # 'UTC' or 'Asia/Kolkata'
    
    # Scan Types
    scan_type_full = models.BooleanField(default=False)
    scan_type_webapp = models.BooleanField(default=False)
    scan_type_domain = models.BooleanField(default=False)
    scan_type_network = models.BooleanField(default=False)
    scan_type_api = models.BooleanField(default=False)
    scan_type_ssl = models.BooleanField(default=False)

    # Network Scan Specifics
    network_target = models.CharField(max_length=500, blank=True, null=True)
    network_ports = models.CharField(max_length=100, blank=True, null=True, default="1-1024")
    
    is_active = models.BooleanField(default=True)
    is_running = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    last_run = models.DateTimeField(null=True, blank=True)
    next_run = models.DateTimeField(null=True, blank=True)
    
    # Link to Celery Periodic Task (Optional, or we can just query due tasks)
    # Using Django Celery Beat's PeriodicTask model is complex to manage dynamically.
    # Simpler approach: A single periodic task "check_due_scans" running every minute/hour
    # that queries ScheduledScan models and spawns jobs.
    
    def __str__(self):
        return f"{self.user.username} - {self.target} ({self.frequency})"
