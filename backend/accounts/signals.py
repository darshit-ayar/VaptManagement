from django.contrib.auth.signals import user_logged_in, user_logged_out
from django.dispatch import receiver
from django.utils import timezone
from django.contrib.auth.models import User
from .models import UserSessionLog, UserProfile

@receiver(user_logged_in)
def log_user_login(sender, request, user, **kwargs):
    # Close any other active sessions for this user (cleanup stuck sessions)
    active_sessions = UserSessionLog.objects.filter(user=user, logout_time__isnull=True)
    now = timezone.now()
    for session in active_sessions:
        session.logout_time = now
        session.duration = session.logout_time - session.login_time
        session.save()

    UserSessionLog.objects.create(user=user)

@receiver(user_logged_out)
def log_user_logout(sender, request, user, **kwargs):
    try:
        # Find the most recent active session for this user
        session = UserSessionLog.objects.filter(
            user=user, 
            logout_time__isnull=True
        ).latest('login_time')
        
        session.logout_time = timezone.now()
        session.duration = session.logout_time - session.login_time
        session.save()
    except UserSessionLog.DoesNotExist:
        pass

from django.db.models.signals import post_save

@receiver(post_save, sender=User)
def create_user_profile(sender, instance, created, **kwargs):
    if created:
        UserProfile.objects.get_or_create(user=instance)

@receiver(post_save, sender=User)
def save_user_profile(sender, instance, **kwargs):
    if hasattr(instance, 'userprofile'):
        instance.userprofile.save()
