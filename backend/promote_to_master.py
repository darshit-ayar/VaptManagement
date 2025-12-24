import os
import django
import sys
import argparse

# Robust path setup for both Docker and Local execution
current_dir = os.path.dirname(os.path.abspath(__file__))
# Add current directory (backend/) to sys.path so we can import 'vaptmanagement'
sys.path.append(current_dir)

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'vaptmanagement.settings')
django.setup()

from django.contrib.auth.models import User
from accounts.models import UserProfile

def promote_to_master(username):
    try:
        user = User.objects.get(username=username)
        # Ensure profile exists
        profile, created = UserProfile.objects.get_or_create(user=user)
        profile.is_master_admin = True
        profile.save()
        print(f"SUCCESS: User '{username}' successfully promoted to Master Admin.")
    except User.DoesNotExist:
        print(f"ERROR: User '{username}' not found.")
    except Exception as e:
        print(f"ERROR: {e}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python promote_to_master.py <username>")
    else:
        promote_to_master(sys.argv[1])
