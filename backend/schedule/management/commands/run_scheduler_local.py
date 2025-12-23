from django.core.management.base import BaseCommand
import time
import schedule
from schedule.tasks import check_due_scans
from django.utils import timezone

class Command(BaseCommand):
    help = 'Runs a simple local scheduler for development (replaces celery beat)'

    def handle(self, *args, **options):
        self.stdout.write(self.style.SUCCESS('Starting local scheduler... (Press Ctrl+C to stop)'))
        self.stdout.write(self.style.WARNING('Ensure CELERY_TASK_ALWAYS_EAGER = True in settings.py'))
        
        # Run immediately on start
        self.run_checks()
        
        # Then loop
        while True:
            # Sleep until next minute check
            # Simple 60s sleep
            time.sleep(60)
            self.run_checks()

    def run_checks(self):
        self.stdout.write(f"[{timezone.now().strftime('%H:%M:%S')}] Checking for due scans...")
        try:
            # Directly call the task function. 
            # Note: tasks.py imports might need to be "delay" if it was a real task, 
            # but since we import the function `check_due_scans`, we can call it directly?
            # `check_due_scans` is decorated with @shared_task. 
            # Calling it directly `check_due_scans()` usually bypasses Celery machinery if EAGER is on?
            # Actually, `check_due_scans()` on a @shared_task returns the result directly in EAGER mode?
            # Or we should call `check_due_scans.delay()`?
            # If EAGER is True, delay() runs it. 
            # BUT `check_due_scans` logic calls `execute_scan.delay()`.
            # So calling `check_due_scans()` directly works too as a python function, 
            # and inside it, `execute_scan.delay()` will be eager.
            
            # However, simpler to just run the function logic. 
            # The @shared_task decorator wraps it. Calling it normally `check_due_scans()` executes the function body.
            check_due_scans()
            
        except Exception as e:
            self.stdout.write(self.style.ERROR(f"Error in scheduler: {e}"))
