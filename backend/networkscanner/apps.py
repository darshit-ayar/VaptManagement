from django.apps import AppConfig
import sys

class NetworkscannerConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "networkscanner"

    def ready(self):
        # Avoid running this during migrations or unrelated commands
        if "runserver" not in sys.argv:
            return

        from .models import NetworkScan
        
        try:
            # Mark any 'running' scans as failed because the server restarted
            stuck_scans = NetworkScan.objects.filter(status=NetworkScan.STATUS_RUNNING)
            count = stuck_scans.count()
            if count > 0:
                print(f"NetworkScanner: Found {count} stuck scans from previous session. Marking as failed.")
                stuck_scans.update(
                    status=NetworkScan.STATUS_FAILED, 
                    error_message="Scan interrupted by server restart", 
                    progress_message="Failed (Interrupted)"
                )
        except Exception as e:
            print(f"NetworkScanner cleanup error: {e}")
