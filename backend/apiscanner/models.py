# apiscanner/models.py
from django.db import models
from django.conf import settings
from django.utils import timezone


class APIScan(models.Model):
    """
    Stores a single API scan.
    - results: list of alert dicts (JSON)
    - progress: list of dicts like {"stage":"spider","status":"42%","ts":<unix>}
    """
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name="api_scans")
    target = models.URLField()
    name = models.CharField(max_length=255, blank=True, default="")
    status = models.CharField(max_length=50, default="pending")  # pending, running, finished, error
    results = models.JSONField(default=list, blank=True)
    progress = models.JSONField(default=list, blank=True)
    error = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    def __str__(self):
        return self.name or f"Scan {self.pk} - {self.target}"

    def update_progress(self, stage: str, status: str):
        # keep only latest entry per stage
        prog = [p for p in self.progress if p.get("stage") != stage]
        prog.append({"stage": stage, "status": status, "ts": timezone.now().timestamp()})
        self.progress = prog
        self.save(update_fields=["progress"])
