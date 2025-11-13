# apiscanner/serializers.py
from rest_framework import serializers
from .models import APIScan

class APIScanSerializer(serializers.ModelSerializer):
    class Meta:
        model = APIScan
        fields = "__all__"
        read_only_fields = ("status", "results", "progress", "error", "created_at", "finished_at")
