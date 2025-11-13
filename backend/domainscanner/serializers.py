from rest_framework import serializers
from .models import DomainScan


class DomainScanSerializer(serializers.ModelSerializer):
    class Meta:
        model = DomainScan
        fields = "__all__"
        read_only_fields = ("id", "created_at", "updated_at", "scan_started_at", "user")
