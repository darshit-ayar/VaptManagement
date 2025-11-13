from rest_framework import serializers
from .models import DomainScan, HostResult


class HostResultSerializer(serializers.ModelSerializer):
    class Meta:
        model = HostResult
        fields = "__all__"


class DomainScanSerializer(serializers.ModelSerializer):
    host_results = HostResultSerializer(many=True, read_only=True)

    class Meta:
        model = DomainScan
        fields = "__all__"
