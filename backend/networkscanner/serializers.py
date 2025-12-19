from rest_framework import serializers
from .models import NetworkScan, HostResult


class HostResultSerializer(serializers.ModelSerializer):
    class Meta:
        model = HostResult
        fields = "__all__"


class NetworkScanSerializer(serializers.ModelSerializer):
    host_results = HostResultSerializer(many=True, read_only=True)

    class Meta:
        model = NetworkScan
        fields = "__all__"
