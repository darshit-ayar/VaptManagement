from rest_framework import serializers
from .models import WebAppScan, ScanAlert

class ScanAlertSerializer(serializers.ModelSerializer):
    class Meta:
        model = ScanAlert
        fields = "__all__"


class WebAppScanSerializer(serializers.ModelSerializer):
    alerts = ScanAlertSerializer(many=True, read_only=True)

    class Meta:
        model = WebAppScan
        fields = "__all__"
