from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response

from .models import DiagnosisHistory
from .models import ScanHistory
from .serializers import ScanHistorySerializer
from rest_framework import generics, permissions
import json
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from .models import PasswordEntry
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from django.db.models import Count
from django.db.models.functions import TruncDate, TruncWeek, TruncMonth, TruncQuarter
from django.utils import timezone
from datetime import timedelta

# Import Scanner Models
from webappscanner.models import WebAppScan
from networkscanner.models import NetworkScan
from apiscanner.models import APIScan
from domainscanner.models import DomainScan
from sslscanner.models import SSLScan

from .models import PasswordEntry
from .serializers import PasswordEntrySerializer

@api_view(['GET', 'POST'])
@permission_classes([IsAuthenticated])
def password_entries(request):
    if request.method == 'GET':
        entries = PasswordEntry.objects.filter(user=request.user)
        serializer = PasswordEntrySerializer(entries, many=True)
        return Response(serializer.data)
    
    if request.method == 'POST':
        serializer = PasswordEntrySerializer(data=request.data)
        if serializer.is_valid():
            serializer.save(user=request.user)
            return Response(serializer.data, status=201)
        return Response(serializer.errors, status=400)

@api_view(['PUT', 'DELETE'])
@permission_classes([IsAuthenticated])
def password_entry_detail(request, pk):
    try:
        entry = PasswordEntry.objects.get(pk=pk, user=request.user)
    except PasswordEntry.DoesNotExist:
        return Response({"error": "Entry not found"}, status=404)

    if request.method == 'PUT':
        serializer = PasswordEntrySerializer(entry, data=request.data, partial=True)
        if serializer.is_valid():
            serializer.save()
            return Response(serializer.data)
        return Response(serializer.errors, status=400)

    elif request.method == 'DELETE':
        entry.delete()
        return Response(status=204)


@api_view(['POST'])
@permission_classes([AllowAny])
def diagnose_disease(request):
    symptoms = request.data.get('symptoms', [])
    result = predict_disease(symptoms)

    # Save to DB
    DiagnosisHistory.objects.create(
        user=request.user if request.user.is_authenticated else None,
        symptoms=json.dumps(symptoms),
        result=json.dumps(result)
    )

    return Response(result)


# List all history for the logged-in user
class ScanHistoryListView(generics.ListAPIView):
    serializer_class = ScanHistorySerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_queryset(self):
        return ScanHistory.objects.filter(user=self.request.user).order_by('-created_at')

# Add a new scan history (used internally by each scan function)
class ScanHistoryCreateView(generics.CreateAPIView):
    serializer_class = ScanHistorySerializer
    permission_classes = [permissions.IsAuthenticated]

    def perform_create(self, serializer):
        serializer.save(user=self.request.user)


# --- Dashboard Views ---

class DashboardSummaryView(APIView):
    permission_classes = [permissions.IsAuthenticated]

    def _map_status(self, status):
        s = str(status).lower()
        if s in ['running', 'scanning', 'spider', 'active_scan', 'open_url']:
            return 'in_progress'
        if s in ['completed', 'finished', 'done']:
            return 'completed'
        if s in ['error', 'failed']:
            return 'failed'
        return 'pending'

    def get(self, request):
        user = request.user
        
        # 1. Total Scans per type
        webapp_count = WebAppScan.objects.filter(user=user).count()
        network_count = NetworkScan.objects.filter(user=user).count()
        api_count = APIScan.objects.filter(user=user).count()
        domain_count = DomainScan.objects.filter(user=user).count()
        ssl_count = SSLScan.objects.filter(user=user).count()
        
        total_scans = webapp_count + network_count + api_count + domain_count + ssl_count

        # 2. Recent Activity (Top 5 mixed)
        # We fetch top 5 from each, merge, sort, taking top 5 total.
        # Ideally, we would have a unified ScanHistory table, but here we aggregate manually.
        
        recent_items = []
        
        # WebApp
        for s in WebAppScan.objects.filter(user=user).order_by('-started_at')[:5]:
            recent_items.append({
                "id": f"webapp-{s.id}", "scanName": s.target_url, "target": s.target_url,
                "date": s.started_at, "status": self._map_status(s.status), "type": "webapp"
            })
        
        # Network
        for s in NetworkScan.objects.filter(user=user).order_by('-created_at')[:5]:
            recent_items.append({
                "id": f"network-{s.id}", "scanName": s.target_raw, "target": s.target_raw,
                "date": s.created_at, "status": self._map_status(s.status), "type": "network"
            })

        # API
        for s in APIScan.objects.filter(user=user).order_by('-created_at')[:5]:
            recent_items.append({
                "id": f"api-{s.id}", "scanName": s.name or s.target, "target": s.target,
                "date": s.created_at, "status": self._map_status(s.status), "type": "api"
            })

        # Domain
        for s in DomainScan.objects.filter(user=user).order_by('-created_at')[:5]:
            recent_items.append({
                "id": f"domain-{s.id}", "scanName": s.domain, "target": s.domain,
                "date": s.created_at, "status": self._map_status(s.status), "type": "domain"
            })
            
        # SSL
        for s in SSLScan.objects.filter(user=user).order_by('-scan_date')[:5]:
            recent_items.append({
                "id": f"ssl-{s.id}", "scanName": s.domain, "target": s.domain,
                "date": s.scan_date, "status": self._map_status(s.status), "type": "ssl"
            })

        # Sort desc by date
        recent_items.sort(key=lambda x: x['date'], reverse=True)
        recent_items = recent_items[:5]

        return Response({
            "totalScans": total_scans,
            "scansByType": {
                "webapp": webapp_count,
                "network": network_count,
                "api": api_count,
                "domain": domain_count,
                "ssl": ssl_count,
            },
            "recentActivity": recent_items
        })


class ScannerStatsView(APIView):
    permission_classes = [permissions.IsAuthenticated]

    def get(self, request, scan_type):
        user = request.user
        time_range = request.query_params.get('range', 'weekly') # daily, weekly, monthly
        
        model_map = {
            'webapp': (WebAppScan, 'started_at'),
            'network': (NetworkScan, 'created_at'),
            'api': (APIScan, 'created_at'),
            'domain': (DomainScan, 'created_at'),
            'ssl': (SSLScan, 'scan_date'),
        }
        
        if scan_type not in model_map:
            return Response({"error": "Invalid scan type"}, status=400)
            
        Model, date_field = model_map[scan_type]
        qs = Model.objects.filter(user=user)
        
        # Filter by date range
        now = timezone.now()
        start_date = now
        
        if time_range == 'daily':
            start_date = now - timedelta(days=30) # Extended to 30 days for better visibility
            trunc_func = TruncDate(date_field)
        elif time_range == 'weekly':
            start_date = now - timedelta(weeks=12) # Extended to 12 weeks
            trunc_func = TruncWeek(date_field)
        elif time_range == 'monthly':
            start_date = now - timedelta(days=365) # Last 12 months
            trunc_func = TruncMonth(date_field)
        else:
             # Default
            start_date = now - timedelta(weeks=12)
            trunc_func = TruncWeek(date_field)

        qs = qs.filter(**{f"{date_field}__gte": start_date})
        
        # Aggregate
        stats = (
            qs.annotate(date=trunc_func)
            .values('date')
            .annotate(count=Count('id'))
            .order_by('date')
        )
        
        # Format for frontend: [{date: 'YYYY-MM-DD', count: N}]
        results = []
        for entry in stats:
            if entry['date']:
                results.append({
                    "date": entry['date'].strftime('%Y-%m-%d'),
                    "count": entry['count']
                })
                
                
        return Response(results)


class ScannerHistoryView(APIView):
    permission_classes = [permissions.IsAuthenticated]

    def _map_status(self, status):
        s = str(status).lower()
        if s in ['running', 'scanning', 'spider', 'active_scan', 'open_url', 'started']:
            return 'in_progress'
        if s in ['completed', 'finished', 'done', 'success']:
            return 'completed'
        if s in ['error', 'failed']:
            return 'failed'
        if s in ['stopped']:
            return 'stopped'
        return 'pending'

    def get(self, request, scan_type):
        user = request.user
        limit = int(request.query_params.get('limit', 5))
        
        model_map = {
            'webapp': (WebAppScan, 'started_at', 'target_url'),
            'network': (NetworkScan, 'created_at', 'target_raw'),
            'api': (APIScan, 'created_at', 'target'),
            'domain': (DomainScan, 'created_at', 'domain'),
            'ssl': (SSLScan, 'scan_date', 'domain'),
        }
        
        if scan_type not in model_map:
            return Response({"error": "Invalid scan type"}, status=400)
            
        if scan_type not in model_map:
            return Response({"error": "Invalid scan type"}, status=400)
            
        Model, date_field, target_field = model_map[scan_type]
        
        # Base queryset
        qs = Model.objects.filter(user=user)

        # Exclude active/pending scans to ensure "history" is accurate and strictly past scans
        if scan_type == 'webapp':
            qs = qs.exclude(status__in=['pending', 'scanning'])
        elif scan_type == 'network':
            qs = qs.exclude(status__in=['pending', 'running'])
        elif scan_type == 'api':
            qs = qs.exclude(status__in=['pending', 'running', 'started'])
        elif scan_type == 'domain':
            qs = qs.exclude(status__in=['pending', 'running'])
        
        # Order and limit
        qs = qs.order_by(f'-{date_field}')[:limit]
        
        history = []
        for s in qs:
            # Handle variable field names safely
            target_val = getattr(s, target_field, "Unknown Target")
            if scan_type == 'api' and not target_val:
                 target_val = getattr(s, 'name', 'API Scan')

            date_val = getattr(s, date_field)
            
            history.append({
                "id": str(s.id),
                "scanName": target_val,
                "target": target_val,
                "date": date_val,
                "status": self._map_status(s.status),
                "date": date_val,
                "status": self._map_status(s.status),
                "type": scan_type
            })

            # Check for report availability
            # WebAppScanner has html_report_path
            if scan_type == 'webapp' and s.status == 'completed' and s.html_report_path:
                history[-1]["reportId"] = str(s.id)
            # SSLScan has pdf_report (base64)
            if scan_type == 'ssl' and (s.status == 'success' or s.status == 'completed') and s.pdf_report:
                history[-1]["reportId"] = str(s.id)
            # DomainScan generates PDF on fly, allow if completed
            if scan_type == 'domain' and s.status == 'completed':
                history[-1]["reportId"] = str(s.id)
            # NetworkScan generates PDF on fly, allow if completed or stopped
            if scan_type == 'network' and (s.status == 'completed' or s.status == 'stopped'):
                history[-1]["reportId"] = str(s.id)
            # APIScan uses 'finished' status
            if scan_type == 'api' and (s.status == 'finished' or s.status == 'completed'):
                history[-1]["reportId"] = str(s.id)
            
        return Response(history)
            
        return Response(history)


