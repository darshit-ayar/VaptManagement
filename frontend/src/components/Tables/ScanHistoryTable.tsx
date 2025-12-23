import React, { useState, useEffect } from 'react';
import { api, ScanType, ScanHistoryItem } from '@/services/api';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Download, ExternalLink, RefreshCw } from 'lucide-react';
import { toast } from '@/hooks/use-toast';

const STATUS_STYLES: Record<ScanHistoryItem['status'], { bg: string; text: string }> = {
  completed: { bg: 'bg-success/20', text: 'text-success' },
  in_progress: { bg: 'bg-primary/20', text: 'text-primary' },
  failed: { bg: 'bg-destructive/20', text: 'text-destructive' },
  pending: { bg: 'bg-warning/20', text: 'text-warning' },
  stopped: { bg: 'bg-muted/20', text: 'text-muted-foreground' },
};

const TYPE_LABELS: Record<ScanType, string> = {
  webapp: 'WebApp Scanner',
  network: 'Network Scanner',
  api: 'API Scanner',
  domain: 'Domain Scanner',
  ssl: 'SSL/TLS Scanner',
};

interface ScanHistoryTableProps {
  type: ScanType;
}

export const ScanHistoryTable: React.FC<ScanHistoryTableProps> = ({ type }) => {
  const [history, setHistory] = useState<ScanHistoryItem[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [isDownloading, setIsDownloading] = useState<string | null>(null);

  const fetchHistory = async () => {
    setIsLoading(true);
    try {
      const data = await api.getScanHistory(type);
      // Filter out in_progress and pending scans, show only completed, failed, or stopped
      const filteredData = data.filter(scan =>
        ['completed', 'failed', 'stopped'].includes(scan.status)
      );
      setHistory(filteredData);
    } catch (error) {
      console.error('Failed to fetch scan history:', error);
      toast({
        title: 'Error',
        description: 'Failed to fetch scan history',
        variant: 'destructive',
      });
    }
    setIsLoading(false);
  };

  useEffect(() => {
    fetchHistory();
  }, [type]);

  const handleDownload = async (scanId: string, scanName: string) => {
    setIsDownloading(scanId);
    try {
      const blob = await api.downloadReport(scanId, type);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${scanName}-report.pdf`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);

      toast({
        title: 'Download Started',
        description: `Report for ${scanName} is downloading`,
      });
    } catch (error) {
      toast({
        title: 'Download Failed',
        description: 'Could not download the report',
        variant: 'destructive',
      });
    }
    setIsDownloading(null);
  };

  const formatDate = (dateStr: string) => {
    const date = new Date(dateStr);
    return date.toLocaleDateString('en-US', {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  };

  const truncateTarget = (target: string, maxLength: number = 30) => {
    if (target.length <= maxLength) return target;
    return target.substring(0, maxLength) + '...';
  };

  return (
    <div className="bg-card border border-border rounded-xl overflow-hidden card-hover h-full">
      <div className="px-4 py-3 border-b border-border flex items-center justify-between">
        <h4 className="text-sm font-medium text-foreground">{TYPE_LABELS[type]} History</h4>
        <Button
          variant="ghost"
          size="icon"
          onClick={fetchHistory}
          disabled={isLoading}
          className="h-7 w-7"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} />
        </Button>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full">
          <thead>
            <tr className="border-b border-border bg-secondary/50">
              <th className="px-4 py-2 text-left text-xs font-medium text-muted-foreground uppercase tracking-wider">Scan Name</th>
              <th className="px-4 py-2 text-left text-xs font-medium text-muted-foreground uppercase tracking-wider">Target</th>
              <th className="px-4 py-2 text-left text-xs font-medium text-muted-foreground uppercase tracking-wider">Date</th>
              <th className="px-4 py-2 text-left text-xs font-medium text-muted-foreground uppercase tracking-wider">Status</th>
              <th className="px-4 py-2 text-right text-xs font-medium text-muted-foreground uppercase tracking-wider">Report</th>
            </tr>
          </thead>
          <tbody>
            {isLoading ? (
              <tr>
                <td colSpan={5} className="px-4 py-8 text-center">
                  <div className="flex items-center justify-center gap-2 text-muted-foreground">
                    <div className="w-4 h-4 border-2 border-primary/30 border-t-primary rounded-full animate-spin" />
                    Loading...
                  </div>
                </td>
              </tr>
            ) : history.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-4 py-8 text-center text-muted-foreground">
                  No scan history available
                </td>
              </tr>
            ) : (
              history.map((scan, index) => (
                <tr
                  key={scan.id}
                  className={`border-b border-border/50 hover:bg-secondary/30 transition-colors ${index % 2 === 0 ? 'bg-transparent' : 'bg-secondary/20'
                    }`}
                >
                  <td className="px-4 py-3">
                    <span className="font-mono text-sm text-foreground">{scan.scanName}</span>
                  </td>
                  <td className="px-4 py-3">
                    <span className="text-sm text-muted-foreground font-mono" title={scan.target}>
                      {truncateTarget(scan.target)}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    <span className="text-sm text-muted-foreground">{formatDate(scan.date)}</span>
                  </td>
                  <td className="px-4 py-3">
                    <Badge
                      variant="outline"
                      className={`${STATUS_STYLES[scan.status].bg} ${STATUS_STYLES[scan.status].text} border-0 text-xs`}
                    >
                      {scan.status === 'in_progress' ? 'In Progress' : scan.status.charAt(0).toUpperCase() + scan.status.slice(1)}
                    </Badge>
                  </td>
                  <td className="px-4 py-3 text-right">
                    {scan.reportId ? (
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => handleDownload(scan.reportId!, scan.scanName)}
                        disabled={isDownloading === scan.reportId}
                        className="h-7 text-primary hover:text-primary/80"
                      >
                        {isDownloading === scan.reportId ? (
                          <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                        ) : (
                          <Download className="w-3.5 h-3.5" />
                        )}
                        <span className="ml-1.5 text-xs">PDF</span>
                      </Button>
                    ) : (
                      <span className="text-xs text-muted-foreground">—</span>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};

export default ScanHistoryTable;
