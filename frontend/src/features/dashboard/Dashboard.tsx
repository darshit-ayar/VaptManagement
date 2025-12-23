import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '@/context/AuthContextNew';
import { Header } from '@/components/Header';
import { WarningBanner } from '@/components/WarningBanner';
import { UserInfoCards } from '@/components/Cards/UserInfoCards';
import { TotalScansGraph } from '@/components/Graphs/ScanGraphs';
import { ScannerSections } from '@/components/ScannerSections';
import { GraphModal } from '@/components/Modals/GraphModal';
import { ScheduledScansCard } from './ScheduledScansCard';
import { api, ScanType, TimeRange } from '@/services/api';
import Footer from '@/layout/Footer';
import SessionHistoryTable from '@/components/Tables/SessionHistoryTable';

const Dashboard: React.FC = () => {
  const { isAuthenticated, isLoading } = useAuth();
  const navigate = useNavigate();

  const [modalOpen, setModalOpen] = useState(false);
  const [modalType, setModalType] = useState<ScanType | 'all'>('all');
  const [modalData, setModalData] = useState<any[]>([]);
  const [timeRange, setTimeRange] = useState<TimeRange>('weekly');

  // Redirect to auth if not authenticated
  useEffect(() => {
    if (!isLoading && !isAuthenticated) {
      navigate('/auth', { replace: true });
    }
  }, [isAuthenticated, isLoading, navigate]);

  const fetchGraphData = async (type: ScanType | 'all', range: TimeRange) => {
    try {
      if (type === 'all') {
        const allStats = await api.getAllScanStats(range);

        const mergedData: { date: string;[key: string]: string | number }[] = [];
        const dates = new Set<string>();

        Object.values(allStats).forEach(stats => {
          stats.forEach(stat => dates.add(stat.date));
        });

        Array.from(dates).sort().forEach(date => {
          const point: { date: string;[key: string]: string | number } = { date };
          (Object.keys(allStats) as ScanType[]).forEach(type => {
            const stat = allStats[type].find(s => s.date === date);
            point[type] = stat?.count || 0;
          });
          mergedData.push(point);
        });

        return mergedData;
      } else {
        return await api.getScanStats(type, range);
      }
    } catch (error) {
      console.error('Failed to fetch data for modal:', error);
      return [];
    }
  };

  const handleExpandTotalGraph = async () => {
    setModalType('all');
    setModalOpen(true);
    const data = await fetchGraphData('all', timeRange);
    setModalData(data);
  };

  const handleExpandScannerGraph = async (type: ScanType) => {
    setModalType(type);
    setModalOpen(true);
    const data = await fetchGraphData(type, timeRange);
    setModalData(data);
  };

  const handleTimeRangeChange = async (newRange: TimeRange) => {
    setTimeRange(newRange);
    const data = await fetchGraphData(modalType, newRange);
    setModalData(data);
  };

  if (isLoading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-background">
        <div className="text-center">
          <div className="w-12 h-12 border-3 border-primary/30 border-t-primary rounded-full animate-spin mx-auto mb-4" />
          <p className="text-muted-foreground">Loading...</p>
        </div>
      </div>
    );
  }

  if (!isAuthenticated) {
    return null;
  }

  return (
    <div className="min-h-screen bg-background flex flex-col">
      {/* Background grid effect */}
      <div className="fixed inset-0 bg-[linear-gradient(rgba(56,189,248,0.02)_1px,transparent_1px),linear-gradient(90deg,rgba(56,189,248,0.02)_1px,transparent_1px)] bg-[size:60px_60px] pointer-events-none" />

      <Header />

      <main className="relative container mx-auto px-4 py-6 space-y-8 flex-1">
        {/* Warning Banner */}
        <WarningBanner />

        {/* Top Section: User Info + Total Scans Graph */}
        <section className="grid grid-cols-1 xl:grid-cols-2 gap-6">
          <div className="space-y-4">
            <h2 className="text-lg font-medium text-muted-foreground">Session Info</h2>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <UserInfoCards />
              <ScheduledScansCard />
            </div>
          </div>
          <div>
            <TotalScansGraph onExpand={handleExpandTotalGraph} />
          </div>
        </section>

        {/* Divider */}
        <div className="border-t border-border" />

        {/* Scanner Sections */}
        <ScannerSections onExpandGraph={handleExpandScannerGraph} />

        {/* Divider */}
        <div className="border-t border-border" />

        {/* Session History Table */}
        <SessionHistoryTable />
      </main>

      <Footer />

      {/* Graph Modal */}
      <GraphModal
        isOpen={modalOpen}
        onClose={() => setModalOpen(false)}
        title={modalType === 'all' ? 'Total Scans Overview' : `${modalType.toUpperCase()} Scanner Trends`}
        data={modalData}
        type={modalType}
        timeRange={timeRange}
        onTimeRangeChange={handleTimeRangeChange}
      />
    </div>
  );
};

export default Dashboard;
