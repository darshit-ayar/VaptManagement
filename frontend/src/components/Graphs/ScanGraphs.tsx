import React, { useState, useEffect } from 'react';
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer,
  AreaChart,
  Area,
} from 'recharts';
import { api, ScanType, TimeRange, ScanStats } from '@/services/api';
import { Button } from '@/components/ui/button';
import { Maximize2 } from 'lucide-react';

const SCAN_COLORS: Record<ScanType, string> = {
  webapp: 'hsl(199, 89%, 60%)',
  network: 'hsl(140, 98%, 35%)',
  api: 'hsl(280, 70%, 55%)',
  domain: 'hsl(45, 93%, 47%)',
  ssl: 'hsl(0, 72%, 60%)',
};

const TIME_RANGE_OPTIONS: { value: TimeRange; label: string }[] = [
  { value: 'daily', label: 'Daily' },
  { value: 'weekly', label: 'Weekly' },
  { value: 'monthly', label: 'Monthly' },
  { value: 'all', label: 'All' },
];

interface TotalScansGraphProps {
  onExpand?: () => void;
}

export const TotalScansGraph: React.FC<TotalScansGraphProps> = ({ onExpand }) => {
  const [timeRange, setTimeRange] = useState<TimeRange>('weekly');
  const [data, setData] = useState<{ date: string;[key: string]: string | number }[]>([]);
  const [isLoading, setIsLoading] = useState(true);

  useEffect(() => {
    const fetchData = async () => {
      setIsLoading(true);
      try {
        const allStats = await api.getAllScanStats(timeRange);

        // Merge all scan types into single data points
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

        setData(mergedData);
      } catch (error) {
        console.error('Failed to fetch scan stats:', error);
      }
      setIsLoading(false);
    };

    fetchData();
  }, [timeRange]);

  const formatDate = (date: string) => {
    const d = new Date(date);
    if (timeRange === 'daily') {
      return d.toLocaleDateString('en-US', { weekday: 'short' });
    }
    return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
  };

  return (
    <div className="bg-card border border-border rounded-xl p-5 card-hover">
      <div className="flex items-center justify-between mb-4">
        <h3 className="text-lg font-semibold text-foreground">Total Scans Overview</h3>
        <div className="flex items-center gap-2">
          <div className="flex bg-secondary rounded-lg p-1">
            {TIME_RANGE_OPTIONS.map(option => (
              <button
                key={option.value}
                onClick={() => setTimeRange(option.value)}
                className={`px-3 py-1 text-xs font-medium rounded-md transition-colors ${timeRange === option.value
                    ? 'bg-primary text-primary-foreground'
                    : 'text-muted-foreground hover:text-foreground'
                  }`}
              >
                {option.label}
              </button>
            ))}
          </div>
          {onExpand && (
            <Button variant="ghost" size="icon" onClick={onExpand} className="h-8 w-8">
              <Maximize2 className="w-4 h-4" />
            </Button>
          )}
        </div>
      </div>

      {isLoading ? (
        <div className="h-[250px] flex items-center justify-center">
          <div className="w-8 h-8 border-2 border-primary/30 border-t-primary rounded-full animate-spin" />
        </div>
      ) : (
        <ResponsiveContainer width="100%" height={250}>
          <AreaChart data={data} margin={{ top: 10, right: 10, left: 0, bottom: 0 }}>
            <defs>
              {(Object.keys(SCAN_COLORS) as ScanType[]).map(type => (
                <linearGradient key={type} id={`gradient-${type}`} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor={SCAN_COLORS[type]} stopOpacity={0.3} />
                  <stop offset="95%" stopColor={SCAN_COLORS[type]} stopOpacity={0} />
                </linearGradient>
              ))}
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="hsl(230, 25%, 18%)" />
            <XAxis
              dataKey="date"
              tickFormatter={formatDate}
              stroke="hsl(215, 20%, 55%)"
              tick={{ fontSize: 11 }}
            />
            <YAxis stroke="hsl(215, 20%, 55%)" tick={{ fontSize: 11 }} />
            <Tooltip
              contentStyle={{
                backgroundColor: 'hsl(230, 35%, 10%)',
                border: '1px solid hsl(230, 25%, 18%)',
                borderRadius: '8px',
              }}
              labelStyle={{ color: 'hsl(210, 40%, 96%)' }}
            />
            <Legend
              wrapperStyle={{ fontSize: '12px' }}
              formatter={(value: string) => value.toUpperCase()}
            />
            {(Object.keys(SCAN_COLORS) as ScanType[]).map(type => (
              <Area
                key={type}
                type="monotone"
                dataKey={type}
                stroke={SCAN_COLORS[type]}
                fill={`url(#gradient-${type})`}
                strokeWidth={2}
              />
            ))}
          </AreaChart>
        </ResponsiveContainer>
      )}
    </div>
  );
};

interface ScannerGraphProps {
  type: ScanType;
  onExpand?: () => void;
}

export const ScannerGraph: React.FC<ScannerGraphProps> = ({ type, onExpand }) => {
  const [timeRange, setTimeRange] = useState<TimeRange>('weekly');
  const [data, setData] = useState<ScanStats[]>([]);
  const [isLoading, setIsLoading] = useState(true);

  useEffect(() => {
    const fetchData = async () => {
      setIsLoading(true);
      try {
        const stats = await api.getScanStats(type, timeRange);
        setData(stats);
      } catch (error) {
        console.error('Failed to fetch scan stats:', error);
      }
      setIsLoading(false);
    };

    fetchData();
  }, [type, timeRange]);

  const formatDate = (date: string) => {
    const d = new Date(date);
    if (timeRange === 'daily') {
      return d.toLocaleDateString('en-US', { weekday: 'short' });
    }
    return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
  };

  return (
    <div className="bg-card border border-border rounded-xl p-4 card-hover h-full">
      <div className="flex items-center justify-between mb-3">
        <h4 className="text-sm font-medium text-muted-foreground">Scan Trends</h4>
        <div className="flex items-center gap-2">
          <select
            value={timeRange}
            onChange={(e) => setTimeRange(e.target.value as TimeRange)}
            className="text-xs bg-secondary border border-border rounded-md px-2 py-1 text-foreground"
          >
            {TIME_RANGE_OPTIONS.map(option => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
          {onExpand && (
            <Button variant="ghost" size="icon" onClick={onExpand} className="h-6 w-6">
              <Maximize2 className="w-3 h-3" />
            </Button>
          )}
        </div>
      </div>

      {isLoading ? (
        <div className="h-[150px] flex items-center justify-center">
          <div className="w-6 h-6 border-2 border-primary/30 border-t-primary rounded-full animate-spin" />
        </div>
      ) : (
        <ResponsiveContainer width="100%" height={150}>
          <LineChart data={data} margin={{ top: 5, right: 5, left: -20, bottom: 0 }}>
            <CartesianGrid strokeDasharray="3 3" stroke="hsl(230, 25%, 18%)" />
            <XAxis
              dataKey="date"
              tickFormatter={formatDate}
              stroke="hsl(215, 20%, 55%)"
              tick={{ fontSize: 10 }}
            />
            <YAxis stroke="hsl(215, 20%, 55%)" tick={{ fontSize: 10 }} />
            <Tooltip
              contentStyle={{
                backgroundColor: 'hsl(230, 35%, 10%)',
                border: '1px solid hsl(230, 25%, 18%)',
                borderRadius: '8px',
                fontSize: '12px',
              }}
            />
            <Line
              type="monotone"
              dataKey="count"
              stroke={SCAN_COLORS[type]}
              strokeWidth={2}
              dot={{ fill: SCAN_COLORS[type], strokeWidth: 0, r: 3 }}
              activeDot={{ r: 5, stroke: SCAN_COLORS[type], strokeWidth: 2 }}
            />
          </LineChart>
        </ResponsiveContainer>
      )}
    </div>
  );
};

export default TotalScansGraph;
