import React from 'react';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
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
import { ScanType, ScanStats, TimeRange } from '@/services/api';

const SCAN_COLORS: Record<ScanType, string> = {
  webapp: 'hsl(199, 89%, 60%)',
  network: 'hsl(140, 98%, 35%)',
  api: 'hsl(280, 70%, 55%)',
  domain: 'hsl(45, 93%, 47%)',
  ssl: 'hsl(0, 72%, 60%)',
};

interface GraphModalProps {
  isOpen: boolean;
  onClose: () => void;
  title: string;
  data: { date: string;[key: string]: string | number }[] | ScanStats[];
  type?: ScanType | 'all';
  timeRange: TimeRange;
  onTimeRangeChange: (range: TimeRange) => void;
}

export const GraphModal: React.FC<GraphModalProps> = ({
  isOpen,
  onClose,
  title,
  data,
  type = 'all',
  timeRange,
  onTimeRangeChange,
}) => {
  const formatDate = (date: string) => {
    const d = new Date(date);
    if (timeRange === 'daily') {
      return d.toLocaleDateString('en-US', { weekday: 'short', month: 'short', day: 'numeric' });
    }
    return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: '2-digit' });
  };

  const renderChart = () => {
    if (type === 'all') {
      // Multi-type area chart
      return (
        <ResponsiveContainer width="100%" height={450}>
          <AreaChart data={data} margin={{ top: 20, right: 30, left: 10, bottom: 10 }}>
            <defs>
              {(Object.keys(SCAN_COLORS) as ScanType[]).map(scanType => (
                <linearGradient key={scanType} id={`modal-gradient-${scanType}`} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor={SCAN_COLORS[scanType]} stopOpacity={0.4} />
                  <stop offset="95%" stopColor={SCAN_COLORS[scanType]} stopOpacity={0} />
                </linearGradient>
              ))}
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="hsl(230, 25%, 18%)" />
            <XAxis
              dataKey="date"
              tickFormatter={formatDate}
              stroke="hsl(215, 20%, 55%)"
              tick={{ fontSize: 12 }}
            />
            <YAxis stroke="hsl(215, 20%, 55%)" tick={{ fontSize: 12 }} />
            <Tooltip
              contentStyle={{
                backgroundColor: 'hsl(230, 35%, 10%)',
                border: '1px solid hsl(230, 25%, 18%)',
                borderRadius: '8px',
              }}
              labelStyle={{ color: 'hsl(210, 40%, 96%)' }}
              labelFormatter={formatDate}
            />
            <Legend
              wrapperStyle={{ fontSize: '13px', paddingTop: '10px' }}
              formatter={(value: string) => value.toUpperCase()}
            />
            {(Object.keys(SCAN_COLORS) as ScanType[]).map(scanType => (
              <Area
                key={scanType}
                type="monotone"
                dataKey={scanType}
                stroke={SCAN_COLORS[scanType]}
                fill={`url(#modal-gradient-${scanType})`}
                strokeWidth={2}
              />
            ))}
          </AreaChart>
        </ResponsiveContainer>
      );
    }

    // Single type line chart
    return (
      <ResponsiveContainer width="100%" height={450}>
        <LineChart data={data} margin={{ top: 20, right: 30, left: 10, bottom: 10 }}>
          <defs>
            <linearGradient id="modal-line-gradient" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor={SCAN_COLORS[type as ScanType]} stopOpacity={0.4} />
              <stop offset="95%" stopColor={SCAN_COLORS[type as ScanType]} stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid strokeDasharray="3 3" stroke="hsl(230, 25%, 18%)" />
          <XAxis
            dataKey="date"
            tickFormatter={formatDate}
            stroke="hsl(215, 20%, 55%)"
            tick={{ fontSize: 12 }}
          />
          <YAxis stroke="hsl(215, 20%, 55%)" tick={{ fontSize: 12 }} />
          <Tooltip
            contentStyle={{
              backgroundColor: 'hsl(230, 35%, 10%)',
              border: '1px solid hsl(230, 25%, 18%)',
              borderRadius: '8px',
            }}
            labelStyle={{ color: 'hsl(210, 40%, 96%)' }}
            labelFormatter={formatDate}
          />
          <Line
            type="monotone"
            dataKey="count"
            stroke={SCAN_COLORS[type as ScanType]}
            strokeWidth={3}
            dot={{ fill: SCAN_COLORS[type as ScanType], strokeWidth: 0, r: 4 }}
            activeDot={{ r: 6, stroke: SCAN_COLORS[type as ScanType], strokeWidth: 2 }}
          />
        </LineChart>
      </ResponsiveContainer>
    );
  };

  return (
    <Dialog open={isOpen} onOpenChange={onClose}>
      <DialogContent className="max-w-4xl bg-card border-border">
        <DialogHeader className="flex flex-row items-center justify-between">
          <DialogTitle className="text-xl font-semibold text-foreground">{title}</DialogTitle>
          <div className="flex gap-2">
            {(['daily', 'weekly', 'monthly', 'all'] as TimeRange[]).map((range) => (
              <button
                key={range}
                onClick={() => onTimeRangeChange(range)}
                className={`px-3 py-1 text-sm rounded-md transition-colors ${timeRange === range
                  ? 'bg-primary text-primary-foreground'
                  : 'bg-secondary text-secondary-foreground hover:bg-secondary/80'
                  }`}
              >
                {range.charAt(0).toUpperCase() + range.slice(1)}
              </button>
            ))}
          </div>
        </DialogHeader>
        <div className="mt-4">
          {renderChart()}
        </div>
      </DialogContent>
    </Dialog>
  );
};

export default GraphModal;
