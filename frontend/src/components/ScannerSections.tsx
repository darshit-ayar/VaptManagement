import React from 'react';
import { ScanType } from '@/services/api';
import { ScanHistoryTable } from '@/components/Tables/ScanHistoryTable';
import { ScannerGraph } from '@/components/Graphs/ScanGraphs';
import { Globe, Network, Server, FileSearch, Lock } from 'lucide-react';

const SCANNER_CONFIG: {
  type: ScanType;
  title: string;
  icon: React.ReactNode;
  badgeClass: string;
}[] = [
    { type: 'webapp', title: 'WebApp Scanner', icon: <Globe className="w-5 h-5" />, badgeClass: 'badge-webapp' },
    { type: 'domain', title: 'Domain Scanner', icon: <FileSearch className="w-5 h-5" />, badgeClass: 'badge-domain' },
    { type: 'network', title: 'Network Scanner', icon: <Network className="w-5 h-5" />, badgeClass: 'badge-network' },
    { type: 'api', title: 'API Scanner', icon: <Server className="w-5 h-5" />, badgeClass: 'badge-api' },
    { type: 'ssl', title: 'SSL/TLS Scanner', icon: <Lock className="w-5 h-5" />, badgeClass: 'badge-ssl' },
  ];

interface ScannerSectionProps {
  type: ScanType;
  title: string;
  icon: React.ReactNode;
  badgeClass: string;
  onExpandGraph?: () => void;
}

const ScannerSection: React.FC<ScannerSectionProps> = ({
  type,
  title,
  icon,
  badgeClass,
  onExpandGraph,
}) => {
  return (
    <section className="animate-fade-in">
      <div className="flex items-center gap-3 mb-4">
        <div className={`w-10 h-10 rounded-lg flex items-center justify-center border ${badgeClass}`}>
          {icon}
        </div>
        <h2 className="text-xl font-semibold text-foreground">{title}</h2>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2">
          <ScanHistoryTable type={type} />
        </div>
        <div className="lg:col-span-1">
          <ScannerGraph type={type} onExpand={onExpandGraph} />
        </div>
      </div>
    </section>
  );
};

interface ScannerSectionsProps {
  onExpandGraph?: (type: ScanType) => void;
}

export const ScannerSections: React.FC<ScannerSectionsProps> = ({ onExpandGraph }) => {
  return (
    <div className="space-y-10">
      {SCANNER_CONFIG.map((config, index) => (
        <div
          key={config.type}
          style={{ animationDelay: `${index * 100}ms` }}
        >
          <ScannerSection
            {...config}
            onExpandGraph={() => onExpandGraph?.(config.type)}
          />
        </div>
      ))}
    </div>
  );
};

export default ScannerSections;
