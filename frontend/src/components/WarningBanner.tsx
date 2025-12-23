import React from 'react';
import { AlertTriangle } from 'lucide-react';

export const WarningBanner: React.FC = () => {
  return (
    <div className="bg-warning/10 border border-warning/30 rounded-xl px-5 py-4 flex items-start gap-4">
      <div className="flex-shrink-0 w-10 h-10 rounded-lg bg-warning/20 flex items-center justify-center">
        <AlertTriangle className="w-5 h-5 text-warning" />
      </div>
      <div>
        <h4 className="text-sm font-semibold text-warning mb-1">Authorization Required</h4>
        <p className="text-sm text-foreground/80">
          Scan only those URLs, domains, and networks for which you have explicit permission or legal authorization.
        </p>
      </div>
    </div>
  );
};

export default WarningBanner;
