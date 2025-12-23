import React from 'react';
import { User, Clock, Timer } from 'lucide-react';
import { useAuth } from '@/context/AuthContextNew';

const formatTime = (seconds: number): string => {
  const hrs = Math.floor(seconds / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  const secs = seconds % 60;
  return `${String(hrs).padStart(2, '0')}:${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
};

const formatLoginTime = (date: Date): string => {
  return date.toLocaleTimeString('en-US', {
    hour: '2-digit',
    minute: '2-digit',
    hour12: true,
  });
};

interface InfoCardProps {
  icon: React.ReactNode;
  label: string;
  value: string;
  pulse?: boolean;
}

const InfoCard: React.FC<InfoCardProps> = ({ icon, label, value, pulse }) => (
  <div className="bg-card border border-border rounded-xl p-4 card-hover flex items-center gap-4 min-w-[180px]">
    <div className={`w-12 h-12 rounded-lg bg-primary/10 border border-primary/20 flex items-center justify-center ${pulse ? 'pulse-live' : ''}`}>
      {icon}
    </div>
    <div>
      <p className="text-xs text-muted-foreground uppercase tracking-wider">{label}</p>
      <p className="text-lg font-semibold text-foreground font-mono">{value}</p>
    </div>
  </div>
);

export const UserInfoCards: React.FC = () => {
  const { user, sessionDuration } = useAuth();

  if (!user) return null;

  return (
    <div className="flex flex-wrap gap-4">
      <InfoCard
        icon={<User className="w-5 h-5 text-primary" />}
        label="Username"
        value={user.username}
      />
      <InfoCard
        icon={<Clock className="w-5 h-5 text-primary" />}
        label="Login Time"
        value={formatLoginTime(user.loginTime)}
      />
      <InfoCard
        icon={<Timer className="w-5 h-5 text-success" />}
        label="Session"
        value={formatTime(sessionDuration)}
        pulse
      />
    </div>
  );
};

export default UserInfoCards;
