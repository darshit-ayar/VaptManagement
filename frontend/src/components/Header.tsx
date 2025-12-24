import React from 'react';
import { Link, useLocation } from 'react-router-dom';
import { useAuth } from '@/context/AuthContextNew';
import { Button } from '@/components/ui/button';
import { LogOut, Home, Globe, Network, Server, Lock, FileSearch, UserPlus } from 'lucide-react';
import HomeIcon from '@/assets/HomeIcon.png';

const NAV_ITEMS = [
  { path: '/', label: 'Home', icon: Home },
  { path: '/webappscanner', label: 'Webapp Scanning', icon: Globe },
  { path: '/domainscanner', label: 'Domain Scanning', icon: FileSearch },
  { path: '/networkscanner', label: 'Network Scanning', icon: Network },
  { path: '/apiscanner', label: 'API Scanning', icon: Server },
  { path: '/sslscanner', label: 'SSL/TLS', icon: Lock },
];

export const Header: React.FC = () => {
  const { user, logout } = useAuth();
  const location = useLocation();

  return (
    <header className="sticky top-0 z-40 bg-card/90 backdrop-blur border-b border-border">
      <div className="w-full pl-[1cm] pr-4">
        <div className="flex items-center justify-between h-24">
          {/* Logo */}
          <Link to="/" className="flex items-center gap-4">
            <img src={HomeIcon} alt="TrustGrid Logo" className="w-[72px] h-[55px] object-contain" />
            <span className="text-2xl font-bold text-primary text-glow">TrustGrid</span>
          </Link>

          {/* Navigation */}
          <nav className="hidden lg:flex items-center gap-1">
            {NAV_ITEMS.map(item => {
              const isActive = location.pathname === item.path;
              return (
                <Link
                  key={item.path}
                  to={item.path}
                  className={`px-4 py-2 text-sm font-medium rounded-lg transition-colors ${isActive
                    ? 'text-foreground bg-secondary'
                    : 'text-muted-foreground hover:text-foreground hover:bg-secondary/50'
                    }`}
                >
                  {item.label}
                  {item.icon && <item.icon className="ml-2 w-4 h-4 inline" />}
                </Link>
              );
            })}

            {user?.is_superuser && (
              <Link
                to="/user-management"
                className={`px-4 py-2 text-sm font-medium rounded-lg transition-colors ${location.pathname === '/user-management'
                  ? 'text-foreground bg-secondary'
                  : 'text-muted-foreground hover:text-foreground hover:bg-secondary/50'
                  }`}
              >
                User Management
                <UserPlus className="ml-2 w-4 h-4 inline" />
              </Link>
            )}
          </nav>

          {/* User Menu */}
          <div className="flex items-center gap-4">
            {user && (
              <span className="text-sm text-muted-foreground hidden sm:block">
                {user.username}
              </span>
            )}
            <Button
              variant="destructive"
              size="sm"
              onClick={logout}
              className="font-medium"
            >
              <LogOut className="w-4 h-4 mr-2" />
              Logout
            </Button>
          </div>
        </div>
      </div>
    </header>
  );
};

export default Header;
