import React, { createContext, useContext, useState, useEffect, useCallback } from 'react';
import { api } from '@/services/api';
// @ts-ignore
import { loginUser, getCurrentUser } from '../services/auth';

export interface User {
  id: string;
  username: string;
  email: string;
  loginTime: Date;
  is_superuser?: boolean;
  is_master_admin?: boolean; // Added field
}

interface AuthContextType {
  user: User | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  login: (username: string, password: string) => Promise<{ success: boolean; error?: string }>;
  logout: () => void;
  sessionDuration: number;
  token: string | null;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};

interface AuthProviderProps {
  children: React.ReactNode;
}

export const AuthProvider: React.FC<AuthProviderProps> = ({ children }) => {
  const [user, setUser] = useState<User | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [sessionDuration, setSessionDuration] = useState(0);

  // Initialize auth state from sessionStorage
  useEffect(() => {
    const initAuth = async () => {
      const storedToken = sessionStorage.getItem('access');
      const storedLoginTime = sessionStorage.getItem('loginTime');

      if (storedToken) {
        try {
          const res = await getCurrentUser(storedToken);
          const userData = res.data;
          console.log("DEBUG: Auth Init userData:", userData); // Debugging line

          // Use stored login time if available, otherwise set new
          const loginTime = storedLoginTime ? new Date(storedLoginTime) : new Date();

          setUser({
            id: userData.id || 'unknown',
            username: userData.username || 'User',
            email: userData.email || '',
            loginTime: loginTime,
            is_superuser: userData.is_superuser,
            is_master_admin: userData.is_master_admin, // Capture this from API
          });
        } catch (error) {
          console.error("Failed to restore session", error);
          logout();
        }
      }
      setIsLoading(false);
    };

    initAuth();
  }, []);

  // Handle tab close (auto-logout)


  // Session timer
  useEffect(() => {
    let interval: NodeJS.Timeout;

    if (user) {
      interval = setInterval(() => {
        const now = new Date();
        const loginTime = user.loginTime instanceof Date ? user.loginTime : new Date(user.loginTime);
        const duration = Math.floor((now.getTime() - loginTime.getTime()) / 1000);
        setSessionDuration(duration);
      }, 1000);
    } else {
      setSessionDuration(0);
    }

    return () => {
      if (interval) clearInterval(interval);
    };
  }, [user]);

  const login = useCallback(async (username: string, password: string): Promise<{ success: boolean; error?: string }> => {
    setIsLoading(true);

    try {
      const res = await loginUser({ username, password });
      const { access, refresh } = res.data;

      if (!access) {
        return { success: false, error: 'No access token received' };
      }

      // Store in sessionStorage (clears when window closes)
      sessionStorage.setItem('access', access);
      sessionStorage.setItem('refresh', refresh);
      const loginTime = new Date();
      sessionStorage.setItem('loginTime', loginTime.toISOString());

      // Fetch user details immediately
      let userObj: User = {
        id: 'temp-id',
        username: username,
        email: '',
        loginTime: loginTime
      };

      try {
        const userRes = await getCurrentUser(access);
        userObj = { ...userObj, ...userRes.data, loginTime: loginTime, is_superuser: userRes.data.is_superuser };
      } catch (e) {
        console.warn("Could not fetch user details after login", e);
      }

      setUser(userObj);
      setSessionDuration(0);

      return { success: true };
    } catch (error: any) {
      const msg = error.response?.data?.detail || 'Invalid credentials';
      return { success: false, error: msg };
    } finally {
      setIsLoading(false);
    }
  }, []);

  const logout = useCallback(() => {
    // Attempt to notify server of logout
    api.logout().catch(err => console.error("Logout failed", err));

    sessionStorage.removeItem('access');
    sessionStorage.removeItem('refresh');
    sessionStorage.removeItem('loginTime');

    // Also clear localStorage just in case old tokens exist
    localStorage.removeItem('access');
    localStorage.removeItem('refresh');

    setUser(null);
    setSessionDuration(0);
  }, []);

  return (
    <AuthContext.Provider value={{
      user,
      isAuthenticated: !!user && !!sessionStorage.getItem('access'), // Double check storage
      isLoading,
      login,
      logout,
      sessionDuration,
      token: sessionStorage.getItem('access'),
    }}>
      {children}
    </AuthContext.Provider>
  );
};
