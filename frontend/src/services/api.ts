// API service for Security Scanning Dashboard
// In production, replace BASE_URL with your Django backend URL

const BASE_URL = process.env.REACT_APP_API_URL || 'http://localhost:8000';

// Types
export type ScanType = 'webapp' | 'network' | 'api' | 'domain' | 'ssl';
export type TimeRange = 'daily' | 'weekly' | 'monthly' | 'quarterly' | 'all';

export interface ScanHistoryItem {
  id: string;
  scanName: string;
  target: string;
  date: string;
  status: 'completed' | 'in_progress' | 'failed' | 'pending' | 'stopped';
  reportId?: string;
  type?: ScanType;
}

export interface ScanStats {
  date: string;
  count: number;
}

export interface DashboardSummary {
  totalScans: number;
  scansByType: Record<ScanType, number>;
  recentActivity: ScanHistoryItem[];
}

// Helper to get auth token
const getAuthToken = (): string | null => {
  return sessionStorage.getItem('access') || localStorage.getItem('access');
};

// Helper for authenticated requests
const authFetch = async (url: string, options: RequestInit = {}) => {
  const token = getAuthToken();

  const headers: HeadersInit = {
    'Content-Type': 'application/json',
    ...(token && { Authorization: `Bearer ${token}` }),
    ...options.headers,
  };

  const response = await fetch(`${BASE_URL}${url}`, {
    ...options,
    headers,
  });

  if (!response.ok) {
    if (response.status === 401) {
      // Optional: Redirect to login or handle expiry
      console.warn("Unauthorized access - token may be expired");
    }
    const errorText = await response.text();
    throw new Error(`API Error ${response.status}: ${errorText}`);
  }

  return response.json();
};

// API Functions
export const api = {
  // Auth - Handled by AuthContext, kept for structural compatibility if needed
  login: async (username: string, password: string) => {
    throw new Error("Use AuthContext for login");
  },

  // Dashboard
  getDashboardSummary: async (): Promise<DashboardSummary> => {
    return authFetch('/api/security/dashboard/summary/');
  },

  // Session History
  getSessionHistory: async (): Promise<any[]> => {
    const res = await authFetch('/api/accounts/session-history/');
    return res.results || res;
  },

  logout: async () => {
    try {
      await authFetch('/api/accounts/logout/', { method: 'POST' });
    } catch (e) {
      console.warn("Logout API call failed", e);
    }
    return { success: true };
  },

  createUser: async (userData: any) => {
    return authFetch('/api/accounts/users/', {
      method: 'POST',
      body: JSON.stringify(userData),
    });
  },

  getUsers: async (): Promise<any[]> => {
    const res = await authFetch('/api/accounts/users/');
    return res.results || res;
  },

  deleteUser: async (id: number) => {
    return authFetch(`/api/accounts/users/${id}/`, {
      method: 'DELETE',
    });
  },

  updateUser: async (id: number, data: any) => {
    return authFetch(`/api/accounts/users/${id}/`, {
      method: 'PATCH',
      body: JSON.stringify(data),
    });
  },

  getUserSessionHistory: async (userId: number): Promise<any[]> => {
    const res = await authFetch(`/api/accounts/users/${userId}/history/`);
    return res.results || res;
  },

  // Scanner History (Last 5 scans per type)
  getScanHistory: async (type: ScanType): Promise<ScanHistoryItem[]> => {
    return authFetch(`/api/security/dashboard/history/${type}/`);
  },

  // Scanner Stats
  getScanStats: async (type: ScanType, range: TimeRange): Promise<ScanStats[]> => {
    return authFetch(`/api/security/dashboard/stats/${type}/?range=${range}`);
  },

  // Get aggregated stats for all scan types
  getAllScanStats: async (range: TimeRange): Promise<Record<ScanType, ScanStats[]>> => {
    const types: ScanType[] = ['webapp', 'network', 'api', 'domain', 'ssl'];
    const results: Partial<Record<ScanType, ScanStats[]>> = {};

    await Promise.all(
      types.map(async (type) => {
        try {
          results[type] = await api.getScanStats(type, range);
        } catch (e) {
          console.error(`Failed to fetch stats for ${type}`, e);
          results[type] = [];
        }
      })
    );

    return results as Record<ScanType, ScanStats[]>;
  },

  // Download Report
  // Download Report
  downloadReport: async (scanId: string, type?: ScanType): Promise<Blob> => {
    const token = getAuthToken();
    const headers: HeadersInit = {
      ...(token && { Authorization: `Bearer ${token}` }),
    };

    let url = '';
    if (type === 'webapp') {
      url = `${BASE_URL}/api/webappscanner/download-pdf/${scanId}/`;
    } else if (type === 'ssl') {
      url = `${BASE_URL}/api/sslscanner/download-pdf/${scanId}/`;
    } else if (type === 'domain') {
      url = `${BASE_URL}/api/domainscanner/${scanId}/download_pdf/`;
    } else if (type === 'network') {
      url = `${BASE_URL}/api/networkscanner/download-pdf/${scanId}/`;
    } else if (type === 'api') {
      url = `${BASE_URL}/api/apiscanner/download-pdf/${scanId}/`;
    } else {
      // Fallback or other types if checks implemented later
      console.warn(`Download not implemented for type: ${type}`);
      throw new Error("Download not supported for this scan type");
    }

    const response = await fetch(url, { headers });

    if (!response.ok) {
      throw new Error(`Download failed: ${response.statusText}`);
    }

    return response.blob();
  },
};

export default api;
