import React from "react";
import { BrowserRouter as Router, Routes, Route, Navigate } from "react-router-dom";
import { AuthProvider, useAuth } from './context/AuthContextNew';

import SSLScanner from "./features/sslscanner/SSLScanner";
import Layout from "./layout/Layout";
import AuthPageNew from "./auth/AuthNew";
import ApiScanner from "./features/apiscanner/ApiScanner";
import NetworkScanner from './features/networkscanner/NetworkScanner';
import WebAppScanner from './features/webappscanner/WebAppScanner';
import DomainScanner from "./features/domainscanner/DomainScanner";
import ScheduledScans from "./features/schedule/ScheduledScans";

import Dashboard from './features/dashboard/Dashboard';
import UserManagement from './features/admin/UserManagement';

import { ScanProvider } from './context/ScanContext';

const AppRoutes = () => {
  const { isAuthenticated, isLoading, user } = useAuth();

  if (isLoading) {
    return <div className="loading-screen">Loading...</div>;
  }

  return (
    <Routes>
      <Route
        path="/auth"
        element={!isAuthenticated ? <AuthPageNew /> : <Navigate to="/" replace />}
      />

      <Route
        path="/"
        element={isAuthenticated ? <Dashboard /> : <Navigate to="/auth" replace />}
      />

      {isAuthenticated && (
        <>
          <Route path="/networkscanner" element={<Layout><NetworkScanner /></Layout>} />
          <Route path="/webappscanner" element={<Layout><WebAppScanner /></Layout>} />
          <Route path="/domainscanner" element={<Layout><DomainScanner /></Layout>} />
          <Route path="/apiscanner" element={<Layout><ApiScanner /></Layout>} />
          <Route path="/sslscanner" element={<Layout><SSLScanner /></Layout>} />
          <Route path="/schedule" element={<Layout><ScheduledScans /></Layout>} />
          <Route path="/user-management" element={<Layout><UserManagement /></Layout>} />
        </>
      )}

      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
};

const App = () => {
  return (
    <AuthProvider>
      <ScanProvider>
        <Router>
          <AppRoutes />
        </Router>
      </ScanProvider>
    </AuthProvider>
  );
};

export default App;
