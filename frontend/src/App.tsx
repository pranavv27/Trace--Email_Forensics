import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { Layout } from './components/Layout';
import { ToastProvider } from './components/Toast';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ThemeProvider } from './context/ThemeContext';
import { ActivityLogsPage } from './pages/ActivityLogsPage';
import { EmailsPage } from './pages/EmailsPage';
import { ForensicsPage } from './pages/ForensicsPage';
import { GeolocationPage } from './pages/GeolocationPage';
import { LoginPage } from './pages/LoginPage';
import { OverviewPage } from './pages/OverviewPage';
import { ReportsPage } from './pages/ReportsPage';
import { SettingsPage } from './pages/SettingsPage';
import { ThreatsPage } from './pages/ThreatsPage';
import { UrlsPage } from './pages/UrlsPage';

const ProtectedApp: React.FC = () => {
  const { user, loading } = useAuth();

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#0B0E11] text-[#929EAA] text-xs font-mono">
        INITIALIZING TRACE CONSOLE...
      </div>
    );
  }

  if (!user) {
    return <LoginPage />;
  }

  return (
    <Layout>
      <Routes>
        <Route path="/" element={<OverviewPage />} />
        <Route path="/emails" element={<EmailsPage />} />
        <Route path="/threats" element={<ThreatsPage />} />
        <Route path="/urls" element={<UrlsPage />} />
        <Route path="/ip-intelligence" element={<GeolocationPage />} />
        <Route path="/forensics" element={<ForensicsPage />} />
        <Route path="/reports" element={<ReportsPage />} />
        <Route path="/activity" element={<ActivityLogsPage />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Layout>
  );
};

export function App() {
  return (
    <ThemeProvider>
      <ToastProvider>
        <AuthProvider>
          <BrowserRouter>
            <ProtectedApp />
          </BrowserRouter>
        </AuthProvider>
      </ToastProvider>
    </ThemeProvider>
  );
}

export default App;
