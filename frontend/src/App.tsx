import React, { useEffect, useState } from 'react';
import {
  ShieldCheck,
  LayoutDashboard,
  User,
  Users,
  Shield,
  ShieldAlert,
  BellRing,
  BarChart3,
  LockKeyhole,
  Inbox,
  LogOut,
} from 'lucide-react';
import { api } from './api';
import type { AuthTokenResponse, DashboardSummary, UserProfile } from './types';
import { AuthView } from './components/AuthView';
import { DashboardView } from './components/DashboardView';
import { ProfileView } from './components/ProfileView';
import { RecipientsView } from './components/RecipientsView';
import { SecurityView } from './components/SecurityView';
import { ScamProtectionView } from './components/ScamProtectionView';
import { AlertsRecoveryView } from './components/AlertsRecoveryView';
import { AdminDashboardView } from './components/AdminDashboardView';
import { GatewayPaymentView } from './components/GatewayPaymentView';
import { RecipientInboxView } from './components/RecipientInboxView';

type Tab = 'dashboard' | 'profile' | 'recipients' | 'gateway' | 'inbox' | 'scam' | 'alerts' | 'security' | 'admin';

export function App() {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [dashboard, setDashboard] = useState<DashboardSummary | null>(null);
  const [activeTab, setActiveTab] = useState<Tab>('dashboard');
  const [loading, setLoading] = useState(true);
  const [liveTick, setLiveTick] = useState(0);
  const [liveConnected, setLiveConnected] = useState(false);

  const loadSession = async () => {
    const token = localStorage.getItem('kavach_token');
    if (!token) {
      setLoading(false);
      return;
    }
    try {
      const dash = await api.getDashboard();
      setUser(dash.user);
      setDashboard(dash);
    } catch {
      localStorage.removeItem('kavach_token');
      setUser(null);
      setDashboard(null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadSession();
  }, []);

  // Real-time Server-Sent Events (SSE) subscription — updates state & balances without page reload
  useEffect(() => {
    const token = localStorage.getItem('kavach_token');
    if (!user || !token) {
      setLiveConnected(false);
      return;
    }
    const base = import.meta.env.VITE_API_BASE_URL || '';
    const es = new EventSource(`${base}/api/v1/events/stream?token=${encodeURIComponent(token)}`);
    es.onopen = () => setLiveConnected(true);
    es.onmessage = (evt) => {
      try {
        const parsed = JSON.parse(evt.data);
        if (parsed.event && parsed.event !== 'connected') {
          setLiveTick((t) => t + 1);
          loadSession();
        }
      } catch {
        // ignore keepalive / non-JSON
      }
    };
    es.onerror = () => setLiveConnected(false);
    return () => {
      es.close();
      setLiveConnected(false);
    };
  }, [user?.id]);

  const handleAuthSuccess = async (auth: AuthTokenResponse) => {
    localStorage.setItem('kavach_token', auth.access_token);
    setUser(auth.user);
    await loadSession();
  };

  const handleLogout = async () => {
    try {
      await api.logout();
    } catch {
      // ignore
    }
    localStorage.removeItem('kavach_token');
    setUser(null);
    setDashboard(null);
  };

  const handleTabChange = async (tab: Tab) => {
    setActiveTab(tab);
    if (tab === 'dashboard') {
      await loadSession();
    }
  };

  if (loading) {
    return (
      <div className="auth-wrapper">
        <div className="card">Loading KavachUPI...</div>
      </div>
    );
  }

  if (!user) {
    return <AuthView onSuccess={handleAuthSuccess} />;
  }

  const navItems: { id: Tab; label: string; icon: React.ReactNode }[] = [
    { id: 'dashboard', label: 'Dashboard', icon: <LayoutDashboard size={18} /> },
    { id: 'profile', label: 'Profile & UPI', icon: <User size={18} /> },
    { id: 'recipients', label: 'Recipients', icon: <Users size={18} /> },
    { id: 'gateway', label: 'Protected Pay', icon: <LockKeyhole size={18} /> },
    { id: 'inbox', label: 'Inbox', icon: <Inbox size={18} /> },
    { id: 'scam', label: 'Scam Shield', icon: <ShieldAlert size={18} /> },
    { id: 'alerts', label: 'Alerts & 1930', icon: <BellRing size={18} /> },
    { id: 'security', label: 'Security', icon: <Shield size={18} /> },
    { id: 'admin', label: 'Admin', icon: <BarChart3 size={18} /> },
  ];

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">
            <ShieldCheck size={20} />
          </div>
          <div className="brand-text">
            <h1>KavachUPI</h1>
            <span>{liveConnected ? 'Live • Protected' : 'Identity & Shield'}</span>
          </div>
        </div>

        <nav className="nav-list">
          {navItems.map((item) => (
            <button
              key={item.id}
              className={`nav-item ${activeTab === item.id ? 'active' : ''}`}
              onClick={() => handleTabChange(item.id)}
            >
              {item.icon}
              {item.label}
            </button>
          ))}
        </nav>

        <button className="nav-item" onClick={handleLogout} style={{ color: 'var(--danger)' }}>
          <LogOut size={18} />
          Sign Out
        </button>
      </aside>

      <main className="main-content">
        {activeTab === 'dashboard' && dashboard && (
          <DashboardView data={dashboard} onNavigate={handleTabChange} />
        )}
        {activeTab === 'profile' && (
          <ProfileView
            user={user}
            onProfileUpdated={(updated) => {
              setUser(updated);
              loadSession();
            }}
          />
        )}
        {activeTab === 'recipients' && <RecipientsView />}
        {activeTab === 'gateway' && (
          <GatewayPaymentView onBalanceChanged={loadSession} liveTick={liveTick} />
        )}
        {activeTab === 'inbox' && <RecipientInboxView liveTick={liveTick} />}
        {activeTab === 'scam' && <ScamProtectionView />}
        {activeTab === 'alerts' && <AlertsRecoveryView user={user} onRefreshUser={loadSession} />}
        {activeTab === 'security' && <SecurityView user={user} onUserRefresh={loadSession} />}
        {activeTab === 'admin' && <AdminDashboardView />}
      </main>

      <nav className="mobile-nav">
        {navItems.map((item) => (
          <button
            key={item.id}
            className={activeTab === item.id ? 'active' : ''}
            onClick={() => handleTabChange(item.id)}
          >
            {item.icon}
            <span>{item.label}</span>
          </button>
        ))}
      </nav>
    </div>
  );
}

export default App;
