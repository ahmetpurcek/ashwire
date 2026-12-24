import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Bot,
  Crosshair,
  FileBarChart2,
  LogOut,
  Menu,
  OctagonX,
  Radar,
  Settings,
  Shield,
  ShieldAlert,
  Sliders,
  Waves,
  X,
} from 'lucide-react';
import { api, setCsrfToken } from './lib/api';
import { ashWs } from './lib/ws';
import { formatUptime } from './lib/format';
import type { AuthMe, SystemStatus } from './lib/types';
import { BrandMark } from './components/BrandMark';
import { AuthGate } from './components/AuthGate';
import { AiDrawer } from './components/AiDrawer';
import { useToast } from './components/ToastContext';
import { OverviewPage } from './pages/OverviewPage';
import { WardenPage } from './pages/WardenPage';
import { SiphonPage } from './pages/SiphonPage';
import { SonarPage } from './pages/SonarPage';
import { ArbiterPage } from './pages/ArbiterPage';
import { SentinelPage } from './pages/SentinelPage';
import { ReportsPage } from './pages/ReportsPage';
import { SensorsPage } from './pages/SensorsPage';
import { SettingsPage } from './pages/SettingsPage';

type NavKey =
  | 'overview'
  | 'warden'
  | 'siphon'
  | 'sonar'
  | 'arbiter'
  | 'sentinel'
  | 'reports'
  | 'sensors'
  | 'settings';

export function App() {
  const { push } = useToast();
  const [me, setMe] = useState<AuthMe | null>(null);
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [wsLive, setWsLive] = useState(false);

  const [page, setPage] = useState<NavKey>('overview');
  const [siphonFilter, setSiphonFilter] = useState('');
  const [sonarTarget, setSonarTarget] = useState('');
  const [aiOpen, setAiOpen] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const loadAuth = useCallback(() => {
    api
      .get<AuthMe>('/api/auth/me')
      .then((res) => {
        if (res.csrf_token) setCsrfToken(res.csrf_token);
        setMe(res);
      })
      .catch(() => {
        setMe({ authenticated: false, setup_required: false, demo_mode: false });
      });
  }, []);

  const loadStatus = useCallback(() => {
    api.get<SystemStatus>('/api/system/status').then(setStatus).catch(() => {});
  }, []);

  useEffect(() => {
    loadAuth();
  }, [loadAuth]);

  useEffect(() => {
    if (!mobileNavOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMobileNavOpen(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [mobileNavOpen]);

  useEffect(() => {
    if (!me?.authenticated) {
      ashWs.stop();
      return;
    }
    loadStatus();
    ashWs.start();
    const unsubStatus = ashWs.onStatus(setWsLive);
    const unsubEv = ashWs.subscribe((ev) => {
      if (ev.type === 'system_metrics' && ev.data) {
        setStatus((prev) =>
          prev
            ? {
                ...prev,
                device_count: ev.data.devices ?? prev.device_count,
                packets_processed: ev.data.packets ?? prev.packets_processed,
                total_alerts: ev.data.alerts ?? prev.total_alerts,
                agents_online: ev.data.agents_online ?? prev.agents_online,
                probes_online: ev.data.probes_online ?? prev.probes_online,
                netflow_running: Boolean(ev.data.netflow_running),
                aegis_pending: ev.data.aegis_pending ?? prev.aegis_pending,
                aegis_active: ev.data.aegis_active ?? prev.aegis_active,
              }
            : prev,
        );
      }
    });
    const t = window.setInterval(loadStatus, 10000);
    return () => {
      window.clearInterval(t);
      unsubStatus();
      unsubEv();
    };
  }, [me?.authenticated, loadStatus]);

  function handleNavigate(next: string, param?: string) {
    const key = next as NavKey;
    if (key === 'siphon' && param) setSiphonFilter(param);
    if (key === 'sonar' && param) setSonarTarget(param);
    setPage(key);
    setMobileNavOpen(false);
  }

  async function handleLogout() {
    try {
      await api.post('/api/auth/logout');
    } catch {
      // ignore
    }
    setCsrfToken('');
    ashWs.stop();
    loadAuth();
  }

  if (!me) {
    return (
      <div className="auth-screen">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, color: 'var(--ink-muted)' }}>
          <BrandMark size={22} />
          <span>Connecting to Ashwire engine...</span>
        </div>
      </div>
    );
  }

  if (!me.authenticated || me.setup_required) {
    return <AuthGate me={me} onAuthenticated={loadAuth} />;
  }

  const isAdmin = me.role === 'admin';

  const primaryNav: Array<{ key: NavKey; label: string; icon: typeof Activity; badge?: number; badgeTone?: string }> = [
    { key: 'overview', label: 'Overview', icon: Activity },
    {
      key: 'warden',
      label: 'Warden IDS',
      icon: ShieldAlert,
      badge: status?.total_alerts || undefined,
      badgeTone: (status?.total_alerts ?? 0) > 0 ? 'nav-badge-alert' : undefined,
    },
    { key: 'siphon', label: 'Siphon Forensics', icon: Waves },
    { key: 'sonar', label: 'Sonar Scanner', icon: Crosshair },
    { key: 'arbiter', label: 'Arbiter Policy', icon: Sliders },
    {
      key: 'sentinel',
      label: 'Sentinel SOAR',
      icon: Shield,
      badge: status?.aegis_pending || undefined,
      badgeTone: (status?.aegis_pending ?? 0) > 0 ? 'nav-badge-warn' : undefined,
    },
  ];

  const opsNav: Array<{ key: NavKey; label: string; icon: typeof Activity }> = [
    { key: 'reports', label: 'Reports & Compliance', icon: FileBarChart2 },
    { key: 'sensors', label: 'Sensors & Agents', icon: Radar },
    { key: 'settings', label: 'Settings', icon: Settings },
  ];

  return (
    <div className="app-shell">
      <div
        className="sidebar-backdrop"
        data-open={mobileNavOpen}
        onClick={() => setMobileNavOpen(false)}
        aria-hidden="true"
      />
      <aside className="sidebar" data-open={mobileNavOpen}>
        <div className="sidebar-brand">
          <BrandMark size={22} />
          <span className="sidebar-brand-title">Ashwire</span>
          <span className="sidebar-brand-ver">v{status?.version || '2.0'}</span>
          <button
            type="button"
            className="btn btn-ghost btn-icon mobile-nav-close"
            onClick={() => setMobileNavOpen(false)}
            aria-label="Close navigation"
          >
            <X size={16} strokeWidth={1.5} />
          </button>
        </div>

        <nav className="nav-section" aria-label="Defense modules">
          <span className="nav-section-label">Defense</span>
          {primaryNav.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.key}
                type="button"
                className="nav-item"
                data-active={page === item.key}
                onClick={() => handleNavigate(item.key)}
              >
                <Icon size={16} strokeWidth={1.5} />
                <span>{item.label}</span>
                {item.badge !== undefined && (
                  <span className={`nav-badge ${item.badgeTone || ''}`}>{item.badge}</span>
                )}
              </button>
            );
          })}
        </nav>

        <nav className="nav-section" aria-label="Operations">
          <span className="nav-section-label">Operations</span>
          {opsNav.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.key}
                type="button"
                className="nav-item"
                data-active={page === item.key}
                onClick={() => handleNavigate(item.key)}
              >
                <Icon size={16} strokeWidth={1.5} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="sidebar-footer">
          <div className="engine-strip">
            <span className={`dot ${wsLive ? 'dot-signal' : 'dot-amber'}`} />
            <div style={{ minWidth: 0, flex: 1 }}>
              <div className="truncate" style={{ color: 'var(--ink-primary)', fontWeight: 500 }}>
                {wsLive ? 'Engine live' : 'Reconnecting'}
              </div>
              <div className="mono muted truncate" style={{ fontSize: 11 }}>
                {status?.lan_ip || 'local'} · up {formatUptime(status?.uptime_sec ?? 0)}
              </div>
            </div>
          </div>
        </div>
      </aside>

      <div className="workspace">
        <header className="topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="btn btn-icon mobile-nav-toggle"
              onClick={() => setMobileNavOpen((v) => !v)}
              aria-label="Toggle navigation"
            >
              <Menu size={16} strokeWidth={1.5} />
            </button>
            <span className="mono muted" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
              {status?.local_iface || 'eth0'} · {status?.network_range || 'LAN'}
            </span>
            {status?.demo_mode && <span className="badge badge-amber">Demo mode</span>}
            {status?.mitm_running && <span className="badge badge-amber">Active MITM</span>}
          </div>

          <div className="topbar-right">
            {isAdmin && page !== 'sentinel' && (status?.aegis_active ?? 0) > 0 && (
              <button
                type="button"
                className="btn btn-danger btn-sm"
                onClick={() => {
                  api
                    .post<{ reverted: number }>('/api/aegis/emergency-undo')
                    .then((r) => {
                      push(`Emergency undo reverted ${r.reverted} active actions`);
                      loadStatus();
                    })
                    .catch((err) => push(err.message, 'error'));
                }}
              >
                <OctagonX size={13} strokeWidth={1.6} />
                Undo active ({status!.aegis_active})
              </button>
            )}

            <button type="button" className="btn btn-sm" onClick={() => setAiOpen(true)}>
              <Bot size={14} strokeWidth={1.5} />
              AI Assistant
            </button>

            <span className="badge mono">
              {me.username}
              {me.role && me.role !== me.username ? ` · ${me.role}` : ''}
            </span>

            <button type="button" className="btn btn-ghost btn-sm" onClick={handleLogout} title="Sign out">
              <LogOut size={14} strokeWidth={1.5} />
            </button>
          </div>
        </header>

        <main className="page-content">
          {page === 'overview' && (
            <OverviewPage status={status} isAdmin={isAdmin} onNavigate={handleNavigate} />
          )}
          {page === 'warden' && <WardenPage isAdmin={isAdmin} />}
          {page === 'siphon' && <SiphonPage isAdmin={isAdmin} initialFilter={siphonFilter} />}
          {page === 'sonar' && <SonarPage isAdmin={isAdmin} initialTarget={sonarTarget} />}
          {page === 'arbiter' && <ArbiterPage isAdmin={isAdmin} />}
          {page === 'sentinel' && <SentinelPage isAdmin={isAdmin} />}
          {page === 'reports' && <ReportsPage />}
          {page === 'sensors' && <SensorsPage isAdmin={isAdmin} />}
          {page === 'settings' && <SettingsPage status={status} isAdmin={isAdmin} />}
        </main>
      </div>

      <AiDrawer open={aiOpen} onOpenChange={setAiOpen} isAdmin={isAdmin} />
    </div>
  );
}
