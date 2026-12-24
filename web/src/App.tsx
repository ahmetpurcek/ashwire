import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Bot,
  Crosshair,
  FileBarChart2,
  Globe,
  LogOut,
  Menu,
  Play,
  Radar,
  Settings,
  Shield,
  ShieldAlert,
  Sliders,
  Square,
  Waves,
  X,
} from 'lucide-react';
import { api, setCsrfToken } from './lib/api';
import { ashWs } from './lib/ws';
import { formatNum, formatUptime } from './lib/format';
import type { AuthMe, SystemStatus } from './lib/types';
import { BrandMark } from './components/BrandMark';
import { AuthGate } from './components/AuthGate';
import { AiDrawer } from './components/AiDrawer';
import { useToast } from './components/ToastContext';
import { OverviewPage } from './pages/OverviewPage';
import { AtlasPage } from './pages/AtlasPage';
import { WardenPage } from './pages/WardenPage';
import { SensorsPage } from './pages/SensorsPage';
import { SiphonPage } from './pages/SiphonPage';
import { SonarPage } from './pages/SonarPage';
import { ArbiterPage } from './pages/ArbiterPage';
import { SentinelPage } from './pages/SentinelPage';
import { ReportsPage } from './pages/ReportsPage';
import { SettingsPage } from './pages/SettingsPage';

export type NavKey =
  | 'dashboard'
  | 'atlas'
  | 'warden'
  | 'sensors'
  | 'siphon'
  | 'sonar'
  | 'arbiter'
  | 'aegis'
  | 'dossier'
  | 'settings';

const PAGE_TITLES: Record<NavKey, string> = {
  dashboard: 'Dashboard',
  atlas: 'ATLAS Topology',
  warden: 'WARDEN Intrusion Detection',
  siphon: 'SIPHON Packet Forensics',
  sonar: 'SONAR Port & CVE Scanner',
  arbiter: 'ARBITER Traffic Policy',
  aegis: 'AEGIS Autonomous Response',
  dossier: 'DOSSIER Security Reports',
  sensors: 'Sensors & 1-Click Deployment',
  settings: 'Settings & Security',
};

export function App() {
  const { push } = useToast();
  const [me, setMe] = useState<AuthMe | null>(null);
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [wsLive, setWsLive] = useState(false);
  const [clock, setClock] = useState(() => new Date().toLocaleTimeString('en-GB', { hour12: false }));
  const [mobileOpen, setMobileOpen] = useState(false);

  const [page, setPage] = useState<NavKey>('dashboard');
  const [siphonFilter, setSiphonFilter] = useState('');
  const [sonarTarget, setSonarTarget] = useState('');
  const [dossierTarget, setDossierTarget] = useState('');
  const [aiOpen, setAiOpen] = useState(false);
  const [aiSeedPrompt, setAiSeedPrompt] = useState('');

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
    const ct = window.setInterval(() => setClock(new Date().toLocaleTimeString('en-GB', { hour12: false })), 1000);
    return () => window.clearInterval(ct);
  }, [loadAuth]);

  useEffect(() => {
    if (!mobileOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMobileOpen(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [mobileOpen]);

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
                capture_mode: ev.data.capture_mode ?? prev.capture_mode,
              }
            : prev,
        );
      }
    });
    const t = window.setInterval(loadStatus, 8000);
    return () => {
      window.clearInterval(t);
      unsubStatus();
      unsubEv();
    };
  }, [me?.authenticated, loadStatus]);

  function handleNavigate(next: NavKey, param?: string) {
    if (next === 'siphon' && param) setSiphonFilter(param);
    if (next === 'sonar' && param) setSonarTarget(param);
    if (next === 'dossier' && param) setDossierTarget(param);
    setPage(next);
    setMobileOpen(false);
  }

  function handleAskAi(prompt?: string) {
    if (prompt) setAiSeedPrompt(prompt);
    setAiOpen(true);
  }

  async function toggleMonitoring() {
    const active = (status?.capture_mode ?? 0) > 0;
    try {
      await api.post(active ? '/api/siphon/stop' : '/api/siphon/start', {});
      push(active ? 'Monitoring stopped' : 'Live packet monitoring started');
      loadStatus();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Unable to toggle monitoring', 'error');
    }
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
        <div style={{ display: 'flex', alignItems: 'center', gap: 12, color: 'var(--ink-muted)' }}>
          <BrandMark size={30} />
          <span className="mono">Connecting to Ashwire engine...</span>
        </div>
      </div>
    );
  }

  if (!me.authenticated || me.setup_required) {
    return <AuthGate me={me} onAuthenticated={loadAuth} />;
  }

  const isAdmin = me.role === 'admin';
  const capturing = (status?.capture_mode ?? 0) > 0;
  const monitoring = capturing || Boolean(status?.demo_mode);

  const monitorNav: Array<{ key: NavKey; label: string; icon: typeof Activity; count?: number; countTone?: string }> = [
    { key: 'dashboard', label: 'Dashboard', icon: Activity },
    { key: 'atlas', label: 'ATLAS Topology', icon: Globe },
    {
      key: 'warden',
      label: 'Warden IDS',
      icon: ShieldAlert,
      count: status?.total_alerts || undefined,
      countTone: (status?.total_alerts ?? 0) > 0 ? 'nav-count-ember' : undefined,
    },
    { key: 'siphon', label: 'Siphon Forensics', icon: Waves },
  ];

  const controlNav: Array<{ key: NavKey; label: string; icon: typeof Activity; count?: number; countTone?: string }> = [
    { key: 'sonar', label: 'Sonar Scanner', icon: Crosshair },
    { key: 'arbiter', label: 'Arbiter Policy', icon: Sliders },
    {
      key: 'aegis',
      label: 'Aegis SOAR',
      icon: Shield,
      count: status?.aegis_pending || undefined,
      countTone: (status?.aegis_pending ?? 0) > 0 ? 'nav-count-amber' : undefined,
    },
  ];

  const opsNav: Array<{ key: NavKey; label: string; icon: typeof Activity }> = [
    { key: 'dossier', label: 'Dossier Reports', icon: FileBarChart2 },
    { key: 'sensors', label: 'Sensors & Agents', icon: Radar },
    { key: 'settings', label: 'Settings', icon: Settings },
  ];

  return (
    <div className="app-shell">
      <div className="mobile-backdrop" data-open={mobileOpen} onClick={() => setMobileOpen(false)} aria-hidden="true" />

      {/* Left Brand Navigation Sidebar */}
      <aside className="nav-sidebar" data-open={mobileOpen}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <button type="button" className="nav-brand" onClick={() => handleNavigate('dashboard')}>
            <BrandMark size={30} />
            <div className="nav-brand-text">
              <span className="nav-wordmark">ASHWIRE</span>
              <span className="nav-tagline">v{status?.version || '2.0'} · LAN Defense</span>
            </div>
          </button>
          <button
            type="button"
            className="btn btn-ghost btn-icon mobile-menu-close"
            onClick={() => setMobileOpen(false)}
            aria-label="Close navigation"
          >
            <X size={15} />
          </button>
        </div>

        <nav className="nav-group" aria-label="Detection">
          <span className="nav-group-label">Monitor &amp; Detect</span>
          {monitorNav.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.key}
                type="button"
                className="nav-link"
                data-active={page === item.key}
                onClick={() => handleNavigate(item.key)}
              >
                <Icon size={15} strokeWidth={1.6} />
                <span>{item.label}</span>
                {item.count !== undefined && <span className={`nav-count ${item.countTone || ''}`}>{item.count}</span>}
              </button>
            );
          })}
        </nav>

        <nav className="nav-group" aria-label="Defense">
          <span className="nav-group-label">Scan &amp; Respond</span>
          {controlNav.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.key}
                type="button"
                className="nav-link"
                data-active={page === item.key}
                onClick={() => handleNavigate(item.key)}
              >
                <Icon size={15} strokeWidth={1.6} />
                <span>{item.label}</span>
                {item.count !== undefined && <span className={`nav-count ${item.countTone || ''}`}>{item.count}</span>}
              </button>
            );
          })}
        </nav>

        <nav className="nav-group" aria-label="Operations">
          <span className="nav-group-label">Operations</span>
          {opsNav.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.key}
                type="button"
                className="nav-link"
                data-active={page === item.key}
                onClick={() => handleNavigate(item.key)}
              >
                <Icon size={15} strokeWidth={1.6} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="nav-footer">
          <div className="engine-card">
            <div className="kv-row">
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontWeight: 500 }}>
                <span className={`dot ${monitoring ? 'dot-signal' : wsLive ? 'dot-amber' : ''}`} />
                {monitoring ? 'Engine active' : 'Engine standby'}
              </span>
              <span className="mono muted" style={{ fontSize: 10.5 }}>
                up {formatUptime(status?.uptime_sec ?? 0)}
              </span>
            </div>
            <div className="mono muted truncate" style={{ fontSize: 11 }}>
              {status?.local_iface || 'eth0'} · {status?.network_range || status?.lan_ip || 'LAN'}
            </div>
            <div className="mono muted" style={{ fontSize: 10.5 }}>
              {formatNum(status?.packets_processed ?? 0)} pkts · {status?.device_count ?? 0} hosts
            </div>
          </div>

          <div className="kv-row" style={{ padding: '0 4px' }}>
            <span className="mono secondary" style={{ fontSize: 11.5 }}>
              {me.username}
              {me.role && me.role !== me.username ? ` · ${me.role}` : ''}
            </span>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={handleLogout}
              title="Sign out"
              aria-label="Sign out"
            >
              <LogOut size={13} strokeWidth={1.6} />
              Sign out
            </button>
          </div>
        </div>
      </aside>

      {/* Right Main Column */}
      <div className="app-main">
        <header className="topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="btn btn-icon mobile-menu-btn"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation"
            >
              <Menu size={16} />
            </button>
            <span className="topbar-title">{PAGE_TITLES[page]}</span>
            <span className="topbar-meta">
              <span>{status?.local_iface || 'eth0'}</span>
              <span>·</span>
              <span>{status?.network_range || 'LAN'}</span>
              {status?.demo_mode && <span className="pill pill-amber">Demo</span>}
              {status?.mitm_running && <span className="pill pill-amber">MITM Active</span>}
            </span>
          </div>

          <div className="topbar-right">
            {isAdmin &&
              (status?.demo_mode ? (
                <span className="pill pill-amber" style={{ height: 26 }}>
                  <span className="dot dot-amber" />
                  Demo Live Feed
                </span>
              ) : (
                <button
                  type="button"
                  className={`btn btn-sm ${capturing ? 'btn-ember' : 'btn-white'}`}
                  style={{ height: 28, padding: '0 12px' }}
                  onClick={toggleMonitoring}
                >
                  {capturing ? <Square size={11} /> : <Play size={11} />}
                  {capturing ? 'Stop Monitoring' : 'Start Monitoring'}
                </button>
              ))}

            <button
              type="button"
              className="btn btn-sm btn-amber"
              style={{ height: 28 }}
              onClick={() => setAiOpen(true)}
            >
              <Bot size={13} strokeWidth={1.6} />
              AI Analyst
            </button>

            <span className="hud-clock">
              <span className="dot dot-amber" />
              {clock}
            </span>
          </div>
        </header>

        <main className="page-viewport">
          {page === 'dashboard' && <OverviewPage status={status} isAdmin={isAdmin} onNavigate={handleNavigate} />}
          {page === 'atlas' && <AtlasPage status={status} isAdmin={isAdmin} onNavigate={handleNavigate} />}
          {page === 'warden' && <WardenPage isAdmin={isAdmin} onNavigate={handleNavigate} onAskAi={handleAskAi} />}
          {page === 'sensors' && <SensorsPage isAdmin={isAdmin} />}
          {page === 'siphon' && <SiphonPage isAdmin={isAdmin} initialFilter={siphonFilter} />}
          {page === 'sonar' && <SonarPage isAdmin={isAdmin} initialTarget={sonarTarget} />}
          {page === 'arbiter' && <ArbiterPage isAdmin={isAdmin} />}
          {page === 'aegis' && <SentinelPage isAdmin={isAdmin} />}
          {page === 'dossier' && (
            <ReportsPage initialTarget={dossierTarget} onNavigate={handleNavigate} onAskAi={handleAskAi} />
          )}
          {page === 'settings' && <SettingsPage status={status} isAdmin={isAdmin} />}
        </main>
      </div>

      <AiDrawer
        open={aiOpen}
        onOpenChange={setAiOpen}
        isAdmin={isAdmin}
        initialPrompt={aiSeedPrompt}
        onConsumedPrompt={() => setAiSeedPrompt('')}
      />
    </div>
  );
}
