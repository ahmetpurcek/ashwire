import { Suspense, lazy, useCallback, useEffect, useState } from 'react';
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
import { ashWs, type WsChannel } from './lib/ws';
import { readRoute, routeHash, type Route } from './lib/route';
import { formatNum, formatUptime } from './lib/format';
import type { AuthMe, SystemStatus } from './lib/types';
import { BrandMark } from './components/BrandMark';
import { AuthGate } from './components/AuthGate';
import { AiDrawer } from './components/AiDrawer';
import { RestoreNotice } from './components/RestoreNotice';
import { REDIRECT_RISK, devicesText, useConfirm } from './components/ConfirmContext';
import { useToast } from './components/ToastContext';
import { OverviewPage } from './pages/OverviewPage';

const AtlasPage = lazy(() => import('./pages/AtlasPage').then((m) => ({ default: m.AtlasPage })));
const WardenPage = lazy(() => import('./pages/WardenPage').then((m) => ({ default: m.WardenPage })));
const SensorsPage = lazy(() => import('./pages/SensorsPage').then((m) => ({ default: m.SensorsPage })));
const SiphonPage = lazy(() => import('./pages/SiphonPage').then((m) => ({ default: m.SiphonPage })));
const SonarPage = lazy(() => import('./pages/SonarPage').then((m) => ({ default: m.SonarPage })));
const ArbiterPage = lazy(() => import('./pages/ArbiterPage').then((m) => ({ default: m.ArbiterPage })));
const AegisPage = lazy(() => import('./pages/AegisPage').then((m) => ({ default: m.AegisPage })));
const ReportsPage = lazy(() => import('./pages/ReportsPage').then((m) => ({ default: m.ReportsPage })));
const SettingsPage = lazy(() => import('./pages/SettingsPage').then((m) => ({ default: m.SettingsPage })));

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
  const confirm = useConfirm();
  const [me, setMe] = useState<AuthMe | null>(null);
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [wsLive, setWsLive] = useState(false);
  const [clock, setClock] = useState(() => new Date().toLocaleTimeString('en-GB', { hour12: false }));
  const [mobileOpen, setMobileOpen] = useState(false);

  const [{ page, param }, setRoute] = useState<Route>(readRoute);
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
    const onHash = () => setRoute(readRoute());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  useEffect(() => {
    document.title = `${PAGE_TITLES[page]} · Ashwire`;
  }, [page]);

  useEffect(() => {
    if (!me?.authenticated) return;
    const chs: WsChannel[] = ['alerts', 'devices', 'aegis_events', 'system_metrics'];
    if (page === 'siphon') chs.push('siphon_live');
    else if (page === 'atlas') chs.push('atlas_pulses');
    else if (page === 'sonar') chs.push('sonar_progress');
    ashWs.setChannels(chs);
  }, [me?.authenticated, page]);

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
                open_alerts: ev.data.open_alerts ?? prev.open_alerts,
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
    const hash = routeHash(next, param);
    if (window.location.hash === hash) setRoute({ page: next, param: param ?? '' });
    else window.location.hash = hash;
    setMobileOpen(false);
  }

  function handleAskAi(prompt?: string) {
    if (prompt) setAiSeedPrompt(prompt);
    setAiOpen(true);
  }

  /** Starting redirects traffic only when Settings say so, and then not without asking. */
  async function confirmStart() {
    const n = status?.redirect_candidates ?? 0;
    if (status?.capture_policy !== 'redirect' || status.demo_mode || n === 0) return true;
    return confirm({
      title: `Start monitoring and redirect ${devicesText(n)}?`,
      description: `All watched devices without an agent. ${REDIRECT_RISK}`,
      confirmLabel: 'Start and redirect',
      danger: true,
    });
  }

  async function toggleMonitoring() {
    const active = (status?.capture_mode ?? 0) > 0;
    if (!active && !(await confirmStart())) return;
    try {
      const { message } = await api.post<{ message?: string }>(active ? '/api/siphon/stop' : '/api/siphon/start', {});
      push(active ? 'Monitoring stopped' : message || 'Monitoring started');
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
        <div className="app-boot-card">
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
      count: status?.open_alerts || undefined,
      countTone: (status?.open_alerts ?? 0) > 0 ? 'nav-count-ember' : undefined,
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

  const opsNav: Array<{ key: NavKey; label: string; icon: typeof Activity; count?: number }> = [
    { key: 'dossier', label: 'Dossier Reports', icon: FileBarChart2 },
    { key: 'sensors', label: 'Sensors & Agents', icon: Radar },
    { key: 'settings', label: 'Settings', icon: Settings },
  ];

  return (
    <div className="app-shell">
      <div
        className="mobile-backdrop"
        data-open={mobileOpen}
        onClick={() => setMobileOpen(false)}
        aria-hidden="true"
      />

      {/* Left Brand Navigation Sidebar */}
      <aside className="nav-sidebar" data-open={mobileOpen}>
        <div className="nav-header">
          <button type="button" className="nav-brand" onClick={() => handleNavigate('dashboard')}>
            <BrandMark size={28} />
            <div className="nav-brand-text">
              <span className="nav-wordmark">Ashwire</span>
              <span className="nav-tagline">v{status?.version || '2.0'} · LAN defense</span>
            </div>
          </button>
          <button
            type="button"
            className="btn btn-ghost btn-icon mobile-menu-close"
            onClick={() => setMobileOpen(false)}
            aria-label="Close navigation"
          >
            <X size={16} strokeWidth={1.5} aria-hidden="true" />
          </button>
        </div>

        <nav className="nav-group" aria-label="Detection">
          <span className="nav-group-label">Monitor &amp; detect</span>
          {monitorNav.map((item) => {
            const Icon = item.icon;
            const active = page === item.key;
            return (
              <button
                key={item.key}
                type="button"
                className="nav-link"
                data-active={active}
                aria-current={active ? 'page' : undefined}
                onClick={() => handleNavigate(item.key)}
              >
                <Icon size={16} strokeWidth={1.5} aria-hidden="true" />
                <span>{item.label}</span>
                {item.count !== undefined && <span className={`nav-count ${item.countTone || ''}`}>{item.count}</span>}
              </button>
            );
          })}
        </nav>

        <nav className="nav-group" aria-label="Defense">
          <span className="nav-group-label">Scan &amp; respond</span>
          {controlNav.map((item) => {
            const Icon = item.icon;
            const active = page === item.key;
            return (
              <button
                key={item.key}
                type="button"
                className="nav-link"
                data-active={active}
                aria-current={active ? 'page' : undefined}
                onClick={() => handleNavigate(item.key)}
              >
                <Icon size={16} strokeWidth={1.5} aria-hidden="true" />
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
            const active = page === item.key;
            return (
              <button
                key={item.key}
                type="button"
                className="nav-link"
                data-active={active}
                aria-current={active ? 'page' : undefined}
                onClick={() => handleNavigate(item.key)}
              >
                <Icon size={16} strokeWidth={1.5} aria-hidden="true" />
                <span>{item.label}</span>
                {item.count !== undefined && <span className="nav-count nav-count-ember">{item.count}</span>}
              </button>
            );
          })}
        </nav>

        <div className="nav-footer">
          <div className="engine-card">
            <div className="kv-row">
              <span className="engine-status-row">
                <span className={`dot ${monitoring ? 'dot-signal' : wsLive ? 'dot-amber' : ''}`} aria-hidden="true" />
                {monitoring ? 'Engine active' : 'Engine standby'}
              </span>
              <span className="mono muted engine-uptime">up {formatUptime(status?.uptime_sec ?? 0)}</span>
            </div>
            <div className="mono muted truncate engine-meta-line">
              {status?.local_iface || 'eth0'} · {status?.network_range || status?.lan_ip || 'LAN'}
            </div>
            <div className="mono muted engine-stats-line">
              {formatNum(status?.packets_processed ?? 0)} pkts · {status?.device_count ?? 0} hosts
            </div>
          </div>

          <div className="kv-row nav-user-row">
            <a className="mono secondary nav-user-name" href="#/settings/access" title="My account">
              {me.username}
              {me.role && me.role !== me.username ? ` · ${me.role}` : ''}
            </a>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={handleLogout}
              title="Sign out"
              aria-label="Sign out"
            >
              <LogOut size={13} strokeWidth={1.6} aria-hidden="true" />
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
              <Menu size={16} aria-hidden="true" />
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
                <span className="pill pill-amber topbar-demo-pill">
                  <span className="dot dot-amber" aria-hidden="true" />
                  Demo<span className="topbar-btn-label"> live feed</span>
                </span>
              ) : (
                <button
                  type="button"
                  className={`btn btn-sm topbar-action-btn ${capturing ? 'btn-ember' : 'btn-white'}`}
                  onClick={toggleMonitoring}
                >
                  {capturing ? <Square size={11} aria-hidden="true" /> : <Play size={11} aria-hidden="true" />}
                  {capturing ? 'Stop' : 'Start'}
                  <span className="topbar-btn-label">monitoring</span>
                </button>
              ))}

            <button
              type="button"
              className="btn btn-sm topbar-action-btn"
              onClick={() => setAiOpen(true)}
              aria-label="AI Analyst"
            >
              <Bot size={14} strokeWidth={1.5} aria-hidden="true" />
              <span className="topbar-btn-label">AI Analyst</span>
            </button>

            <span className="hud-clock" aria-label="Local console time">
              <span className={`dot ${wsLive ? 'dot-primary' : 'dot-amber'}`} aria-hidden="true" />
              {clock}
            </span>
          </div>
        </header>

        <main className="page-viewport">
          <RestoreNotice report={status?.restore} uptimeSec={status?.uptime_sec ?? 0} />
          <div key={page} className="page-stage-view">
            <Suspense fallback={<div className="panel muted">Loading view...</div>}>
              {page === 'dashboard' && <OverviewPage status={status} isAdmin={isAdmin} onNavigate={handleNavigate} />}
              {page === 'atlas' && <AtlasPage status={status} isAdmin={isAdmin} onNavigate={handleNavigate} />}
              {page === 'warden' && <WardenPage isAdmin={isAdmin} param={param} onNavigate={handleNavigate} onAskAi={handleAskAi} />}
              {page === 'sensors' && <SensorsPage isAdmin={isAdmin} />}
              {page === 'siphon' && <SiphonPage status={status} isAdmin={isAdmin} initialFilter={param} confirmStart={confirmStart} />}
              {page === 'sonar' && <SonarPage isAdmin={isAdmin} initialTarget={param} />}
              {page === 'arbiter' && <ArbiterPage isAdmin={isAdmin} />}
              {page === 'aegis' && <AegisPage isAdmin={isAdmin} />}
              {page === 'dossier' && (
                <ReportsPage isAdmin={isAdmin} initialTarget={param} onNavigate={handleNavigate} onAskAi={handleAskAi} />
              )}
              {page === 'settings' && <SettingsPage status={status} isAdmin={isAdmin} me={me} param={param} onAccountChanged={loadAuth} />}
            </Suspense>
          </div>
        </main>
      </div>

      <AiDrawer
        open={aiOpen}
        onOpenChange={setAiOpen}
        isAdmin={isAdmin}
        activeTab={page}
        selectedIp={param && /^[0-9a-fA-F:.]+$/.test(param) && !/^\d+$/.test(param) ? param : ''}
        onNavigate={handleNavigate}
        initialPrompt={aiSeedPrompt}
        onConsumedPrompt={() => setAiSeedPrompt('')}
      />
    </div>
  );
}
