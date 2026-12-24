import { useCallback, useEffect, useState } from 'react';
import { Bot, LogOut, Settings } from 'lucide-react';
import { api, setCsrfToken } from './lib/api';
import { ashWs } from './lib/ws';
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

export function App() {
  const { push } = useToast();
  const [me, setMe] = useState<AuthMe | null>(null);
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [wsLive, setWsLive] = useState(false);
  const [clock, setClock] = useState(() =>
    new Date().toLocaleTimeString('en-GB', { hour12: false }),
  );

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
    const ct = window.setInterval(() => {
      setClock(new Date().toLocaleTimeString('en-GB', { hour12: false }));
    }, 1000);
    return () => window.clearInterval(ct);
  }, [loadAuth]);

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
  }

  function handleAskAi(prompt?: string) {
    if (prompt) setAiSeedPrompt(prompt);
    setAiOpen(true);
  }

  async function toggleMonitoring() {
    const active = (status?.capture_mode ?? 0) > 0;
    try {
      await api.post(active ? '/api/siphon/stop' : '/api/siphon/start', {});
      push(active ? 'Packet monitoring stopped' : 'Packet monitoring started');
      loadStatus();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Unable to toggle capture', 'error');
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
          <BrandMark size={28} />
          <span className="mono">Connecting to Ashwire engine...</span>
        </div>
      </div>
    );
  }

  if (!me.authenticated || me.setup_required) {
    return <AuthGate me={me} onAuthenticated={loadAuth} />;
  }

  const isAdmin = me.role === 'admin';
  const monitoring = (status?.capture_mode ?? 0) > 0 || Boolean(status?.demo_mode);

  const navTabs: Array<{ key: NavKey; label: string; dotTone?: 'ember' | 'amber' }> = [
    { key: 'dashboard', label: 'DASHBOARD' },
    { key: 'atlas', label: 'ATLAS' },
    { key: 'warden', label: 'WARDEN', dotTone: (status?.total_alerts ?? 0) > 0 ? 'ember' : undefined },
    { key: 'sensors', label: 'SENSORS' },
    { key: 'siphon', label: 'SIPHON' },
    { key: 'sonar', label: 'SONAR' },
    { key: 'arbiter', label: 'ARBITER' },
    {
      key: 'aegis',
      label: 'AEGIS',
      dotTone: (status?.aegis_pending ?? 0) > 0 || (status?.aegis_active ?? 0) > 0 ? 'amber' : undefined,
    },
    { key: 'dossier', label: 'DOSSIER' },
  ];

  return (
    <div className="console-shell">
      <header className="hud-bar">
        <div className="hud-left">
          <button
            type="button"
            className="hud-brand"
            onClick={() => setPage('dashboard')}
            title="Ashwire Network Defense Console"
          >
            <BrandMark size={28} />
            <span className="hud-wordmark">ASHWIRE</span>
          </button>

          <nav className="hud-nav" aria-label="Primary modules">
            {navTabs.map((t) => (
              <button
                key={t.key}
                type="button"
                className="hud-tab"
                data-active={page === t.key}
                onClick={() => setPage(t.key)}
              >
                <span>{t.label}</span>
                {t.dotTone && <span className={`dot dot-${t.dotTone}`} />}
              </button>
            ))}
          </nav>
        </div>

        <div className="hud-right">
          <span className="hud-monitor-pill">
            <span className={`dot ${monitoring ? 'dot-ember' : wsLive ? 'dot-signal' : ''}`} />
            <span>{monitoring ? 'Monitoring' : 'Standby'}</span>
          </span>

          {isAdmin && (
            <button
              type="button"
              className={`btn btn-sm ${monitoring ? 'btn-ember' : 'btn-white'}`}
              style={{ height: 28, padding: '0 14px' }}
              onClick={toggleMonitoring}
            >
              {monitoring ? 'Stop' : 'Start'}
            </button>
          )}

          <button
            type="button"
            className={`btn btn-sm ${page === 'settings' ? 'btn-amber' : ''}`}
            style={{ height: 28 }}
            onClick={() => setPage('settings')}
          >
            <Settings size={13} strokeWidth={1.6} />
            Settings
          </button>

          <span className="hud-clock">
            <span className="dot dot-amber" />
            {clock}
          </span>

          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={handleLogout}
            title={`Signed in as ${me.username} (${me.role}) — Sign out`}
            aria-label="Sign out"
          >
            <LogOut size={14} strokeWidth={1.6} />
          </button>
        </div>
      </header>

      <main className="console-main">
        {page === 'dashboard' && (
          <OverviewPage status={status} isAdmin={isAdmin} onNavigate={handleNavigate} />
        )}
        {page === 'atlas' && (
          <AtlasPage status={status} onNavigate={handleNavigate} />
        )}
        {page === 'warden' && (
          <WardenPage isAdmin={isAdmin} onNavigate={handleNavigate} onAskAi={handleAskAi} />
        )}
        {page === 'sensors' && <SensorsPage isAdmin={isAdmin} />}
        {page === 'siphon' && (
          <SiphonPage isAdmin={isAdmin} initialFilter={siphonFilter} />
        )}
        {page === 'sonar' && (
          <SonarPage isAdmin={isAdmin} initialTarget={sonarTarget} />
        )}
        {page === 'arbiter' && <ArbiterPage isAdmin={isAdmin} />}
        {page === 'aegis' && <SentinelPage isAdmin={isAdmin} />}
        {page === 'dossier' && (
          <ReportsPage
            initialTarget={dossierTarget}
            onNavigate={handleNavigate}
            onAskAi={handleAskAi}
          />
        )}
        {page === 'settings' && <SettingsPage status={status} isAdmin={isAdmin} />}
      </main>

      <button
        type="button"
        className="ai-edge-tab"
        onClick={() => setAiOpen(true)}
        title="Open AI Security Analyst"
      >
        <Bot size={14} strokeWidth={1.6} color="var(--amber)" />
        <span>AI</span>
      </button>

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
