import { Suspense, lazy, useCallback, useEffect, useMemo, useState } from 'react';
import { Activity, HeartPulse, Keyboard, LogOut, Menu, Play, Search, Sparkles, Square, Undo2, User } from 'lucide-react';
import { ApiError, api, setCsrfToken, setServerTime } from './lib/api';
import { useDeviceActions } from './lib/actions';
import { useInterventions, useLive } from './lib/live';
import { ashWs, type WsChannel } from './lib/ws';
import { OpenDevice, type DeviceTab } from './lib/openDevice';
import { readRoute, routeHash, type Route } from './lib/route';
import type { AuthMe, SystemStatus } from './lib/types';
import { BrandMark } from './components/BrandMark';
import { AuthGate } from './components/AuthGate';
import { AiDrawer } from './components/AiDrawer';
import { DevicePanel } from './components/DevicePanel';
import { RestoreNotice } from './components/RestoreNotice';
import { PageGuard, Skeleton } from './components/State';
import { REDIRECT_RISK, devicesText, useConfirm } from './components/ConfirmContext';
import { useToast } from './components/ToastContext';
import { Interventions } from './shell/Interventions';
import { Nav } from './shell/Nav';
import { Palette, type Command } from './shell/Palette';
import { PAGES } from './shell/pages';
import { ShortcutHelp, useShortcuts } from './shell/Shortcuts';
import { StatusStrip, useExtras } from './shell/StatusStrip';
import { SystemHealth } from './shell/SystemHealth';
import { DashboardPage } from './pages/DashboardPage';

const AtlasPage = lazy(() => import('./pages/AtlasPage').then((m) => ({ default: m.AtlasPage })));
const WardenPage = lazy(() => import('./pages/WardenPage').then((m) => ({ default: m.WardenPage })));
const SensorsPage = lazy(() => import('./pages/SensorsPage').then((m) => ({ default: m.SensorsPage })));
const SiphonPage = lazy(() => import('./pages/SiphonPage').then((m) => ({ default: m.SiphonPage })));
const SonarPage = lazy(() => import('./pages/SonarPage').then((m) => ({ default: m.SonarPage })));
const ArbiterPage = lazy(() => import('./pages/ArbiterPage').then((m) => ({ default: m.ArbiterPage })));
const AegisPage = lazy(() => import('./pages/AegisPage').then((m) => ({ default: m.AegisPage })));
const DossierPage = lazy(() => import('./pages/DossierPage').then((m) => ({ default: m.DossierPage })));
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

export function App() {
  const { push } = useToast();
  const confirm = useConfirm();
  const [me, setMe] = useState<AuthMe | null>(null);
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [wsLive, setWsLive] = useState(false);

  const [{ page, param, device }, setRoute] = useState<Route>(readRoute);
  const [deviceTab, setDeviceTab] = useState<DeviceTab>('overview');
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
    api
      .get<SystemStatus>('/api/system/status')
      .then((s) => {
        setStatus(s);
        if (s.restore?.started_ts) setServerTime(s.restore.started_ts + s.uptime_sec);
      })
      .catch((e) => {
        /* The session has ended: ask to sign in, and do not say that Ashwire is gone. */
        if (e instanceof ApiError && e.status === 401) loadAuth();
      });
  }, [loadAuth]);

  useEffect(() => {
    loadAuth();
  }, [loadAuth]);

  useEffect(() => {
    const onHash = () => setRoute(readRoute());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  useEffect(() => {
    document.title = `${PAGES[page].name} | Ashwire`;
  }, [page]);

  useEffect(() => {
    if (!me?.authenticated) return;
    const chs: WsChannel[] = ['alerts', 'devices', 'aegis_events', 'system_metrics', 'sonar_progress'];
    if (page === 'siphon') chs.push('siphon_live');
    ashWs.setChannels(chs);
  }, [me?.authenticated, page]);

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
    if (window.location.hash === hash) setRoute({ page: next, param: param ?? '', device: '' });
    else window.location.hash = hash;
  }

  const openDevice = useCallback((ip: string, tab: DeviceTab = 'overview') => {
    const now = readRoute();
    setDeviceTab(tab);
    window.location.hash = routeHash(now.page, now.param, ip);
  }, []);
  const closeDevice = useCallback(() => {
    const now = readRoute();
    window.location.hash = routeHash(now.page, now.param);
  }, []);

  function handleAskAi(prompt?: string) {
    if (typeof prompt === 'string') setAiSeedPrompt(prompt);   /* a button hands over its click */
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
      <div className="boot">
        <div className="app-boot-card">
          <BrandMark size={30} />
          <span>Connecting to Ashwire</span>
        </div>
      </div>
    );
  }

  if (!me.authenticated || me.setup_required) {
    return <AuthGate me={me} onAuthenticated={loadAuth} />;
  }

  const isAdmin = me.role === 'admin';
  return (
    <OpenDevice.Provider value={openDevice}>
      <Shell
        me={me}
        status={status}
        wsLive={wsLive}
        page={page}
        param={param}
        device={device}
        isAdmin={isAdmin}
        onGo={handleNavigate}
        onAi={handleAskAi}
        onSignOut={handleLogout}
        onToggleMonitoring={toggleMonitoring}
        side={
          device && (
            <DevicePanel
              ip={device}
              tab={deviceTab}
              onTab={setDeviceTab}
              status={status}
              isAdmin={isAdmin}
              onClose={closeDevice}
              onGo={handleNavigate}
              onAskAi={handleAskAi}
            />
          )
        }
      >
        <RestoreNotice report={status?.restore} uptimeSec={status?.uptime_sec ?? 0} />
        <div key={page} className="page-stage-view">
          <PageGuard>
            <Suspense fallback={<Skeleton />}>
              {page === 'dashboard' && <DashboardPage status={status} isAdmin={isAdmin} current={device} onGo={handleNavigate} />}
              {page === 'atlas' && <AtlasPage status={status} isAdmin={isAdmin} current={device} onGo={handleNavigate} onCloseDevice={closeDevice} />}
              {page === 'warden' && <WardenPage isAdmin={isAdmin} device={device} onNavigate={handleNavigate} onAskAi={handleAskAi} />}
              {page === 'sensors' && <SensorsPage status={status} isAdmin={isAdmin} onNavigate={handleNavigate} />}
              {page === 'siphon' && <SiphonPage status={status} isAdmin={isAdmin} device={device} confirmStart={confirmStart} onNavigate={handleNavigate} />}
              {page === 'sonar' && <SonarPage status={status} isAdmin={isAdmin} onNavigate={handleNavigate} />}
              {page === 'arbiter' && <ArbiterPage isAdmin={isAdmin} onNavigate={handleNavigate} />}
              {page === 'aegis' && <AegisPage isAdmin={isAdmin} onNavigate={handleNavigate} />}
              {page === 'dossier' && (
                <DossierPage isAdmin={isAdmin} onNavigate={handleNavigate} onAskAi={handleAskAi} />
              )}
              {page === 'settings' && <SettingsPage status={status} isAdmin={isAdmin} me={me} param={param} onNavigate={handleNavigate} onAccountChanged={loadAuth} />}
            </Suspense>
          </PageGuard>
        </div>
        <AiDrawer
          open={aiOpen}
          onOpenChange={setAiOpen}
          isAdmin={isAdmin}
          activeTab={page}
          selectedIp={device ? device : param && /^[0-9a-fA-F:.]+$/.test(param) && !/^\d+$/.test(param) ? param : ''}
          onNavigate={handleNavigate}
          initialPrompt={aiSeedPrompt}
          onConsumedPrompt={() => setAiSeedPrompt('')}
        />
      </Shell>
    </OpenDevice.Provider>
  );
}

/** Everything around a page. Mounted only while somebody is signed in. */
function Shell({
  me,
  status,
  wsLive,
  page,
  param,
  device,
  isAdmin,
  onGo,
  onAi,
  onSignOut,
  onToggleMonitoring,
  side,
  children,
}: {
  me: AuthMe;
  status: SystemStatus | null;
  wsLive: boolean;
  page: NavKey;
  param: string;
  device: string;
  isAdmin: boolean;
  onGo: (page: NavKey, param?: string) => void;
  onAi: () => void;
  onSignOut: () => void;
  onToggleMonitoring: () => void;
  /** stands next to the page, whichever it is */
  side: React.ReactNode;
  children: React.ReactNode;
}) {
  useLive();
  const extras = useExtras();
  const running = useInterventions();
  const { block, unblock, undo } = useDeviceActions();
  const [open, setOpen] = useState<'' | 'nav' | 'palette' | 'health' | 'running' | 'keys'>('');
  const only = (what: typeof open) => (o: boolean) => setOpen(o ? what : '');

  /* A short gap is normal, for example when the computer wakes up. */
  const [lostAt, setLostAt] = useState<Date | null>(null);
  useEffect(() => {
    if (wsLive) {
      setLostAt(null);
      return;
    }
    const since = new Date();
    const t = window.setTimeout(() => setLostAt(since), 4000);
    return () => window.clearTimeout(t);
  }, [wsLive]);

  useEffect(() => setOpen(''), [page, param, device]);

  useEffect(() => {
    if (open !== 'nav') return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen('');
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open]);

  const capturing = (status?.capture_mode ?? 0) > 0;
  const undoNext = () => {
    if (isAdmin && running[0] && !lostAt) void undo(running[0]);
  };
  useShortcuts({ palette: () => setOpen('palette'), help: () => setOpen('keys'), go: onGo, undo: undoNext });

  const commands = useMemo<Command[]>(() => {
    const c: Command[] = [];
    if (isAdmin && status && !status.demo_mode)
      c.push({ id: 'watch', label: capturing ? 'Stop monitoring' : 'Start monitoring', also: 'capture', icon: capturing ? Square : Play, run: onToggleMonitoring });
    c.push(
      { id: 'running', label: 'Running now', hint: `${running.length} blocks and limits`, also: 'undo block limit', icon: Undo2, run: () => setOpen('running') },
      { id: 'ai', label: 'Ask the AI Analyst', icon: Sparkles, run: onAi },
      { id: 'health', label: 'System health', hint: 'Capture, storage, certificate, last start', also: 'version uptime', icon: HeartPulse, run: () => setOpen('health') },
      { id: 'keys', label: 'Keyboard', keys: '?', also: 'shortcuts', icon: Keyboard, run: () => setOpen('keys') },
      { id: 'me', label: 'My account', also: 'password two-step', icon: User, run: () => onGo('settings', 'account') },
      { id: 'out', label: 'Sign out', icon: LogOut, run: onSignOut },
    );
    return c;
  }, [isAdmin, status, capturing, running.length, onToggleMonitoring, onAi, onGo, onSignOut]);

  return (
    <div className="app-shell" data-offline={Boolean(lostAt)}>
      <div className="mobile-backdrop" data-open={open === 'nav'} onClick={() => setOpen('')} aria-hidden="true" />
      <Nav page={page} status={status} me={me} open={open === 'nav'} onClose={() => setOpen('')} onGo={onGo} onAi={onAi} onSignOut={onSignOut} />

      <div className="app-main">
        <header className="topbar">
          <button type="button" className="btn btn-icon mobile-only" onClick={() => setOpen('nav')} aria-label="Open navigation">
            <Menu size={17} aria-hidden="true" />
          </button>
          <h1 className="topbar-title">
            {PAGES[page].name}
            {PAGES[page].about && <small>{PAGES[page].about}</small>}
          </h1>
          <button type="button" className="find glass" onClick={() => setOpen('palette')}>
            <Search size={16} strokeWidth={1.8} aria-hidden="true" />
            <span>Find a device, alert or action</span>
            <kbd>Ctrl K</kbd>
          </button>
          <StatusStrip status={status} extras={extras} live={!lostAt} onOpen={() => setOpen('health')} />
          {isAdmin && status && !status.demo_mode && (
            <button type="button" className={`btn topbar-watch ${capturing ? '' : 'btn-white'}`} onClick={onToggleMonitoring} disabled={Boolean(lostAt)}>
              {capturing ? <Square size={12} aria-hidden="true" /> : <Activity size={14} aria-hidden="true" />}
              {capturing ? 'Stop monitoring' : 'Start monitoring'}
            </button>
          )}
        </header>

        {lostAt && (
          <div className="lost" role="alert">
            <strong>Connection to Ashwire lost.</strong> Nothing here is live since {lostAt.toLocaleTimeString('en-GB', { hour12: false })}. If Ashwire
            is still running, blocks and limits go on and end on time. Trying again.
          </div>
        )}

        <div className="page-row" data-side={Boolean(side)}>
          <main className="page-viewport">{children}</main>
          {side}
        </div>
        <Interventions items={running} isAdmin={isAdmin} offline={Boolean(lostAt)} listOpen={open === 'running'} onList={only('running')} />
      </div>

      <Palette
        open={open === 'palette'}
        onOpenChange={only('palette')}
        commands={commands}
        onGo={onGo}
        isAdmin={isAdmin}
        onBlock={(d) => void block(d)}
        onUnblock={(d) => {
          const i = running.find((x) => x.ip === d.ip && x.cut);
          void (i ? undo(i) : unblock(d.ip, d.mac, d.hostname || d.ip));
        }}
      />
      <SystemHealth open={open === 'health'} onOpenChange={only('health')} status={status} extras={extras} live={!lostAt} />
      <ShortcutHelp open={open === 'keys'} onOpenChange={only('keys')} />
    </div>
  );
}
