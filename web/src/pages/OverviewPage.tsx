import { useCallback, useEffect, useState } from 'react';
import { Crosshair, Eye, EyeOff, Radio, RefreshCw, ShieldCheck, ShieldOff, X } from 'lucide-react';
import { api } from '../lib/api';
import { ashWs } from '../lib/ws';
import { formatNum, severityClass, visibilityLabel } from '../lib/format';
import type { NavKey } from '../App';
import type {
  DeviceItem,
  DevicesResponse,
  SystemStatus,
  VisibilitySummary,
  WardenAlert,
  WardenAlertsResponse,
} from '../lib/types';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { useToast } from '../components/ToastContext';

interface OverviewPageProps {
  status: SystemStatus | null;
  isAdmin: boolean;
  onNavigate: (page: NavKey, param?: string) => void;
}

const TRIAGE_MAP = ['New', 'Reviewing', 'Confirmed', 'False Alarm'];

export function OverviewPage({ status, isAdmin, onNavigate }: OverviewPageProps) {
  const { push } = useToast();
  const [devicesResp, setDevicesResp] = useState<DevicesResponse | null>(null);
  const [vis, setVis] = useState<VisibilitySummary | null>(null);
  const [alertsResp, setAlertsResp] = useState<WardenAlertsResponse | null>(null);

  const [search, setSearch] = useState('');
  const [devFilter, setDevFilter] = useState<'all' | 'watched' | 'blocked'>('all');
  const [rightTopTab, setRightTopTab] = useState<'watchlist' | 'blocked'>('watchlist');
  const [rightBotTab, setRightBotTab] = useState<'threats' | 'discovery'>('threats');
  const [scanning, setScanning] = useState(false);

  const [confirmAction, setConfirmAction] = useState<{
    device: DeviceItem;
    kind: 'arp-block' | 'mitm';
    next: boolean;
  } | null>(null);
  const [actionBusy, setActionBusy] = useState(false);

  const loadAll = useCallback(() => {
    api.get<DevicesResponse>('/api/devices').then(setDevicesResp).catch(() => {});
    api.get<VisibilitySummary>('/api/visibility/summary').then(setVis).catch(() => {});
    api.get<WardenAlertsResponse>('/api/warden/alerts?limit=40').then(setAlertsResp).catch(() => {});
  }, []);

  useEffect(() => {
    loadAll();
    const t = window.setInterval(loadAll, 12000);
    const unsub = ashWs.subscribe((ev) => {
      if (ev.type === 'devices_updated' || ev.type === 'alerts_updated') loadAll();
    });
    return () => {
      window.clearInterval(t);
      unsub();
    };
  }, [loadAll]);

  async function triggerScan() {
    setScanning(true);
    try {
      const res = await api.post<DevicesResponse>('/api/devices/scan', {});
      setDevicesResp(res);
      push(`LAN scan complete — ${res.devices.length} devices discovered`);
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Scan failed', 'error');
    } finally {
      setScanning(false);
    }
  }

  async function toggleWatch(d: DeviceItem) {
    try {
      if (d.watched) {
        await api.del(`/api/scope/watchlist/${encodeURIComponent(d.ip)}`);
        push(`Removed ${d.ip} from Watchlist`);
      } else {
        await api.post('/api/scope/watchlist', { ip: d.ip });
        push(`Added ${d.ip} to Watchlist`);
      }
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Watchlist update failed', 'error');
    }
  }

  async function executeConfirmed() {
    if (!confirmAction) return;
    setActionBusy(true);
    try {
      const { device, kind, next } = confirmAction;
      if (kind === 'arp-block') {
        await api.post(`/api/devices/${encodeURIComponent(device.ip)}/arp-block`, { block: next, mac: device.mac });
        push(next ? `Isolated ${device.ip} via ARP Black-Hole` : `Unblocked ${device.ip}`);
      } else {
        await api.post(`/api/devices/${encodeURIComponent(device.ip)}/mitm`, { enable: next });
        push(next ? `Active MITM started for ${device.ip}` : 'Active MITM stopped');
      }
      setConfirmAction(null);
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Action failed', 'error');
    } finally {
      setActionBusy(false);
    }
  }

  const allDevices = devicesResp?.devices || [];
  const watchedDevices = allDevices.filter((d) => d.watched);
  const blockedList =
    devicesResp?.blocked_devices && devicesResp.blocked_devices.length > 0
      ? devicesResp.blocked_devices
      : allDevices
          .filter((d) => d.arp_blocked)
          .map((d) => ({ ip: d.ip, mac: d.mac, blocked_at: 'Active' }));

  const filteredDevices = allDevices.filter((d) => {
    if (devFilter === 'watched' && !d.watched) return false;
    if (devFilter === 'blocked' && !d.arp_blocked) return false;
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      d.ip.toLowerCase().includes(q) ||
      d.hostname.toLowerCase().includes(q) ||
      d.mac.toLowerCase().includes(q) ||
      d.vendor.toLowerCase().includes(q)
    );
  });

  const alerts: WardenAlert[] = alertsResp?.alerts || [];
  const activeAlerts = alerts.filter((a) => a.status !== 3);
  const critCount = activeAlerts.filter((a) => a.severity.toUpperCase() === 'CRITICAL').length;
  const highCount = activeAlerts.filter((a) => a.severity.toUpperCase() === 'HIGH').length;
  const totalVis = Math.max(1, vis?.total_devices || allDevices.length || 1);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, padding: '12px 16px', gap: 12 }}>
      {/* Top 4 KPI Cards */}
      <div className="grid-4">
        <div className="kpi-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span className="kpi-label">
              <span className="dot dot-amber" /> Connected Devices
            </span>
            {isAdmin && (
              <button type="button" className="btn btn-sm" disabled={scanning} onClick={triggerScan}>
                <RefreshCw size={11} />
                {scanning ? 'Scanning...' : 'Scan LAN'}
              </button>
            )}
          </div>
          <span className="kpi-value">{allDevices.length}</span>
          <span className="kpi-sub mono">
            {watchedDevices.length} watched · {devicesResp?.local_iface || status?.local_iface || 'eth0'} (
            {devicesResp?.network_range || status?.network_range || 'LAN'})
          </span>
        </div>

        <div className="kpi-card" style={{ cursor: 'pointer' }} onClick={() => onNavigate('warden')}>
          <span className="kpi-label">
            <span className={`dot ${activeAlerts.length > 0 ? 'dot-ember' : 'dot-signal'}`} /> Active Threats
          </span>
          <span
            className="kpi-value"
            style={{ color: activeAlerts.length > 0 ? 'var(--ember-bright)' : 'var(--signal)' }}
          >
            {activeAlerts.length}
          </span>
          <span className="kpi-sub">
            {critCount} critical · {highCount} high · {formatNum(status?.packets_processed ?? 0)} pkts analyzed
          </span>
        </div>

        <div className="kpi-card" style={{ cursor: 'pointer' }} onClick={() => onNavigate('sensors')}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span className="kpi-label">
              <span className={`dot ${(vis?.coverage_percent ?? 0) >= 70 ? 'dot-signal' : 'dot-amber'}`} /> Visibility
              Coverage
            </span>
            <span className="mono muted" style={{ fontSize: 11 }}>
              {vis?.monitored_devices ?? 0}/{vis?.total_devices ?? allDevices.length}
            </span>
          </div>
          <span className="kpi-value">{vis?.coverage_percent ?? 0}%</span>
          <div className="risk-bar-track" style={{ marginTop: 2 }}>
            <div
              className="risk-bar-fill"
              style={{
                width: `${Math.min(100, ((vis?.monitored_devices ?? 0) / totalVis) * 100)}%`,
                background: (vis?.coverage_percent ?? 0) >= 70 ? 'var(--signal)' : 'var(--amber)',
              }}
            />
          </div>
        </div>

        <div className="kpi-card" style={{ cursor: 'pointer' }} onClick={() => onNavigate('sensors')}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span className="kpi-label">
              <span className="dot dot-steel" /> Monitoring Sources
            </span>
            <span className="pill">Add Sensor →</span>
          </div>
          <span className="kpi-value" style={{ fontSize: 19, marginTop: 4 }}>
            {(status?.agents_online ?? 0) > 0 || (status?.probes_online ?? 0) > 0 || status?.netflow_running
              ? 'Hybrid NDR'
              : 'Local only'}
          </span>
          <span className="kpi-sub">
            Agents: {status?.agents_online ?? 0} · Router Flow: {status?.netflow_running ? 'On' : 'Off'} · Probes:{' '}
            {status?.probes_online ?? 0}
          </span>
        </div>
      </div>

      {/* Main Full-Height Stretched Grid (fills 100% remaining viewport height — zero dead space!) */}
      <div className="console-split console-split-dash" style={{ padding: 0 }}>
        {/* Left Main Panel: Full-Height LAN Devices Inventory & Controls */}
        <div className="panel panel-flush panel-grow" style={{ height: '100%' }}>
          <div className="panel-head">
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <span className="panel-title">Network Devices</span>
              <div className="seg-group">
                <button
                  type="button"
                  className="seg-btn"
                  style={{ height: 24, fontSize: 11.5 }}
                  data-active={devFilter === 'all'}
                  onClick={() => setDevFilter('all')}
                >
                  All ({allDevices.length})
                </button>
                <button
                  type="button"
                  className="seg-btn"
                  style={{ height: 24, fontSize: 11.5 }}
                  data-active={devFilter === 'watched'}
                  onClick={() => setDevFilter('watched')}
                >
                  Watched ({watchedDevices.length})
                </button>
                <button
                  type="button"
                  className="seg-btn"
                  style={{ height: 24, fontSize: 11.5 }}
                  data-active={devFilter === 'blocked'}
                  onClick={() => setDevFilter('blocked')}
                >
                  Blocked ({blockedList.length})
                </button>
              </div>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <input
                className="input"
                style={{ width: 190, height: 28 }}
                placeholder="Search IP, name, MAC..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
              {isAdmin && (
                <button
                  type="button"
                  className="btn btn-sm btn-amber"
                  style={{ height: 28 }}
                  onClick={() =>
                    api
                      .post('/api/scope/watchlist', { all: true })
                      .then(() => {
                        push('All LAN devices added to Watchlist');
                        loadAll();
                      })
                      .catch((err) => push(err.message, 'error'))
                  }
                >
                  Watch All
                </button>
              )}
            </div>
          </div>

          <div className="panel-scroll-body">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Device &amp; IP</th>
                  <th>Vendor &amp; MAC</th>
                  <th>Visibility</th>
                  <th>Risk</th>
                  <th className="cell-right">Direct Controls</th>
                </tr>
              </thead>
              <tbody>
                {filteredDevices.length === 0 ? (
                  <tr>
                    <td colSpan={5}>
                      <div className="empty-state">
                        <span className="empty-state-title">No devices match this filter</span>
                        <span>Click Scan LAN to discover active hosts on your subnet.</span>
                      </div>
                    </td>
                  </tr>
                ) : (
                  filteredDevices.map((d) => {
                    const v = visibilityLabel(d.visibility);
                    const protectedHost = d.is_gateway || d.is_local;
                    return (
                      <tr key={d.ip} style={{ cursor: 'pointer' }} onClick={() => onNavigate('dossier', d.ip)}>
                        <td>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 7, flexWrap: 'wrap' }}>
                            <span
                              className={`dot ${
                                d.arp_blocked ? 'dot-ember' : d.risk >= 60 ? 'dot-ember' : d.watched ? 'dot-amber' : 'dot-signal'
                              }`}
                            />
                            <span className="mono" style={{ fontWeight: 600 }}>
                              {d.ip}
                            </span>
                            {d.is_gateway && <span className="pill pill-amber">Router</span>}
                            {d.is_local && <span className="pill pill-amber">This PC</span>}
                            {d.arp_blocked && <span className="pill pill-critical">Blocked</span>}
                          </div>
                          <div className="muted truncate" style={{ fontSize: 11.5, paddingLeft: 14 }}>
                            {d.hostname || d.type || 'Unnamed host'}
                          </div>
                        </td>
                        <td style={{ padding: '7px 9px' }}>
                          <div className="secondary truncate" style={{ maxWidth: 145, fontSize: 12 }}>
                            {d.vendor || 'Unknown'}
                          </div>
                          <div className="mono muted" style={{ fontSize: 10.5 }}>
                            {d.mac || '—'}
                          </div>
                        </td>
                        <td style={{ padding: '7px 8px' }}>
                          <span className={`pill ${v.tone === 'badge-signal' ? 'pill-signal' : v.tone === 'badge-steel' ? 'pill-steel' : v.tone === 'badge-amber' ? 'pill-amber' : ''}`}>
                            {v.label}
                          </span>
                        </td>
                        <td style={{ padding: '7px 8px' }}>
                          <span className={`pill mono ${d.risk >= 60 ? 'pill-critical' : d.risk >= 25 ? 'pill-amber' : ''}`}>
                            {d.risk}
                          </span>
                        </td>
                        <td className="cell-right" style={{ padding: '7px 9px' }} onClick={(e) => e.stopPropagation()}>
                          <div style={{ display: 'inline-flex', gap: 4 }}>
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => onNavigate('sonar', d.ip)}
                              title="Scan open ports & CVEs"
                            >
                              <Crosshair size={12} />
                              Scan
                            </button>
                            {isAdmin && (
                              <>
                                <button
                                  type="button"
                                  className={`btn btn-sm ${d.watched ? 'btn-amber' : ''}`}
                                  onClick={() => toggleWatch(d)}
                                  title="Watch this host for IDS alerts and packet capture"
                                >
                                  {d.watched ? <Eye size={12} /> : <EyeOff size={12} />}
                                  {d.watched ? 'Watched' : 'Watch'}
                                </button>
                                <button
                                  type="button"
                                  className="btn btn-sm"
                                  disabled={protectedHost}
                                  title={
                                    protectedHost
                                      ? 'Router and local host are protected'
                                      : 'Enable Active MITM inspection for this single host'
                                  }
                                  onClick={() =>
                                    setConfirmAction({
                                      device: d,
                                      kind: 'mitm',
                                      next: d.visibility !== 'active_mitm',
                                    })
                                  }
                                >
                                  <Radio size={12} />
                                  MITM
                                </button>
                                <button
                                  type="button"
                                  className={`btn btn-sm ${d.arp_blocked ? 'btn-white' : 'btn-ember'}`}
                                  disabled={protectedHost}
                                  title={
                                    protectedHost
                                      ? 'Router and local host cannot be isolated'
                                      : 'Cut LAN access via ARP Black-Hole'
                                  }
                                  onClick={() =>
                                    setConfirmAction({
                                      device: d,
                                      kind: 'arp-block',
                                      next: !d.arp_blocked,
                                    })
                                  }
                                >
                                  <ShieldOff size={12} />
                                  {d.arp_blocked ? 'Unblock' : 'Block'}
                                </button>
                              </>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Right Column: Stretched Watchlist/Blocked + Recent Threats */}
        <div className="console-work">
          {/* Top Right Panel: Watchlist / Blocked Devices */}
          <div className="panel panel-flush" style={{ flex: '0 0 42%', minHeight: 220, display: 'flex', flexDirection: 'column' }}>
            <div className="panel-head">
              <div className="seg-group">
                <button
                  type="button"
                  className="seg-btn"
                  style={{ height: 24, fontSize: 11.5 }}
                  data-active={rightTopTab === 'watchlist'}
                  onClick={() => setRightTopTab('watchlist')}
                >
                  Watchlist ({watchedDevices.length})
                </button>
                <button
                  type="button"
                  className="seg-btn"
                  style={{ height: 24, fontSize: 11.5 }}
                  data-active={rightTopTab === 'blocked'}
                  onClick={() => setRightTopTab('blocked')}
                >
                  Blocked Devices ({blockedList.length})
                </button>
              </div>
              {isAdmin && rightTopTab === 'watchlist' && watchedDevices.length > 0 && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() =>
                    api
                      .del('/api/scope/watchlist/all')
                      .then(() => {
                        push('Watchlist cleared');
                        loadAll();
                      })
                      .catch((err) => push(err.message, 'error'))
                  }
                >
                  Clear
                </button>
              )}
            </div>

            <div className="panel-scroll-body" style={{ padding: 10, display: 'flex', flexDirection: 'column', gap: 6 }}>
              {rightTopTab === 'watchlist' ? (
                watchedDevices.length === 0 ? (
                  <div className="empty-state" style={{ margin: 'auto' }}>
                    <Eye size={18} color="var(--amber)" />
                    <span className="empty-state-title">Watchlist is empty</span>
                    <span>
                      Click <strong>Watch</strong> on any device (or <strong>Watch All</strong>) to focus packet capture and WARDEN threat detection on those hosts.
                    </span>
                  </div>
                ) : (
                  watchedDevices.map((d) => (
                    <div key={d.ip} className="rail-row" style={{ padding: '6px 9px' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
                        <span className={`dot ${d.risk >= 60 ? 'dot-ember' : 'dot-amber'}`} />
                        <span className="mono" style={{ fontWeight: 600, fontSize: 12 }}>
                          {d.ip}
                        </span>
                        <span className="mono muted truncate" style={{ fontSize: 11 }}>
                          {d.hostname || d.mac}
                        </span>
                      </div>
                      {isAdmin && (
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          onClick={() => toggleWatch(d)}
                          aria-label={`Unwatch ${d.ip}`}
                        >
                          <X size={12} />
                        </button>
                      )}
                    </div>
                  ))
                )
              ) : blockedList.length === 0 ? (
                <div className="empty-state" style={{ margin: 'auto' }}>
                  <ShieldCheck size={18} color="var(--signal)" />
                  <span className="empty-state-title">No devices isolated</span>
                  <span>Devices cut via ARP Black-Hole appear here with instant 1-click Unblock.</span>
                </div>
              ) : (
                blockedList.map((b) => {
                  const dev = allDevices.find((x) => x.ip === b.ip) || {
                    ip: b.ip,
                    mac: b.mac,
                    hostname: '',
                    vendor: '',
                    type: '',
                    is_gateway: false,
                    is_local: false,
                    risk: 0,
                    watched: false,
                    arp_blocked: true,
                    visibility: '',
                    scope_mode: '',
                  };
                  return (
                    <div key={b.ip} className="rail-row" data-blocked="true">
                      <div>
                        <div className="mono" style={{ color: 'var(--ember-bright)', fontWeight: 600 }}>
                          {b.ip}
                        </div>
                        <div className="mono muted" style={{ fontSize: 11 }}>
                          {b.mac || '—'} · Blocked {b.blocked_at || 'active'}
                        </div>
                      </div>
                      {isAdmin && (
                        <button
                          type="button"
                          className="btn btn-sm btn-white"
                          onClick={() => setConfirmAction({ device: dev, kind: 'arp-block', next: false })}
                        >
                          Unblock
                        </button>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          </div>

          {/* Bottom Right Panel: Recent Threats & Discovery Log (fills remaining height cleanly!) */}
          <div className="panel panel-flush panel-grow">
            <div className="panel-head">
              <div className="seg-group">
                <button
                  type="button"
                  className="seg-btn"
                  style={{ height: 24, fontSize: 11.5 }}
                  data-active={rightBotTab === 'threats'}
                  onClick={() => setRightBotTab('threats')}
                >
                  Recent Threats ({activeAlerts.length})
                </button>
                <button
                  type="button"
                  className="seg-btn"
                  style={{ height: 24, fontSize: 11.5 }}
                  data-active={rightBotTab === 'discovery'}
                  onClick={() => setRightBotTab('discovery')}
                >
                  Quick Actions
                </button>
              </div>
              <button type="button" className="btn btn-sm" onClick={() => onNavigate('warden')}>
                Open WARDEN →
              </button>
            </div>

            <div className="panel-scroll-body" style={{ padding: 10, display: 'flex', flexDirection: 'column', gap: 7 }}>
              {rightBotTab === 'threats' ? (
                activeAlerts.length === 0 ? (
                  <div className="empty-state" style={{ margin: 'auto' }}>
                    <ShieldCheck size={20} color="var(--signal)" />
                    <span className="empty-state-title">No active threats detected</span>
                    <span>
                      Your subnet ({devicesResp?.network_range || status?.network_range || 'LAN'}) currently looks clean. Start Monitoring or deploy Endpoint Agents in <strong>Sensors</strong> for full visibility.
                    </span>
                    <div style={{ display: 'flex', gap: 8, marginTop: 6 }}>
                      <button type="button" className="btn btn-sm btn-amber" onClick={() => onNavigate('sensors')}>
                        Deploy 1-Click Agent
                      </button>
                      <button type="button" className="btn btn-sm" onClick={() => onNavigate('atlas')}>
                        Open 3D ATLAS
                      </button>
                    </div>
                  </div>
                ) : (
                  activeAlerts.slice(0, 12).map((a) => (
                    <div
                      key={`${a.seq}-${a.index}`}
                      className="threat-card"
                      data-sev={a.severity.toUpperCase()}
                      style={{ cursor: 'pointer' }}
                      onClick={() => onNavigate('warden')}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                          <span className={`pill ${severityClass(a.severity)}`}>{a.severity}</span>
                          <span style={{ fontWeight: 600, fontSize: 12.5 }}>{a.sig_name}</span>
                        </div>
                        <span className="pill pill-amber">{TRIAGE_MAP[a.status] || 'New'}</span>
                      </div>
                      <div className="mono muted" style={{ fontSize: 11.5 }}>
                        <span style={{ color: 'var(--ember-bright)' }}>
                          {a.src_ip}
                          {a.src_port > 0 ? `:${a.src_port}` : ''} → {a.dst_ip}
                          {a.dst_port > 0 ? `:${a.dst_port}` : ''}
                        </span>
                        {' · '}
                        {a.description}
                      </div>
                    </div>
                  ))
                )
              ) : (
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>
                  {[
                    { title: '3D ATLAS Topology', desc: 'Inspect live connections, attack paths & GeoIP', nav: 'atlas' as NavKey },
                    { title: 'SONAR CVE Scan', desc: 'Scan LAN hosts for open ports & known CVEs', nav: 'sonar' as NavKey },
                    { title: 'ARBITER Policy', desc: 'Block domains & enforce tc/HTB speed caps', nav: 'arbiter' as NavKey },
                    { title: '1-Click Sensors', desc: 'Install Windows/Linux agents or NetFlow', nav: 'sensors' as NavKey },
                  ].map((qa) => (
                    <button
                      key={qa.title}
                      type="button"
                      className="panel"
                      style={{ textAlign: 'left', cursor: 'pointer', backgroundColor: '#0d0d11' }}
                      onClick={() => onNavigate(qa.nav)}
                    >
                      <span style={{ fontWeight: 600, fontSize: 12.5, color: 'var(--amber)' }}>{qa.title}</span>
                      <span className="muted" style={{ fontSize: 11.5 }}>
                        {qa.desc}
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      </div>

      <ConfirmDialog
        open={!!confirmAction}
        onOpenChange={(o) => !o && setConfirmAction(null)}
        danger={confirmAction?.kind === 'arp-block' && confirmAction.next}
        busy={actionBusy}
        title={
          confirmAction?.kind === 'arp-block'
            ? confirmAction.next
              ? `Isolate ${confirmAction.device.ip} via ARP Black-Hole?`
              : `Restore network access for ${confirmAction.device.ip}?`
            : confirmAction?.next
              ? `Start Active MITM capture on ${confirmAction.device.ip}?`
              : `Stop Active MITM capture?`
        }
        description={
          confirmAction?.kind === 'arp-block'
            ? confirmAction.next
              ? 'Immediately drops LAN and internet traffic for this device until you click Unblock.'
              : 'Stops ARP black-hole replies and restores normal LAN connectivity.'
            : confirmAction?.next
              ? 'Routes traffic between this host and the router through Ashwire for deep packet inspection when no agent or SPAN mirror port is available.'
              : 'Stops active ARP redirection and restores direct host-to-router routing.'
        }
        confirmLabel={
          confirmAction?.kind === 'arp-block'
            ? confirmAction.next
              ? 'Isolate Device'
              : 'Unblock'
            : confirmAction?.next
              ? 'Start MITM'
              : 'Stop MITM'
        }
        onConfirm={executeConfirmed}
      />
    </div>
  );
}
