import { useCallback, useEffect, useState } from 'react';
import {
  ArrowRight,
  Crosshair,
  Eye,
  EyeOff,
  Globe,
  Radar,
  Radio,
  RefreshCw,
  Search,
  ShieldCheck,
  ShieldOff,
  Sliders,
  X,
} from 'lucide-react';
import { LongList } from '../components/LongList';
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
import { RISK_HIGH, riskText, riskTone } from '../lib/risk';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { REDIRECT_RISK, devicesText, useConfirm } from '../components/ConfirmContext';
import { useToast } from '../components/ToastContext';

interface OverviewPageProps {
  status: SystemStatus | null;
  isAdmin: boolean;
  onNavigate: (page: NavKey, param?: string) => void;
}

const TRIAGE_MAP = ['New', 'Reviewing', 'Confirmed', 'False Alarm'];

export function OverviewPage({ status, isAdmin, onNavigate }: OverviewPageProps) {
  const { push } = useToast();
  const confirm = useConfirm();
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
      const st = res.scan_stats;
      if (st?.last_error && res.devices.length <= 1) {
        push(`LAN scan warning: ${st.last_error}`, 'error');
      } else if (st?.used_fallback) {
        push(`LAN scan complete — ${res.devices.length} devices discovered (neighbor fallback)`);
      } else {
        push(`LAN scan complete — ${res.devices.length} devices discovered`);
      }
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
  const visPercent = Math.min(100, Math.round(((vis?.monitored_devices ?? 0) / totalVis) * 100));
  const displayCoverage = vis?.coverage_percent ?? visPercent;
  const visHealthy = displayCoverage >= 70;
  const hybridNdr =
    (status?.agents_online ?? 0) > 0 || (status?.probes_online ?? 0) > 0 || Boolean(status?.netflow_running);

  function onCellKeyDown(e: React.KeyboardEvent, dest: NavKey) {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      onNavigate(dest);
    }
  }

  return (
    <div className="dash-shell">
      {/* Unified Clear Transparent Telemetry Bar — numbers and comparisons, zero decoration */}
      <section className="dash-metrics-ribbon" aria-label="Network overview telemetry">
        <div className="dash-metric-cell">
          <div className="kpi-head">
            <span className="kpi-label">
              <span className="dot dot-amber" aria-hidden="true" /> Connected devices
            </span>
            {isAdmin && (
              <button type="button" className="btn btn-sm btn-ghost" disabled={scanning} onClick={triggerScan}>
                <RefreshCw
                  size={14}
                  strokeWidth={1.5}
                  className={scanning ? 'dash-icon-spin' : undefined}
                  aria-hidden="true"
                />
                {scanning ? 'Scanning' : 'Scan LAN'}
              </button>
            )}
          </div>
          <span className="kpi-value">{allDevices.length}</span>
          <span className="kpi-sub mono truncate">
            {watchedDevices.length} watched · {devicesResp?.local_iface || status?.local_iface || 'eth0'} (
            {devicesResp?.network_range || status?.network_range || 'LAN'})
          </span>
        </div>

        <div
          className="dash-metric-cell dash-metric-cell-clickable"
          role="button"
          tabIndex={0}
          onClick={() => onNavigate('warden')}
          onKeyDown={(e) => onCellKeyDown(e, 'warden')}
        >
          <div className="kpi-head">
            <span className="kpi-label">
              <span
                className={`dot ${activeAlerts.length > 0 ? 'dot-ember' : 'dot-signal'}`}
                aria-hidden="true"
              />
              Active threats
            </span>
            <span className="kpi-action-cue" data-tone={activeAlerts.length > 0 ? 'crimson' : undefined}>
              {activeAlerts.length > 0 ? 'Inspect' : 'Clear'}
              <ArrowRight size={14} strokeWidth={1.5} aria-hidden="true" />
            </span>
          </div>
          <span className={`kpi-value ${activeAlerts.length > 0 ? 'kpi-value-ember' : 'kpi-value-signal'}`}>
            {activeAlerts.length}
          </span>
          <div className="kpi-inline-stats">
            <span className="kpi-inline-stat" data-alert={critCount > 0}>
              {critCount} critical
            </span>
            <span>·</span>
            <span>{highCount} high</span>
            <span>·</span>
            <span>{formatNum(status?.packets_processed ?? 0)} pkts</span>
          </div>
        </div>

        <div
          className="dash-metric-cell dash-metric-cell-clickable"
          role="button"
          tabIndex={0}
          onClick={() => onNavigate('sensors')}
          onKeyDown={(e) => onCellKeyDown(e, 'sensors')}
        >
          <div className="kpi-head">
            <span className="kpi-label">
              <span className={`dot ${visHealthy ? 'dot-signal' : 'dot-amber'}`} aria-hidden="true" />
              Visibility coverage
            </span>
            <span className="kpi-action-cue">
              {vis?.monitored_devices ?? 0}/{vis?.total_devices ?? allDevices.length}
            </span>
          </div>
          <span className="kpi-value">{displayCoverage}%</span>
          <span className="kpi-sub">
            {vis?.monitored_devices ?? 0} of {vis?.total_devices ?? allDevices.length} hosts monitored
          </span>
        </div>

        <div
          className="dash-metric-cell dash-metric-cell-clickable"
          role="button"
          tabIndex={0}
          onClick={() => onNavigate('sensors')}
          onKeyDown={(e) => onCellKeyDown(e, 'sensors')}
        >
          <div className="kpi-head">
            <span className="kpi-label">
              <span className="dot dot-steel" aria-hidden="true" />
              Monitoring sources
            </span>
            <span className="kpi-action-cue">
              Add sensor <ArrowRight size={14} strokeWidth={1.5} aria-hidden="true" />
            </span>
          </div>
          <span className="kpi-value kpi-value-compact">{hybridNdr ? 'Hybrid NDR' : 'Local only'}</span>
          <div className="kpi-inline-stats">
            <span className="kpi-inline-stat" data-active={(status?.agents_online ?? 0) > 0}>
              Agents {status?.agents_online ?? 0}
            </span>
            <span>·</span>
            <span className="kpi-inline-stat" data-active={Boolean(status?.netflow_running)}>
              Flow {status?.netflow_running ? 'On' : 'Off'}
            </span>
            <span>·</span>
            <span className="kpi-inline-stat" data-active={(status?.probes_online ?? 0) > 0}>
              Probes {status?.probes_online ?? 0}
            </span>
          </div>
        </div>
      </section>

      {/* Main Stretched 2-Column Workspace */}
      <div className="console-split console-split-dash dash-split">
        <div className="panel panel-flush panel-grow dash-devices-panel">
          <div className="panel-head">
            <div className="dash-panel-head-group">
              <span className="panel-title">Network devices</span>
              <div className="tab-strip" role="tablist" aria-label="Device filter">
                <button
                  type="button"
                  role="tab"
                  aria-selected={devFilter === 'all'}
                  className="tab-strip-btn"
                  data-active={devFilter === 'all'}
                  onClick={() => setDevFilter('all')}
                >
                  All <span className="tab-strip-count">{allDevices.length}</span>
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={devFilter === 'watched'}
                  className="tab-strip-btn"
                  data-active={devFilter === 'watched'}
                  onClick={() => setDevFilter('watched')}
                >
                  Watched <span className="tab-strip-count">{watchedDevices.length}</span>
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={devFilter === 'blocked'}
                  className="tab-strip-btn"
                  data-active={devFilter === 'blocked'}
                  onClick={() => setDevFilter('blocked')}
                >
                  Blocked <span className="tab-strip-count">{blockedList.length}</span>
                </button>
              </div>
            </div>

            <div className="dash-panel-tools">
              <div className="dash-search-wrap">
                <Search size={14} strokeWidth={1.5} className="dash-search-icon" aria-hidden="true" />
                <input
                  className="input dash-search-input"
                  placeholder="Search hosts"
                  aria-label="Search network devices"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
                {search && (
                  <button
                    type="button"
                    className="dash-search-clear"
                    onClick={() => setSearch('')}
                    aria-label="Clear search"
                  >
                    <X size={14} strokeWidth={1.5} aria-hidden="true" />
                  </button>
                )}
              </div>
              {isAdmin && (
                <button
                  type="button"
                  className="btn btn-sm dash-watch-all-btn"
                  onClick={async () => {
                    if (
                      status?.capture_policy === 'redirect' &&
                      !status.demo_mode &&
                      !(await confirm({
                        title: `Watch and redirect all ${devicesText(allDevices.length)}?`,
                        description: `The capture mode in Settings redirects every watched device without an agent. ${REDIRECT_RISK}`,
                        confirmLabel: 'Watch and redirect all',
                        danger: true,
                      }))
                    )
                      return;
                    api
                      .post('/api/scope/watchlist', { all: true })
                      .then(() => {
                        push('All LAN devices added to Watchlist');
                        loadAll();
                      })
                      .catch((err) => push(err.message, 'error'));
                  }}
                >
                  Watch all
                </button>
              )}
            </div>
          </div>

          <div className="table-wrap panel-scroll-body">
            <table className="data-table data-table-sticky dash-devices-table">
              <colgroup>
                <col className="dash-col-device" />
                <col className="dash-col-vendor" />
                <col className="dash-col-vis" />
                <col className="dash-col-risk" />
                <col className="dash-col-controls" />
              </colgroup>
              <thead>
                <tr>
                  <th>Device &amp; IP</th>
                  <th>Vendor &amp; MAC</th>
                  <th>Visibility</th>
                  <th>Risk</th>
                  <th className="cell-right">Controls</th>
                </tr>
              </thead>
              <tbody>
                {filteredDevices.length === 0 ? (
                  <tr>
                    <td colSpan={5}>
                      <div className="empty-state">
                        <span className="empty-state-title">No devices match this filter</span>
                        <span>Run Scan LAN to discover active hosts on your subnet</span>
                      </div>
                    </td>
                  </tr>
                ) : (
                  <LongList items={filteredDevices} colSpan={5}>
{(d) => {
                    const v = visibilityLabel(d.visibility);
                    const protectedHost = d.is_gateway || d.is_local;
                    const mitmActive = d.visibility === 'active_mitm';
                    const riskPct = Math.min(100, Math.max(0, d.risk));
                    const tone = riskTone(d.risk);
                    return (
                      <tr
                        key={d.ip}
                        className="dash-device-row"
                        onClick={() => onNavigate('dossier', d.ip)}
                      >
                        <td>
                          <div className="dash-device-ip-row">
                            <span
                              className={`dot ${
                                d.arp_blocked
                                  ? 'dot-ember'
                                  : d.risk >= RISK_HIGH
                                    ? 'dot-ember'
                                    : d.watched
                                      ? 'dot-amber'
                                      : 'dot-signal'
                              }`}
                              aria-hidden="true"
                            />
                            <span className="mono dash-device-ip">{d.ip}</span>
                            {d.is_gateway && <span className="pill">Router</span>}
                            {d.is_local && <span className="pill">This PC</span>}
                            {d.arp_blocked && <span className="pill pill-critical">Blocked</span>}
                          </div>
                          <div
                            className="muted truncate dash-device-host"
                            title={
                              [
                                d.hostname || d.type || 'Unnamed host',
                                d.passive_os_hint ? `OS: ${d.passive_os_hint}` : '',
                                d.passive_sources ? `Discovery: ${d.passive_sources}` : '',
                                d.passive_services ? `Services: ${d.passive_services}` : '',
                              ]
                                .filter(Boolean)
                                .join(' · ')
                            }
                          >
                            {d.hostname || d.type || 'Unnamed host'}
                            {d.passive_sources ? (
                              <span className="mono dash-passive-src"> · {d.passive_sources}</span>
                            ) : null}
                          </div>
                        </td>
                        <td className="dash-cell-compact">
                          <div className="secondary truncate dash-vendor-name">{d.vendor || 'Unknown'}</div>
                          <div className="mono muted dash-mac-text">{d.mac || '—'}</div>
                        </td>
                        <td className="dash-cell-compact">
                          <span
                            className={`pill dash-vis-pill ${
                              v.tone === 'badge-signal'
                                ? 'pill-signal'
                                : v.tone === 'badge-steel'
                                  ? 'pill-steel'
                                  : v.tone === 'badge-amber'
                                    ? 'pill-amber'
                                    : ''
                            }`}
                            title={v.label}
                          >
                            {v.label}
                          </span>
                        </td>
                        <td className="dash-cell-compact">
                          <div className="dash-risk-cell">
                            <span className="dash-risk-num" data-tone={tone} title={d.risk_label}>
                              {riskText(d.risk, d.risk_label)}
                            </span>
                            <div className="risk-bar-track dash-risk-mini-track" aria-hidden="true">
                              <div
                                className="risk-bar-fill"
                                data-tone={tone}
                                style={{ width: `${Math.max(riskPct > 0 ? 8 : 0, riskPct)}%` }}
                              />
                            </div>
                          </div>
                        </td>
                        <td className="cell-right dash-cell-controls" onClick={(e) => e.stopPropagation()}>
                          <div className="dash-controls-inline">
                            <button
                              type="button"
                              className="dash-row-action"
                              data-act="scan"
                              onClick={() => onNavigate('sonar', d.ip)}
                              title="Scan open ports & CVEs"
                            >
                              <Crosshair size={14} strokeWidth={1.5} aria-hidden="true" />
                              Scan
                            </button>
                            {isAdmin && (
                              <>
                                <button
                                  type="button"
                                  className="dash-row-action"
                                  data-act="watch"
                                  data-active={d.watched ? 'amber' : undefined}
                                  onClick={() => toggleWatch(d)}
                                  title="Watch this host for IDS alerts and packet capture"
                                >
                                  {d.watched ? (
                                    <Eye size={14} strokeWidth={1.5} aria-hidden="true" />
                                  ) : (
                                    <EyeOff size={14} strokeWidth={1.5} aria-hidden="true" />
                                  )}
                                  {d.watched ? 'Watched' : 'Watch'}
                                </button>
                                <button
                                  type="button"
                                  className="dash-row-action"
                                  data-act="mitm"
                                  data-active={mitmActive ? 'amber' : undefined}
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
                                      next: !mitmActive,
                                    })
                                  }
                                >
                                  <Radio size={14} strokeWidth={1.5} aria-hidden="true" />
                                  MITM
                                </button>
                                <button
                                  type="button"
                                  className="dash-row-action"
                                  data-act="block"
                                  data-tone={d.arp_blocked ? 'restore' : 'danger'}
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
                                  <ShieldOff size={14} strokeWidth={1.5} aria-hidden="true" />
                                  {d.arp_blocked ? 'Unblock' : 'Block'}
                                </button>
                              </>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  }}
</LongList>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Right Column */}
        <div className="console-work">
          <div className="panel panel-flush dash-right-top">
            <div className="panel-head">
              <div className="tab-strip" role="tablist" aria-label="Scope views">
                <button
                  type="button"
                  role="tab"
                  aria-selected={rightTopTab === 'watchlist'}
                  className="tab-strip-btn"
                  data-active={rightTopTab === 'watchlist'}
                  onClick={() => setRightTopTab('watchlist')}
                >
                  Watchlist <span className="tab-strip-count">{watchedDevices.length}</span>
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={rightTopTab === 'blocked'}
                  className="tab-strip-btn"
                  data-active={rightTopTab === 'blocked'}
                  onClick={() => setRightTopTab('blocked')}
                >
                  Blocked <span className="tab-strip-count">{blockedList.length}</span>
                </button>
              </div>
              {isAdmin && rightTopTab === 'watchlist' && watchedDevices.length > 0 && (
                <button
                  type="button"
                  className="btn btn-sm btn-ghost"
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

            <div className="panel-scroll-body dash-list-body">
              {rightTopTab === 'watchlist' ? (
                watchedDevices.length === 0 ? (
                  <div className="empty-state dash-empty-centered">
                    <Eye size={16} strokeWidth={1.5} aria-hidden="true" />
                    <span className="empty-state-title">Watchlist is empty</span>
                    <span>
                      Select Watch on any device or Watch all to focus capture and Warden alerts on those hosts
                    </span>
                  </div>
                ) : (
                  <LongList items={watchedDevices}>
{(d) => (
                    <div key={d.ip} className="dash-flat-row">
                      <div className="dash-watch-info">
                        <span
                          className={`dot ${d.risk >= RISK_HIGH ? 'dot-ember' : 'dot-amber'}`}
                          aria-hidden="true"
                        />
                        <span className="mono dash-watch-ip">{d.ip}</span>
                        <span className="mono muted truncate dash-watch-host">{d.hostname || d.mac}</span>
                      </div>
                      {isAdmin && (
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          onClick={() => toggleWatch(d)}
                          aria-label={`Unwatch ${d.ip}`}
                        >
                          <X size={14} strokeWidth={1.5} aria-hidden="true" />
                        </button>
                      )}
                    </div>
                  )}
</LongList>
                )
              ) : blockedList.length === 0 ? (
                <div className="empty-state dash-empty-centered">
                  <ShieldCheck size={16} strokeWidth={1.5} aria-hidden="true" />
                  <span className="empty-state-title">No devices isolated</span>
                  <span>Devices isolated via ARP Black-Hole appear here with 1-click Unblock</span>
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
                    <div key={b.ip} className="dash-flat-row">
                      <div>
                        <div className="mono dash-blocked-ip">{b.ip}</div>
                        <div className="mono muted dash-blocked-meta">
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

          <div className="panel panel-flush panel-grow">
            <div className="panel-head">
              <div className="tab-strip" role="tablist" aria-label="Threat and action views">
                <button
                  type="button"
                  role="tab"
                  aria-selected={rightBotTab === 'threats'}
                  className="tab-strip-btn"
                  data-active={rightBotTab === 'threats'}
                  onClick={() => setRightBotTab('threats')}
                >
                  Recent threats <span className="tab-strip-count">{activeAlerts.length}</span>
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={rightBotTab === 'discovery'}
                  className="tab-strip-btn"
                  data-active={rightBotTab === 'discovery'}
                  onClick={() => setRightBotTab('discovery')}
                >
                  Quick actions
                </button>
              </div>
              <button type="button" className="btn btn-sm btn-ghost" onClick={() => onNavigate('warden')}>
                Open Warden <ArrowRight size={14} strokeWidth={1.5} aria-hidden="true" />
              </button>
            </div>

            <div className="panel-scroll-body dash-list-body">
              {rightBotTab === 'threats' ? (
                activeAlerts.length === 0 ? (
                  <div className="empty-state dash-empty-centered">
                    <ShieldCheck size={16} strokeWidth={1.5} aria-hidden="true" />
                    <span className="empty-state-title">No active threats detected</span>
                    <span>
                      Subnet {devicesResp?.network_range || status?.network_range || 'LAN'} is clear. Start monitoring
                      or deploy endpoint agents in Sensors for deeper visibility.
                    </span>
                    <div className="dash-empty-actions">
                      <button type="button" className="btn btn-sm btn-white" onClick={() => onNavigate('sensors')}>
                        Deploy agent
                      </button>
                      <button type="button" className="btn btn-sm" onClick={() => onNavigate('atlas')}>
                        Open 3D Atlas
                      </button>
                    </div>
                  </div>
                ) : (
                  activeAlerts.slice(0, 12).map((a) => (
                    <button
                      key={`${a.seq}-${a.index}`}
                      type="button"
                      className="dash-threat-item"
                      data-sev={a.severity.toUpperCase()}
                      onClick={() => onNavigate('warden')}
                    >
                      <div className="dash-threat-head">
                        <div className="dash-threat-title-group">
                          <span className={`pill ${severityClass(a.severity)}`}>{a.severity}</span>
                          <span className="dash-threat-sig">{a.sig_name}</span>
                        </div>
                        <span className="dash-threat-triage">{TRIAGE_MAP[a.status] || 'New'}</span>
                      </div>
                      <span className="dash-threat-route">
                        {a.src_ip}
                        {a.src_port > 0 ? `:${a.src_port}` : ''} → {a.dst_ip}
                        {a.dst_port > 0 ? `:${a.dst_port}` : ''}
                      </span>
                      <span className="dash-threat-desc">{a.description}</span>
                    </button>
                  ))
                )
              ) : (
                <div className="dash-quick-list">
                  {(
                    [
                      {
                        title: '3D Atlas topology',
                        desc: 'Inspect live connections, attack paths, and GeoIP',
                        nav: 'atlas' as NavKey,
                        icon: Globe,
                      },
                      {
                        title: 'Sonar CVE scan',
                        desc: 'Scan LAN hosts for open ports and known CVEs',
                        nav: 'sonar' as NavKey,
                        icon: Crosshair,
                      },
                      {
                        title: 'Arbiter policy',
                        desc: 'Block domains and enforce tc/HTB speed limits',
                        nav: 'arbiter' as NavKey,
                        icon: Sliders,
                      },
                      {
                        title: '1-click sensors',
                        desc: 'Install Windows/Linux agents or NetFlow',
                        nav: 'sensors' as NavKey,
                        icon: Radar,
                      },
                    ] as const
                  ).map((qa) => {
                    const Icon = qa.icon;
                    return (
                      <button
                        key={qa.title}
                        type="button"
                        className="dash-quick-row"
                        onClick={() => onNavigate(qa.nav)}
                      >
                        <div className="dash-quick-main">
                          <Icon size={16} strokeWidth={1.5} className="dash-quick-icon" aria-hidden="true" />
                          <div>
                            <div className="dash-action-title">{qa.title}</div>
                            <div className="dash-action-desc">{qa.desc}</div>
                          </div>
                        </div>
                        <ArrowRight size={14} strokeWidth={1.5} color="var(--color-muted-foreground)" aria-hidden="true" />
                      </button>
                    );
                  })}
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
              : `Stop Active MITM capture on ${confirmAction?.device.ip}?`
        }
        description={
          confirmAction?.kind === 'arp-block'
            ? confirmAction.next
              ? 'Immediately drops LAN and internet traffic for this device until you click Unblock.'
              : 'Stops ARP black-hole replies and restores normal LAN connectivity.'
            : confirmAction?.next
              ? `Lets Ashwire see and block this device's traffic when it has no agent and there is no mirror port. ${REDIRECT_RISK}`
              : 'Gives this device its direct route to the router back. Monitoring and other devices are not affected. If Settings redirect all watched devices, it also leaves the watchlist.'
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
