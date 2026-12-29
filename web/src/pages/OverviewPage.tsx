import { useCallback, useEffect, useState } from 'react';
import {
  ArrowRight,
  Crosshair,
  Eye,
  EyeOff,
  FileBarChart2,
  Radio,
  RefreshCw,
  Search,
  ShieldCheck,
  ShieldOff,
  X,
} from 'lucide-react';
import { ActionMenu } from '../components/ActionMenu';
import { LongList } from '../components/LongList';
import { api } from '../lib/api';
import { ashWs } from '../lib/ws';
import { visibilityLabel } from '../lib/format';
import type { NavKey } from '../App';
import type {
  DeviceItem,
  DevicesResponse,
  SystemStatus,
  VisibilitySummary,
  WardenAlert,
  WardenAlertsResponse,
  WardenRulesInfo,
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

interface TodoItem {
  key: string;
  tone: 'critical' | 'high' | 'info';
  title: string;
  detail: string;
  action?: { label: string; run: () => void };
}

export function OverviewPage({ status, isAdmin, onNavigate }: OverviewPageProps) {
  const { push } = useToast();
  const confirm = useConfirm();
  const [devicesResp, setDevicesResp] = useState<DevicesResponse | null>(null);
  const [vis, setVis] = useState<VisibilitySummary | null>(null);
  const [alertsResp, setAlertsResp] = useState<WardenAlertsResponse | null>(null);

  const [search, setSearch] = useState('');
  const [devFilter, setDevFilter] = useState<'all' | 'watched' | 'blocked'>('all');
  const [rules, setRules] = useState<WardenRulesInfo | null>(null);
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
    api.get<WardenAlertsResponse>('/api/warden/alerts?limit=200&sort=urgency').then(setAlertsResp).catch(() => {});
    api.get<WardenRulesInfo>('/api/warden/rules').then(setRules).catch(() => {});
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

  /* A blocked device that is switched off is not in the scan, and still has to be unblockable. */
  const offlineBlocked: DeviceItem[] = blockedList
    .filter((b) => !allDevices.some((d) => d.ip === b.ip))
    .map((b) => ({
      ip: b.ip,
      mac: b.mac,
      hostname: '',
      vendor: '',
      type: 'Not on the network now',
      is_gateway: false,
      is_local: false,
      risk: 0,
      watched: false,
      arp_blocked: true,
      visibility: '',
      scope_mode: '',
    }));

  const filteredDevices = (devFilter === 'blocked' ? [...allDevices, ...offlineBlocked] : allDevices).filter((d) => {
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
  const openAlerts = alertsResp?.open ?? { critical: 0, high: 0, medium: 0, low: 0, total: 0 };
  const totalVis = Math.max(1, vis?.total_devices || allDevices.length || 1);
  const visPercent = Math.min(100, Math.round(((vis?.monitored_devices ?? 0) / totalVis) * 100));
  const displayCoverage = vis?.coverage_percent ?? visPercent;
  const visHealthy = displayCoverage >= 70;
  const hybridNdr =
    (status?.agents_online ?? 0) > 0 || (status?.probes_online ?? 0) > 0 || Boolean(status?.netflow_running);

  const todo = buildTodo();

  /** What needs a person now, the most urgent first. */
  function buildTodo(): TodoItem[] {
    const out: TodoItem[] = [];
    if (!devicesResp || !alertsResp) return out;

    const nameOf = (ip: string) => allDevices.find((d) => d.ip === ip)?.hostname;
    const groups = new Map<string, WardenAlert[]>();
    for (const a of alerts) {
      if (a.status === 3 || !/^(critical|high)$/i.test(a.severity)) continue;
      groups.set(a.src_ip, [...(groups.get(a.src_ip) ?? []), a]);
    }
    const crit = (g: WardenAlert[]) => g.filter((a) => a.severity.toUpperCase() === 'CRITICAL').length;
    for (const [ip, g] of [...groups].sort(([, a], [, b]) => crit(b) - crit(a) || b.length - a.length)) {
      const sigs = [...new Set(g.map((a) => a.sig_name))];
      const n = crit(g);
      out.push({
        key: `alerts-${ip}`,
        tone: n > 0 ? 'critical' : 'high',
        title: `${nameOf(ip) ? `${nameOf(ip)} (${ip})` : ip}: ${[
          n > 0 && `${n} critical`,
          g.length > n && `${g.length - n} high`,
        ]
          .filter(Boolean)
          .join(', ')}`,
        detail: sigs.slice(0, 2).join(' · ') + (sigs.length > 2 ? ` · ${sigs.length - 2} more` : ''),
        action: { label: 'Review', run: () => onNavigate('warden', g.length === 1 && g[0].seq > 0 ? String(g[0].seq) : ip) },
      });
    }
    const pending = status?.aegis_pending ?? 0;
    if (pending > 0)
      out.push({
        key: 'aegis',
        tone: 'high',
        title: `${pending} response${pending === 1 ? '' : 's'} waiting for approval`,
        detail: 'AEGIS prepared them and does nothing until somebody decides.',
        action: { label: 'Decide', run: () => onNavigate('aegis') },
      });
    if (allDevices.length <= 1)
      out.push({
        key: 'scan',
        tone: 'info',
        title: 'Find the devices on this network',
        detail: 'Nothing but this computer is known yet.',
        action: isAdmin ? { label: scanning ? 'Scanning' : 'Scan', run: triggerScan } : undefined,
      });
    else if (watchedDevices.length === 0)
      out.push({
        key: 'watch',
        tone: 'info',
        title: 'Choose the devices to watch',
        detail: 'WARDEN raises alerts for watched devices. Use the eye in the list, or Watch all.',
      });
    if (status && status.capture_mode === 0 && !status.demo_mode)
      out.push({
        key: 'start',
        tone: 'info',
        title: 'Monitoring is stopped',
        detail: 'No traffic is inspected. Use Start at the top of the page.',
      });
    const unseen = (vis?.total_devices ?? 0) - (vis?.monitored_devices ?? 0);
    if (watchedDevices.length > 0 && unseen > 0)
      out.push({
        key: 'coverage',
        tone: 'info',
        title: `Traffic of ${devicesText(unseen)} is not visible`,
        detail: 'An agent, a mirror port or flow records from the router make it visible.',
        action: { label: 'Add source', run: () => onNavigate('sensors') },
      });
    const failed = (rules?.feeds ?? []).filter((x) => x.state === 'failed');
    if (failed.length > 0)
      out.push({
        key: 'feeds',
        tone: 'info',
        title: `${failed.length} threat list${failed.length === 1 ? '' : 's'} could not be updated`,
        detail: `${failed.map((x) => x.name).join(', ')}. The previous version stays in use.`,
        action: { label: 'Open WARDEN', run: () => onNavigate('warden') },
      });
    return out;
  }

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
              <span className="dot dot-steel" aria-hidden="true" /> Connected devices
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
                className={`dot ${openAlerts.total > 0 ? 'dot-ember' : 'dot-signal'}`}
                aria-hidden="true"
              />
              Open alerts
            </span>
            <span className="kpi-action-cue" data-tone={openAlerts.total > 0 ? 'crimson' : undefined}>
              {openAlerts.total > 0 ? 'Inspect' : 'Clear'}
              <ArrowRight size={14} strokeWidth={1.5} aria-hidden="true" />
            </span>
          </div>
          <span className={`kpi-value ${openAlerts.total > 0 ? 'kpi-value-ember' : 'kpi-value-signal'}`}>
            {openAlerts.total}
          </span>
          <div className="kpi-inline-stats">
            <span className="kpi-inline-stat" data-alert={openAlerts.critical > 0}>
              {openAlerts.critical} critical
            </span>
            <span>·</span>
            <span>{openAlerts.high} high</span>
            <span>·</span>
            <span>{openAlerts.medium + openAlerts.low} lower</span>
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
              {isAdmin && devFilter === 'watched' && watchedDevices.length > 0 && (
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
                  Unwatch all
                </button>
              )}
              {isAdmin && devFilter === 'all' && (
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
            <table className="data-table data-table-sticky dash-devices-table table-cards">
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
                  <th aria-label="Actions" />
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
                                      ? 'dot-steel'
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
                        <td className="dash-cell-compact dash-cell-vendor">
                          <div className="secondary truncate dash-vendor-name">{d.vendor || 'Unknown'}</div>
                          <div className="mono muted dash-mac-text">{d.mac || '—'}</div>
                        </td>
                        <td className="dash-cell-compact dash-cell-later">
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
                        <td className="dash-cell-compact dash-cell-later">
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
                            {isAdmin && (
                              <button
                                type="button"
                                className="btn btn-sm btn-ghost dash-watch-btn"
                                aria-pressed={d.watched}
                                onClick={() => toggleWatch(d)}
                                aria-label={d.watched ? `Stop watching ${d.ip}` : `Watch ${d.ip}`}
                                title={
                                  d.watched
                                    ? 'Watched: WARDEN raises alerts for this device. Click to stop.'
                                    : 'Watch this device for alerts and packet capture'
                                }
                              >
                                {d.watched ? (
                                  <Eye size={16} strokeWidth={1.5} aria-hidden="true" />
                                ) : (
                                  <EyeOff size={16} strokeWidth={1.5} aria-hidden="true" />
                                )}
                              </button>
                            )}
                            <ActionMenu
                              label={`Actions for ${d.ip}`}
                              items={[
                                {
                                  label: 'Open report',
                                  icon: <FileBarChart2 size={14} strokeWidth={1.5} aria-hidden="true" />,
                                  onClick: () => onNavigate('dossier', d.ip),
                                },
                                {
                                  label: 'Scan ports and CVEs',
                                  icon: <Crosshair size={14} strokeWidth={1.5} aria-hidden="true" />,
                                  onClick: () => onNavigate('sonar', d.ip),
                                },
                                ...(isAdmin
                                  ? [
                                      {
                                        label: mitmActive ? 'Stop redirecting traffic (MITM)' : 'Redirect traffic (MITM)',
                                        icon: <Radio size={14} strokeWidth={1.5} aria-hidden="true" />,
                                        disabled: protectedHost,
                                        title: protectedHost ? 'Router and local host are protected' : undefined,
                                        onClick: () => setConfirmAction({ device: d, kind: 'mitm' as const, next: !mitmActive }),
                                      },
                                      {
                                        label: d.arp_blocked ? 'Unblock' : 'Block',
                                        icon: <ShieldOff size={14} strokeWidth={1.5} aria-hidden="true" />,
                                        danger: !d.arp_blocked,
                                        disabled: protectedHost,
                                        title: protectedHost ? 'Router and local host cannot be isolated' : undefined,
                                        onClick: () =>
                                          setConfirmAction({ device: d, kind: 'arp-block' as const, next: !d.arp_blocked }),
                                      },
                                    ]
                                  : []),
                              ]}
                            />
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

        <div className="panel panel-flush panel-grow dash-todo">
          <div className="panel-head">
            <span className="panel-title">What needs you now</span>
            <button type="button" className="btn btn-sm btn-ghost" onClick={() => onNavigate('warden')}>
              All alerts <ArrowRight size={14} strokeWidth={1.5} aria-hidden="true" />
            </button>
          </div>
          <div className="panel-scroll-body dash-list-body">
            {todo.length === 0 ? (
              <div className="empty-state dash-empty-centered">
                <ShieldCheck size={16} strokeWidth={1.5} aria-hidden="true" />
                <span className="empty-state-title">
                  {alertsResp && devicesResp ? 'Nothing needs you now' : 'Loading'}
                </span>
                {alertsResp && devicesResp && (
                  <span>
                    {openAlerts.total > 0
                      ? `${openAlerts.total} less urgent alert${openAlerts.total === 1 ? '' : 's'} can wait in WARDEN.`
                      : 'No open alerts.'}
                  </span>
                )}
              </div>
            ) : (
              <LongList items={todo} step={50}>
                {(t) => (
                  <div key={t.key} className="dash-todo-item" data-tone={t.tone}>
                    <div className="dash-todo-text">
                      <span className="dash-todo-title">{t.title}</span>
                      <span className="dash-todo-detail">{t.detail}</span>
                    </div>
                    {t.action && (
                      <button type="button" className="btn btn-sm" onClick={t.action.run}>
                        {t.action.label}
                      </button>
                    )}
                  </div>
                )}
              </LongList>
            )}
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
