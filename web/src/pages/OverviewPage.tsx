import { useCallback, useEffect, useState } from 'react';
import { RefreshCw, X } from 'lucide-react';
import { api } from '../lib/api';
import { ashWs } from '../lib/ws';
import { severityClass } from '../lib/format';
import type { NavKey } from '../App';
import type { DeviceItem, DevicesResponse, SystemStatus, WardenAlert, WardenAlertsResponse } from '../lib/types';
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
  const [alertsResp, setAlertsResp] = useState<WardenAlertsResponse | null>(null);
  const [search, setSearch] = useState('');
  const [bottomTab, setBottomTab] = useState<'threats' | 'discovery'>('threats');
  const [scanCount, setScanCount] = useState(1);
  const [scanning, setScanning] = useState(false);

  const [confirmBlock, setConfirmBlock] = useState<{ device: DeviceItem; block: boolean } | null>(null);
  const [blockBusy, setBlockBusy] = useState(false);

  const loadAll = useCallback(() => {
    api.get<DevicesResponse>('/api/devices').then(setDevicesResp).catch(() => {});
    api.get<WardenAlertsResponse>('/api/warden/alerts?limit=40').then(setAlertsResp).catch(() => {});
  }, []);

  useEffect(() => {
    loadAll();
    const t = window.setInterval(() => {
      loadAll();
      setScanCount((c) => c + 1);
    }, 15000);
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
      setScanCount((c) => c + 1);
      push(`Discovery complete — ${res.devices.length} devices found`);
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
      } else {
        await api.post('/api/scope/watchlist', { ip: d.ip });
      }
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Watchlist update failed', 'error');
    }
  }

  async function watchAll() {
    try {
      await api.post('/api/scope/watchlist', { all: true });
      push('All LAN devices added to Watchlist');
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Failed', 'error');
    }
  }

  async function clearWatchlist() {
    try {
      await api.del('/api/scope/watchlist/all');
      push('Watchlist cleared');
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Failed', 'error');
    }
  }

  async function executeBlock() {
    if (!confirmBlock) return;
    setBlockBusy(true);
    try {
      await api.post(`/api/devices/${encodeURIComponent(confirmBlock.device.ip)}/arp-block`, {
        block: confirmBlock.block,
        mac: confirmBlock.device.mac,
      });
      push(
        confirmBlock.block
          ? `Isolated ${confirmBlock.device.ip} from LAN (ARP Black-Hole)`
          : `Unblocked ${confirmBlock.device.ip}`,
      );
      setConfirmBlock(null);
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'ARP Block action failed', 'error');
    } finally {
      setBlockBusy(false);
    }
  }

  const allDevices = devicesResp?.devices || [];
  const filteredDevices = allDevices.filter((d) => {
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      d.ip.toLowerCase().includes(q) ||
      d.hostname.toLowerCase().includes(q) ||
      d.mac.toLowerCase().includes(q) ||
      d.vendor.toLowerCase().includes(q)
    );
  });

  const watchedDevices = allDevices.filter((d) => d.watched);
  const blockedList =
    devicesResp?.blocked_devices && devicesResp.blocked_devices.length > 0
      ? devicesResp.blocked_devices
      : allDevices
          .filter((d) => d.arp_blocked)
          .map((d) => ({ ip: d.ip, mac: d.mac, blocked_at: 'Active' }));

  const alerts: WardenAlert[] = alertsResp?.alerts || [];
  const activeAlerts = alerts.filter((a) => a.status !== 3);
  const critCount = activeAlerts.filter((a) => a.severity.toUpperCase() === 'CRITICAL').length;
  const highCount = activeAlerts.filter((a) => a.severity.toUpperCase() === 'HIGH').length;

  const sourcesLabel =
    (status?.agents_online ?? 0) > 0 || (status?.probes_online ?? 0) > 0 || status?.netflow_running
      ? 'Hybrid NDR'
      : 'Local only';

  return (
    <div className="console-split console-split-wide-left">
      {/* LEFT RAIL: Network Devices */}
      <aside className="console-rail">
        <div className="panel-head-plain">
          <div>
            <div className="panel-title">Network Devices</div>
            <div className="muted num" style={{ fontSize: 11.5, marginTop: 2 }}>
              {allDevices.length} found · {watchedDevices.length} watched
            </div>
          </div>
          <span className="pill pill-amber">
            <span className="dot dot-amber" />
            Live
          </span>
        </div>

        <input
          className="input"
          placeholder="Search IP, name, or vendor..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />

        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            fontSize: 11,
            color: 'var(--ink-muted)',
            padding: '0 4px',
          }}
        >
          <span>Device</span>
          <span>Watch · Block</span>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
          {filteredDevices.map((d) => {
            const protectedHost = d.is_gateway || d.is_local;
            return (
              <div
                key={d.ip}
                className="rail-row"
                data-blocked={d.arp_blocked}
                style={{ cursor: 'pointer' }}
                onClick={() => onNavigate('dossier', d.ip)}
              >
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                    <span className={`dot ${d.arp_blocked ? 'dot-ember' : 'dot-amber'}`} />
                    <span
                      className="mono"
                      style={{
                        fontSize: 12.5,
                        fontWeight: 600,
                        color: d.arp_blocked ? 'var(--ember-bright)' : 'var(--ink-primary)',
                      }}
                    >
                      {d.ip}
                    </span>
                    {d.is_gateway && <span className="pill pill-amber">Router</span>}
                    {d.is_local && <span className="pill pill-amber">This PC</span>}
                    {d.arp_blocked && <span className="pill pill-critical">Blocked</span>}
                    {!d.is_gateway && !d.is_local && !d.arp_blocked && d.watched && (
                      <span className="pill pill-amber">Watched</span>
                    )}
                  </div>
                  <div className="mono muted truncate" style={{ fontSize: 11, marginTop: 2 }}>
                    {d.hostname || d.vendor || 'host'} · {d.mac || '—'}
                  </div>
                </div>

                {isAdmin && (
                  <div
                    style={{ display: 'inline-flex', gap: 4, flexShrink: 0 }}
                    onClick={(e) => e.stopPropagation()}
                  >
                    <button
                      type="button"
                      className={`btn btn-sm ${d.watched ? 'btn-amber' : ''}`}
                      onClick={() => toggleWatch(d)}
                      title="Toggle Watchlist monitoring for this host"
                    >
                      {d.watched && <span className="dot dot-amber" style={{ width: 5, height: 5 }} />}
                      Watch
                    </button>
                    <button
                      type="button"
                      className={`btn btn-sm ${d.arp_blocked ? 'btn-ember' : ''}`}
                      disabled={protectedHost}
                      title={
                        protectedHost
                          ? 'Router and local PC are protected'
                          : d.arp_blocked
                            ? 'Restore LAN access'
                            : 'Isolate device via ARP Black-Hole'
                      }
                      onClick={() => setConfirmBlock({ device: d, block: !d.arp_blocked })}
                    >
                      {d.arp_blocked ? 'Unblock' : 'Block'}
                    </button>
                  </div>
                )}
              </div>
            );
          })}
        </div>

        <div
          style={{
            marginTop: 'auto',
            paddingTop: 8,
            borderTop: '1px solid var(--border-subtle)',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            fontSize: 11,
            color: 'var(--ink-muted)',
          }}
        >
          <span>Auto-refresh every 15s</span>
          <span className="mono">Scan #{scanCount}</span>
        </div>
      </aside>

      {/* RIGHT WORKSPACE */}
      <section className="console-work">
        {/* Top 3 KPI cards */}
        <div className="grid-3">
          <div className="kpi-card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
              <div>
                <div className="kpi-label">
                  <span className="dot" style={{ background: 'var(--ink-secondary)' }} />
                  Connected Devices
                </div>
                <div className="kpi-value" style={{ marginTop: 4 }}>
                  {allDevices.length}
                </div>
              </div>
              {isAdmin && (
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={scanning}
                  onClick={triggerScan}
                >
                  <RefreshCw size={12} strokeWidth={1.6} />
                  {scanning ? 'Scanning...' : 'Network Setup'}
                </button>
              )}
            </div>
            <div className="kpi-sub mono">
              {devicesResp?.local_iface || status?.local_iface || 'eth0'} ·{' '}
              {devicesResp?.network_range || status?.network_range || 'LAN'}
            </div>
          </div>

          <div
            className="kpi-card"
            style={{ cursor: 'pointer' }}
            onClick={() => onNavigate('warden')}
          >
            <div className="kpi-label">
              <span className="dot dot-ember" />
              Active Threats
            </div>
            <div className="kpi-value" style={{ color: activeAlerts.length > 0 ? 'var(--ember-bright)' : undefined, marginTop: 4 }}>
              {activeAlerts.length}
            </div>
            <div className="kpi-sub">
              {critCount} critical · {highCount} high — click to review
            </div>
          </div>

          <div
            className="kpi-card"
            style={{ cursor: 'pointer' }}
            onClick={() => onNavigate('sensors')}
          >
            <div className="kpi-label">
              <span className="dot" style={{ background: 'var(--ink-secondary)' }} />
              Monitoring Sources
            </div>
            <div className="kpi-value" style={{ fontSize: 20, marginTop: 6 }}>
              {sourcesLabel}
            </div>
            <div className="kpi-sub">
              Agents: {status?.agents_online ?? 0} · Router Flow: {status?.netflow_running ? 'On' : 'Off'} · Probes:{' '}
              {status?.probes_online ?? 0}
            </div>
          </div>
        </div>

        {/* Middle Row: Watchlist + Blocked Devices */}
        <div className="grid-2">
          <div className="panel" style={{ minHeight: 215 }}>
            <div className="panel-head-plain">
              <div className="panel-title">
                Watchlist
                <span className="pill pill-amber mono">{watchedDevices.length}</span>
              </div>
              {isAdmin && (
                <div style={{ display: 'flex', gap: 6 }}>
                  <button type="button" className="btn btn-sm" onClick={watchAll}>
                    Watch All
                  </button>
                  <button type="button" className="btn btn-sm" onClick={clearWatchlist}>
                    Clear
                  </button>
                </div>
              )}
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 5, maxHeight: 165, overflowY: 'auto' }}>
              {watchedDevices.length === 0 ? (
                <div className="empty-state" style={{ padding: 16 }}>
                  No devices on watchlist — click Watch All to inspect LAN hosts.
                </div>
              ) : (
                watchedDevices.map((d) => (
                  <div key={d.ip} className="rail-row" style={{ padding: '5px 9px' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
                      <span className={`dot ${d.risk >= 60 ? 'dot-ember' : 'dot-amber'}`} />
                      <span className="mono" style={{ fontSize: 12.5, fontWeight: 500 }}>
                        {d.ip}
                      </span>
                      <span className="mono muted truncate" style={{ fontSize: 11.5 }}>
                        {d.mac}
                      </span>
                    </div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                      <span className="pill pill-amber">Watched</span>
                      {isAdmin && (
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          style={{ padding: '0 4px' }}
                          onClick={() => toggleWatch(d)}
                          aria-label={`Remove ${d.ip} from watchlist`}
                        >
                          <X size={12} strokeWidth={1.6} />
                        </button>
                      )}
                    </div>
                  </div>
                ))
              )}
            </div>

            <div className="muted" style={{ fontSize: 11.5, marginTop: 'auto' }}>
              Active: packet capture &amp; threat alerts watch these devices.
            </div>
          </div>

          <div className="panel" style={{ minHeight: 215 }}>
            <div className="panel-head-plain">
              <div className="panel-title">
                Blocked Devices
                <span className={`pill mono ${blockedList.length > 0 ? 'pill-critical' : ''}`}>
                  {blockedList.length}
                </span>
              </div>
              <span className="pill pill-amber">
                <span className="dot dot-amber" />
                {devicesResp?.arp_block_ready === false && !status?.demo_mode ? 'Root needed' : 'Ready'}
              </span>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 6, maxHeight: 165, overflowY: 'auto' }}>
              {blockedList.length === 0 ? (
                <div className="empty-state" style={{ padding: 16 }}>
                  No devices currently isolated.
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
                    <div key={b.ip} className="rail-row" data-blocked="true" style={{ padding: '8px 10px' }}>
                      <div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                          <span className="dot dot-ember" />
                          <span className="mono" style={{ color: 'var(--ember-bright)', fontWeight: 600 }}>
                            {b.ip}
                          </span>
                        </div>
                        <div className="mono muted" style={{ fontSize: 11.5, marginTop: 2 }}>
                          {b.mac || '—'} · Blocked {b.blocked_at ? `at ${b.blocked_at}` : 'active'}
                        </div>
                      </div>
                      {isAdmin && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => setConfirmBlock({ device: dev, block: false })}
                        >
                          Unblock
                        </button>
                      )}
                    </div>
                  );
                })
              )}
            </div>

            <div className="muted" style={{ fontSize: 11.5, marginTop: 'auto' }}>
              Isolated devices lose LAN access until you unblock them.
            </div>
          </div>
        </div>

        {/* Bottom Panel: Recent Threats | Discovery Log */}
        <div className="panel panel-flush">
          <div className="panel-head">
            <div className="seg-group">
              <button
                type="button"
                className="seg-btn"
                data-active={bottomTab === 'threats'}
                onClick={() => setBottomTab('threats')}
              >
                Recent Threats ({activeAlerts.length})
              </button>
              <button
                type="button"
                className="seg-btn"
                data-active={bottomTab === 'discovery'}
                onClick={() => setBottomTab('discovery')}
              >
                Discovery Log ({allDevices.length})
              </button>
            </div>
            <button type="button" className="btn btn-sm" onClick={() => onNavigate('warden')}>
              Open in WARDEN
            </button>
          </div>

          {bottomTab === 'threats' ? (
            <div style={{ padding: 12, display: 'flex', flexDirection: 'column', gap: 7 }}>
              {activeAlerts.length === 0 ? (
                <div className="empty-state">No active threats detected on the network.</div>
              ) : (
                activeAlerts.slice(0, 10).map((a) => (
                  <div
                    key={`${a.seq}-${a.index}`}
                    className="threat-card"
                    data-sev={a.severity.toUpperCase()}
                    style={{ cursor: 'pointer' }}
                    onClick={() => onNavigate('warden')}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                        <span className={`pill ${severityClass(a.severity)}`}>{a.severity}</span>
                        <span className={`pill ${a.direction === 'OUTBOUND' ? 'pill-critical' : 'pill-amber'}`}>
                          {a.direction === 'LATERAL' ? 'Internal' : a.direction}
                        </span>
                        <span style={{ fontWeight: 600, fontSize: 13 }}>{a.sig_name}</span>
                      </div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <span className="mono muted" style={{ fontSize: 11.5 }}>
                          {a.timestamp}
                        </span>
                        <span className="pill pill-amber">{TRIAGE_MAP[a.status] || 'New'}</span>
                      </div>
                    </div>
                    <div className="mono secondary" style={{ fontSize: 11.5 }}>
                      <span style={{ color: 'var(--ember-bright)' }}>
                        {a.src_ip}
                        {a.src_port > 0 ? `:${a.src_port}` : ''} -&gt; {a.dst_ip}
                        {a.dst_port > 0 ? `:${a.dst_port}` : ''}
                      </span>
                      {' · '}
                      <span className="muted">{a.description}</span>
                    </div>
                  </div>
                ))
              )}
            </div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>IP Address</th>
                    <th>Hostname</th>
                    <th>MAC</th>
                    <th>Vendor</th>
                    <th>Visibility</th>
                    <th className="cell-right">Risk</th>
                  </tr>
                </thead>
                <tbody>
                  {allDevices.map((d) => (
                    <tr key={d.ip} style={{ cursor: 'pointer' }} onClick={() => onNavigate('dossier', d.ip)}>
                      <td className="mono">{d.ip}</td>
                      <td>{d.hostname || '—'}</td>
                      <td className="mono muted">{d.mac || '—'}</td>
                      <td className="secondary">{d.vendor || 'Unknown'}</td>
                      <td>
                        <span className="pill">{d.visibility}</span>
                      </td>
                      <td className="cell-right mono">{d.risk}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>

      <ConfirmDialog
        open={!!confirmBlock}
        onOpenChange={(o) => !o && setConfirmBlock(null)}
        danger={Boolean(confirmBlock?.block)}
        busy={blockBusy}
        title={
          confirmBlock?.block
            ? `Isolate ${confirmBlock.device.ip} from LAN?`
            : `Unblock ${confirmBlock?.device.ip}?`
        }
        description={
          confirmBlock?.block
            ? 'ARP Black-Hole cuts all LAN and internet connectivity for this device immediately until you click Unblock.'
            : 'Restores normal ARP cache resolution and LAN connectivity for this host.'
        }
        confirmLabel={confirmBlock?.block ? 'Isolate Device' : 'Unblock'}
        onConfirm={executeBlock}
      />
    </div>
  );
}
