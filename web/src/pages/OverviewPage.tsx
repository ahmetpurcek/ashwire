import { useCallback, useEffect, useState } from 'react';
import { Eye, EyeOff, Radio, RefreshCw, ShieldAlert, ShieldOff, Crosshair } from 'lucide-react';
import { api } from '../lib/api';
import { ashWs } from '../lib/ws';
import { formatBps, formatNum, visibilityLabel } from '../lib/format';
import type { AtlasGraphResponse, DeviceItem, DevicesResponse, SystemStatus, VisibilitySummary } from '../lib/types';
import { AtlasCanvas } from '../components/AtlasCanvas';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { useToast } from '../components/ToastContext';

interface OverviewPageProps {
  status: SystemStatus | null;
  isAdmin: boolean;
  onNavigate: (page: string, param?: string) => void;
}

export function OverviewPage({ status, isAdmin, onNavigate }: OverviewPageProps) {
  const { push } = useToast();
  const [devicesResp, setDevicesResp] = useState<DevicesResponse | null>(null);
  const [vis, setVis] = useState<VisibilitySummary | null>(null);
  const [graph, setGraph] = useState<AtlasGraphResponse | null>(null);
  const [layout, setLayout] = useState(0);
  const [showExternal, setShowExternal] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [search, setSearch] = useState('');

  const [confirmTarget, setConfirmTarget] = useState<{
    device: DeviceItem;
    kind: 'arp-block' | 'mitm';
    nextValue: boolean;
  } | null>(null);
  const [actionBusy, setActionBusy] = useState(false);

  const loadAll = useCallback(() => {
    api.get<DevicesResponse>('/api/devices').then(setDevicesResp).catch(() => {});
    api.get<VisibilitySummary>('/api/visibility/summary').then(setVis).catch(() => {});
    api
      .get<AtlasGraphResponse>(`/api/atlas/graph?external=${showExternal ? 1 : 0}&layout=${layout}`)
      .then(setGraph)
      .catch(() => {});
  }, [layout, showExternal]);

  useEffect(() => {
    loadAll();
    const timer = window.setInterval(loadAll, 5000);
    const unsub = ashWs.subscribe((ev) => {
      if (ev.type === 'devices_updated') loadAll();
    });
    return () => {
      window.clearInterval(timer);
      unsub();
    };
  }, [loadAll]);

  async function triggerScan() {
    setScanning(true);
    try {
      const res = await api.post<DevicesResponse>('/api/devices/scan', {});
      setDevicesResp(res);
      push(`Discovery complete — ${res.devices.length} devices visible`);
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Scan failed', 'error');
    } finally {
      setScanning(false);
    }
  }

  async function toggleWatchlist(d: DeviceItem) {
    try {
      if (d.watched) {
        await api.del(`/api/scope/watchlist/${encodeURIComponent(d.ip)}`);
        push(`Removed ${d.ip} from watchlist`);
      } else {
        await api.post('/api/scope/watchlist', { ip: d.ip });
        push(`Added ${d.ip} to watchlist`);
      }
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Failed to update watchlist', 'error');
    }
  }

  async function confirmActiveAction() {
    if (!confirmTarget) return;
    setActionBusy(true);
    try {
      const { device, kind, nextValue } = confirmTarget;
      if (kind === 'arp-block') {
        await api.post(`/api/devices/${encodeURIComponent(device.ip)}/arp-block`, {
          block: nextValue,
          mac: device.mac,
        });
        push(nextValue ? `Isolated ${device.ip} via ARP black-hole` : `Restored ${device.ip} network access`);
      } else {
        await api.post(`/api/devices/${encodeURIComponent(device.ip)}/mitm`, { enable: nextValue });
        push(nextValue ? `Active MITM capture started for ${device.ip}` : 'Active MITM capture stopped');
      }
      setConfirmTarget(null);
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Action failed', 'error');
    } finally {
      setActionBusy(false);
    }
  }

  const devices = (devicesResp?.devices || []).filter((d) => {
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      d.ip.toLowerCase().includes(q) ||
      d.hostname.toLowerCase().includes(q) ||
      d.mac.toLowerCase().includes(q) ||
      d.vendor.toLowerCase().includes(q)
    );
  });

  const totalVis = Math.max(1, vis?.total_devices || 0);

  return (
    <>
      <div className="page-header">
        <div className="page-header-copy">
          <h1>Network overview</h1>
          <p className="page-subtitle">
            Live LAN topology, honest visibility coverage, and direct device controls on{' '}
            <span className="mono">{devicesResp?.network_range || status?.network_range || 'local subnet'}</span>.
          </p>
        </div>
        <div className="page-actions">
          <button type="button" className="btn" onClick={() => onNavigate('sensors')}>
            Add agent or router flow
          </button>
          {isAdmin && (
            <button type="button" className="btn btn-primary" disabled={scanning} onClick={triggerScan}>
              <RefreshCw size={14} strokeWidth={1.5} />
              {scanning ? 'Scanning LAN...' : 'Scan devices'}
            </button>
          )}
        </div>
      </div>

      {/* 4 compact stat cards */}
      <div className="grid-4">
        <div className="stat-card">
          <span className="stat-label">
            <span>Discovered devices</span>
            <span className="dot dot-signal" />
          </span>
          <span className="stat-value">{status?.device_count ?? devicesResp?.devices.length ?? 0}</span>
          <span className="stat-meta">
            {status?.watchlist_count ?? 0} on watchlist · iface {status?.local_iface || 'auto'}
          </span>
        </div>

        <div className="stat-card">
          <span className="stat-label">
            <span>IDS alerts</span>
            <span className={`dot ${(status?.total_alerts ?? 0) > 0 ? 'dot-ember' : 'dot-signal'}`} />
          </span>
          <span className="stat-value">{formatNum(status?.total_alerts ?? 0)}</span>
          <span className="stat-meta">{formatNum(status?.packets_processed ?? 0)} packets analyzed</span>
        </div>

        <div className="stat-card">
          <span className="stat-label">
            <span>Visibility coverage</span>
            <span className={`dot ${(vis?.coverage_percent ?? 0) >= 70 ? 'dot-signal' : 'dot-amber'}`} />
          </span>
          <span className="stat-value">{vis?.coverage_percent ?? 0}%</span>
          <span className="stat-meta">
            {vis?.monitored_devices ?? 0} deep monitored · {vis?.unmonitored_devices ?? 0} ARP only
          </span>
        </div>

        <div className="stat-card">
          <span className="stat-label">
            <span>Active sensors</span>
            <span className="dot dot-steel" />
          </span>
          <span className="stat-value">
            {(status?.agents_online ?? 0) + (status?.probes_online ?? 0) + (status?.netflow_running ? 1 : 0)}
          </span>
          <span className="stat-meta">
            {status?.agents_online ?? 0} agents · {status?.probes_online ?? 0} probes ·{' '}
            {status?.netflow_running ? 'NetFlow on' : 'NetFlow off'}
          </span>
        </div>
      </div>

      {/* Visibility Coverage Breakdown */}
      <div className="card">
        <div className="card-head-plain">
          <div>
            <h2>Visibility coverage</h2>
            <p className="muted" style={{ fontSize: 12.5 }}>
              Shows how deeply Ashwire sees each host. Devices marked ARP discovery only have no deep traffic visibility yet.
            </p>
          </div>
          <span className="mono" style={{ fontSize: 13, color: 'var(--ink-secondary)', whiteSpace: 'nowrap' }}>
            {vis?.monitored_devices ?? 0} / {vis?.total_devices ?? 0} covered
          </span>
        </div>

        <div className="seg-bar" role="img" aria-label="Visibility breakdown">
          {(vis?.full_dpi_span ?? 0) > 0 && (
            <div
              className="seg-bar-item"
              style={{ width: `${((vis!.full_dpi_span / totalVis) * 100).toFixed(1)}%`, background: 'var(--signal)' }}
              title={`Mirror / SPAN DPI: ${vis!.full_dpi_span}`}
            />
          )}
          {(vis?.endpoint_agent ?? 0) > 0 && (
            <div
              className="seg-bar-item"
              style={{ width: `${((vis!.endpoint_agent / totalVis) * 100).toFixed(1)}%`, background: '#49b885' }}
              title={`Endpoint Agent: ${vis!.endpoint_agent}`}
            />
          )}
          {(vis?.router_flow ?? 0) > 0 && (
            <div
              className="seg-bar-item"
              style={{ width: `${((vis!.router_flow / totalVis) * 100).toFixed(1)}%`, background: 'var(--steel)' }}
              title={`Router NetFlow/sFlow: ${vis!.router_flow}`}
            />
          )}
          {(vis?.active_mitm ?? 0) > 0 && (
            <div
              className="seg-bar-item"
              style={{ width: `${((vis!.active_mitm / totalVis) * 100).toFixed(1)}%`, background: 'var(--amber)' }}
              title={`Active MITM: ${vis!.active_mitm}`}
            />
          )}
          {(vis?.arp_only ?? 0) > 0 && (
            <div
              className="seg-bar-item"
              style={{ width: `${((vis!.arp_only / totalVis) * 100).toFixed(1)}%`, background: '#3a3a42' }}
              title={`ARP Discovery Only: ${vis!.arp_only}`}
            />
          )}
        </div>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 16, fontSize: 12.5, color: 'var(--ink-secondary)' }}>
          <span className="num">
            <span className="dot dot-signal" style={{ marginRight: 6 }} />
            Mirror / SPAN DPI: <strong>{vis?.full_dpi_span ?? 0}</strong>
          </span>
          <span className="num">
            <span className="dot" style={{ background: '#49b885', marginRight: 6 }} />
            Endpoint Agent: <strong>{vis?.endpoint_agent ?? 0}</strong>
          </span>
          <span className="num">
            <span className="dot dot-steel" style={{ marginRight: 6 }} />
            Router Flow: <strong>{vis?.router_flow ?? 0}</strong>
          </span>
          <span className="num">
            <span className="dot dot-amber" style={{ marginRight: 6 }} />
            Active MITM: <strong>{vis?.active_mitm ?? 0}</strong>
          </span>
          <span className="num">
            <span className="dot" style={{ background: '#52525c', marginRight: 6 }} />
            ARP discovery only: <strong>{vis?.arp_only ?? 0}</strong>
          </span>
        </div>
      </div>

      {/* Live ATLAS Topology */}
      <div className="card">
        <div className="card-head-plain">
          <div>
            <h2>Live topology (ATLAS)</h2>
            <p className="muted" style={{ fontSize: 12.5 }}>
              Click any node to inspect GeoIP, throughput, and threat scores. Drag to pan, scroll to zoom.
            </p>
          </div>
          <div
            style={{ display: 'flex', alignItems: 'center', gap: 12, fontSize: 12.5, whiteSpace: 'nowrap' }}
            className="mono muted"
          >
            <span>{graph?.summary.lan_count ?? 0} LAN</span>
            <span>{graph?.summary.ext_count ?? 0} ext</span>
            <span>{formatBps(graph?.summary.total_bps ?? 0)}</span>
          </div>
        </div>

        <AtlasCanvas
          graph={graph}
          layout={layout}
          showExternal={showExternal}
          onChangeLayout={setLayout}
          onToggleExternal={() => setShowExternal((v) => !v)}
          onJumpToIp={(ip) => onNavigate('siphon', `ip == ${ip}`)}
        />

        {(graph?.attack_paths.length ?? 0) > 0 && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            <span className="field-label">Active attack paths</span>
            {graph!.attack_paths.map((ap, i) => {
              const hopsStr = ap.hops.join(' → ');
              const cleanSummary = ap.summary.replace(/^[\d.]+\s*->\s*[\d.]+\s*/, '');
              return (
                <div key={i} className="callout callout-danger" style={{ padding: '8px 12px', alignItems: 'center' }}>
                  <ShieldAlert size={15} strokeWidth={1.5} style={{ flexShrink: 0 }} />
                  <span className="mono" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
                    {hopsStr}
                  </span>
                  <span className="secondary" style={{ marginLeft: 'auto', fontSize: 12 }}>
                    {cleanSummary || ap.summary} · score {ap.max_score.toFixed(0)}
                  </span>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* LAN Devices Table with directly visible, clearly explained controls */}
      <div className="card card-flush">
        <div className="card-head">
          <div>
            <h2>LAN devices</h2>
            <p className="muted" style={{ fontSize: 12.5 }}>
              Watchlist focuses alerts; ARP Black-Hole cuts a host from the LAN; Active MITM redirects a single host&apos;s traffic for packet inspection when no agent or mirror port exists.
            </p>
          </div>
          <div style={{ width: 220 }}>
            <input
              className="input"
              placeholder="Filter IP, host, MAC..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
        </div>

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Device</th>
                <th>IP &amp; MAC</th>
                <th>Vendor</th>
                <th>Visibility</th>
                <th>Risk</th>
                <th className="cell-right">Direct controls</th>
              </tr>
            </thead>
            <tbody>
              {devices.length === 0 ? (
                <tr>
                  <td colSpan={6}>
                    <div className="empty-state">
                      <span className="empty-state-title">No devices match this filter</span>
                      <span>Click Scan devices to discover hosts on your subnet.</span>
                    </div>
                  </td>
                </tr>
              ) : (
                devices.map((d) => {
                  const v = visibilityLabel(d.visibility);
                  const protectedHost = d.is_gateway || d.is_local;
                  return (
                    <tr key={d.ip}>
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                          <span
                            className={`dot ${
                              d.arp_blocked ? 'dot-amber' : d.risk >= 60 ? 'dot-ember' : 'dot-signal'
                            }`}
                          />
                          <div>
                            <div style={{ fontWeight: 500 }}>
                              {d.hostname || d.type || 'Unnamed host'}
                              {d.is_gateway && (
                                <span className="badge badge-steel" style={{ marginLeft: 8 }}>
                                  Gateway
                                </span>
                              )}
                              {d.is_local && (
                                <span className="badge badge-signal" style={{ marginLeft: 8 }}>
                                  This host
                                </span>
                              )}
                            </div>
                            {d.arp_blocked && (
                              <span style={{ fontSize: 11.5, color: 'var(--amber)' }}>Isolated by ARP Black-Hole</span>
                            )}
                          </div>
                        </div>
                      </td>
                      <td>
                        <div className="mono" style={{ fontSize: 12.5 }}>
                          {d.ip}
                        </div>
                        <div className="mono muted" style={{ fontSize: 11.5 }}>
                          {d.mac || '—'}
                        </div>
                      </td>
                      <td className="secondary">{d.vendor || 'Unknown'}</td>
                      <td>
                        <span className={`badge ${v.tone}`}>{v.label}</span>
                      </td>
                      <td>
                        <span
                          className={`badge mono ${
                            d.risk >= 70 ? 'badge-critical' : d.risk >= 40 ? 'badge-high' : ''
                          }`}
                        >
                          {d.risk}
                        </span>
                      </td>
                      <td className="cell-right">
                        <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => onNavigate('sonar', d.ip)}
                            title="Scan open ports and CVEs on this device"
                          >
                            <Crosshair size={13} strokeWidth={1.5} />
                            Scan
                          </button>

                          {isAdmin && (
                            <>
                              <button
                                type="button"
                                className={`btn btn-sm ${d.watched ? 'btn-primary' : ''}`}
                                onClick={() => toggleWatchlist(d)}
                                title="Include this host in your priority watchlist"
                              >
                                {d.watched ? <Eye size={13} strokeWidth={1.5} /> : <EyeOff size={13} strokeWidth={1.5} />}
                                {d.watched ? 'Watched' : 'Watch'}
                              </button>

                              <button
                                type="button"
                                className="btn btn-sm"
                                disabled={protectedHost}
                                title={
                                  protectedHost
                                    ? 'Gateway and local host are protected from active MITM'
                                    : 'Redirect this host through Ashwire via ARP for live packet capture'
                                }
                                onClick={() =>
                                  setConfirmTarget({
                                    device: d,
                                    kind: 'mitm',
                                    nextValue: d.visibility !== 'active_mitm',
                                  })
                                }
                              >
                                <Radio size={13} strokeWidth={1.5} />
                                {d.visibility === 'active_mitm' ? 'Stop MITM' : 'MITM'}
                              </button>

                              <button
                                type="button"
                                className={`btn btn-sm ${d.arp_blocked ? 'btn-primary' : 'btn-danger-ghost'}`}
                                disabled={protectedHost}
                                title={
                                  protectedHost
                                    ? 'Gateway and local host cannot be isolated'
                                    : 'Cut network access immediately using ARP Black-Hole isolation'
                                }
                                onClick={() =>
                                  setConfirmTarget({
                                    device: d,
                                    kind: 'arp-block',
                                    nextValue: !d.arp_blocked,
                                  })
                                }
                              >
                                <ShieldOff size={13} strokeWidth={1.5} />
                                {d.arp_blocked ? 'Unblock' : 'ARP Block'}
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

      <ConfirmDialog
        open={!!confirmTarget}
        onOpenChange={(o) => !o && setConfirmTarget(null)}
        danger={confirmTarget?.kind === 'arp-block' && confirmTarget.nextValue}
        busy={actionBusy}
        title={
          confirmTarget?.kind === 'arp-block'
            ? confirmTarget.nextValue
              ? `Isolate ${confirmTarget.device.ip} with ARP Black-Hole?`
              : `Restore network access for ${confirmTarget.device.ip}?`
            : confirmTarget?.nextValue
              ? `Start Active MITM capture on ${confirmTarget.device.ip}?`
              : `Stop Active MITM capture?`
        }
        description={
          confirmTarget?.kind === 'arp-block'
            ? confirmTarget.nextValue
              ? 'This sends spoofed ARP replies to drop all LAN and internet traffic for this host until you unblock it. Use this to quarantine a compromised machine immediately.'
              : 'Ashwire will stop ARP black-hole frames and restore normal ARP cache resolution for this host.'
            : confirmTarget?.nextValue
              ? 'Active MITM routes traffic between this single host and the gateway through Ashwire for deep packet inspection. Prefer an Endpoint Agent or Switch Mirror Port on production networks.'
              : 'Stops active ARP redirection and restores direct host-to-gateway forwarding.'
        }
        confirmLabel={
          confirmTarget?.kind === 'arp-block'
            ? confirmTarget.nextValue
              ? 'Isolate device'
              : 'Restore access'
            : confirmTarget?.nextValue
              ? 'Start MITM capture'
              : 'Stop MITM'
        }
        onConfirm={confirmActiveAction}
      />
    </>
  );
}
