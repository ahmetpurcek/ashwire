import React, { useCallback, useEffect, useState } from 'react';
import * as Tabs from '@radix-ui/react-tabs';
import * as Switch from '@radix-ui/react-switch';
import { Ban, Gauge, Plus, Router, Trash2 } from 'lucide-react';
import { api } from '../lib/api';
import type { ArbiterObservation, ArbiterRateLimit, ArbiterRule } from '../lib/types';
import { useToast } from '../components/ToastContext';

import { formatNum } from '../lib/format';

const BLOCK_MODES = [
  { id: 0, label: 'DNS Sinkhole', short: 'DNS Sinkhole' },
  { id: 1, label: 'TCP RST Injection', short: 'TCP RST' },
  { id: 2, label: 'DNS + TCP RST (Recommended)', short: 'DNS + TCP RST' },
];

export function ArbiterPage({ isAdmin }: { isAdmin: boolean }) {
  const { push } = useToast();
  const [tab, setTab] = useState('domains');

  const [rules, setRules] = useState<ArbiterRule[]>([]);
  const [stats, setStats] = useState({ enabled: false, raw_ready: false, fw_ready: false, sinkholed: 0, rst_sent: 0 });
  const [newIp, setNewIp] = useState('*');
  const [newDomain, setNewDomain] = useState('');
  const [newMode, setNewMode] = useState(2);

  const [obs, setObs] = useState<ArbiterObservation[]>([]);
  const [limits, setLimits] = useState<ArbiterRateLimit[]>([]);
  const [rlIp, setRlIp] = useState('');
  const [rlDown, setRlDown] = useState('2048');
  const [rlUp, setRlUp] = useState('1024');

  const [backend, setBackend] = useState({ active: false, type: 'local', nft_available: false, doh_block: false });
  const [bType, setBType] = useState('local');
  const [bEndpoint, setBEndpoint] = useState('');
  const [bUser, setBUser] = useState('');
  const [bPass, setBPass] = useState('');
  const [bToken, setBToken] = useState('');

  const loadAll = useCallback(() => {
    api
      .get<{ stats: typeof stats; rules: ArbiterRule[] }>('/api/arbiter/rules')
      .then((r) => {
        setStats(r.stats);
        setRules(r.rules || []);
      })
      .catch(() => {});
    api
      .get<{ observations: ArbiterObservation[] }>('/api/arbiter/observations')
      .then((r) => setObs(r.observations || []))
      .catch(() => {});
    api
      .get<{ ratelimits: ArbiterRateLimit[] }>('/api/arbiter/ratelimits')
      .then((r) => setLimits(r.ratelimits || []))
      .catch(() => {});
    api
      .get<typeof backend>('/api/arbiter/backend')
      .then((b) => {
        setBackend(b);
        if (b.type) setBType(b.type.toLowerCase());
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  async function addDomainRule(e: React.FormEvent) {
    e.preventDefault();
    if (!newDomain.trim()) return;
    try {
      await api.post('/api/arbiter/rules', {
        ip: newIp.trim() || '*',
        domain: newDomain.trim(),
        mode: newMode,
      });
      push(`Blocked ${newDomain.trim()} for ${newIp.trim() || 'all devices'}`);
      setNewDomain('');
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Failed to add rule', 'error');
    }
  }

  async function addRateLimit(e: React.FormEvent) {
    e.preventDefault();
    if (!rlIp.trim()) return;
    try {
      await api.post('/api/arbiter/ratelimits', {
        ip: rlIp.trim(),
        down_kbps: Number(rlDown) || 0,
        up_kbps: Number(rlUp) || 0,
      });
      push(`Applied speed cap to ${rlIp.trim()}`);
      setRlIp('');
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Failed to set speed limit', 'error');
    }
  }

  async function saveBackend(e: React.FormEvent) {
    e.preventDefault();
    try {
      await api.put('/api/arbiter/backend', {
        type: bType,
        endpoint: bEndpoint.trim(),
        username: bUser.trim(),
        password: bPass,
        token: bToken.trim(),
        tls_verify: true,
      });
      push('Firewall / router backend configuration saved');
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Failed to save backend', 'error');
    }
  }

  return (
    <>
      <div className="page-header">
        <div className="page-header-copy">
          <h1>Arbiter traffic policy</h1>
          <p className="page-subtitle">
            Block unwanted domains per host, inspect visited sites, enforce Linux tc/HTB bandwidth caps, and integrate with gateway firewalls.
          </p>
        </div>
        <div className="page-actions">
          <span className="badge mono">
            {stats.sinkholed} DNS blocked · {stats.rst_sent} TCP RSTs
          </span>
        </div>
      </div>

      <Tabs.Root value={tab} onValueChange={setTab}>
        <Tabs.List className="tabs-list">
          <Tabs.Trigger className="tabs-trigger" value="domains">
            Domain blocking
            <span className="nav-badge">{rules.length}</span>
          </Tabs.Trigger>
          <Tabs.Trigger className="tabs-trigger" value="visited">
            Visited sites
            <span className="nav-badge">{obs.length}</span>
          </Tabs.Trigger>
          <Tabs.Trigger className="tabs-trigger" value="limits">
            Speed limits (tc/HTB)
            <span className="nav-badge">{limits.length}</span>
          </Tabs.Trigger>
          <Tabs.Trigger className="tabs-trigger" value="backend">
            Firewall &amp; routers
          </Tabs.Trigger>
        </Tabs.List>

        <Tabs.Content value="domains" style={{ marginTop: 16, display: 'flex', flexDirection: 'column', gap: 14 }}>
          {isAdmin && (
            <form className="card" onSubmit={addDomainRule}>
              <div className="form-row">
                <div className="field" style={{ width: 180 }}>
                  <label className="field-label" htmlFor="arb-ip">
                    Target device IP
                  </label>
                  <input
                    id="arb-ip"
                    className="input mono"
                    value={newIp}
                    onChange={(e) => setNewIp(e.target.value)}
                    placeholder="* for all hosts"
                  />
                </div>
                <div className="field" style={{ flex: '1 1 240px' }}>
                  <label className="field-label" htmlFor="arb-dom">
                    Domain to block
                  </label>
                  <input
                    id="arb-dom"
                    className="input mono"
                    value={newDomain}
                    onChange={(e) => setNewDomain(e.target.value)}
                    placeholder="e.g. tiktok.com or malware-c2.example"
                  />
                </div>
                <div className="field" style={{ minWidth: 250 }}>
                  <label className="field-label" htmlFor="arb-mode">
                    Enforcement method
                  </label>
                  <select
                    id="arb-mode"
                    className="select"
                    value={newMode}
                    onChange={(e) => setNewMode(Number(e.target.value))}
                  >
                    {BLOCK_MODES.map((m) => (
                      <option key={m.id} value={m.id}>
                        {m.label}
                      </option>
                    ))}
                  </select>
                </div>
                <button type="submit" className="btn btn-primary" disabled={!newDomain.trim()}>
                  <Plus size={14} strokeWidth={1.5} />
                  Add block rule
                </button>
              </div>
              <span className="field-hint">
                DNS Sinkhole answers queries with 0.0.0.0; TCP RST terminates active TLS/SNI connections to that domain.
              </span>
            </form>
          )}

          <div className="card card-flush">
            <div className="card-head">
              <h2>Active domain block rules</h2>
              <span className="badge mono">{rules.length}</span>
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Device IP</th>
                    <th>Domain</th>
                    <th>Mode</th>
                    <th className="cell-right">Hits</th>
                    {isAdmin && <th className="cell-right">Action</th>}
                  </tr>
                </thead>
                <tbody>
                  {rules.length === 0 ? (
                    <tr>
                      <td colSpan={isAdmin ? 5 : 4}>
                        <div className="empty-state">
                          <Ban size={18} strokeWidth={1.5} />
                          <span className="empty-state-title">No domain blocks configured</span>
                        </div>
                      </td>
                    </tr>
                  ) : (
                    rules.map((r) => (
                      <tr key={`${r.index}-${r.domain}`}>
                        <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                          {r.ip}
                        </td>
                        <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                          {r.domain}
                        </td>
                        <td className="secondary" style={{ whiteSpace: 'nowrap' }}>
                          {BLOCK_MODES[r.mode]?.short || 'DNS + TCP RST'}
                        </td>
                        <td className="cell-right mono">{formatNum(r.hits)}</td>
                        {isAdmin && (
                          <td className="cell-right">
                            <button
                              type="button"
                              className="btn btn-sm btn-danger-ghost"
                              onClick={() =>
                                api
                                  .del(`/api/arbiter/rules/${r.index}`)
                                  .then(() => {
                                    push(`Unblocked ${r.domain}`);
                                    loadAll();
                                  })
                                  .catch((err) => push(err.message, 'error'))
                              }
                            >
                              <Trash2 size={13} strokeWidth={1.5} />
                              Remove
                            </button>
                          </td>
                        )}
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </Tabs.Content>

        <Tabs.Content value="visited" style={{ marginTop: 16 }}>
          <div className="card card-flush">
            <div className="card-head">
              <h2>Observed visited domains</h2>
              <span className="muted" style={{ fontSize: 12.5 }}>
                Extracted live from DNS queries and TLS SNI handshakes.
              </span>
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Device IP</th>
                    <th>Domain</th>
                    <th className="cell-right">Hits</th>
                    <th>State</th>
                    {isAdmin && <th className="cell-right">Quick action</th>}
                  </tr>
                </thead>
                <tbody>
                  {obs.length === 0 ? (
                    <tr>
                      <td colSpan={isAdmin ? 5 : 4}>
                        <div className="empty-state">
                          <span className="empty-state-title">No visited sites observed yet</span>
                        </div>
                      </td>
                    </tr>
                  ) : (
                    obs.map((o, i) => (
                      <tr key={i}>
                        <td className="mono">{o.ip}</td>
                        <td className="mono">{o.domain}</td>
                        <td className="cell-right mono">{o.count}</td>
                        <td>
                          {o.blocked ? (
                            <span className="badge badge-critical">Blocked</span>
                          ) : (
                            <span className="badge">Allowed</span>
                          )}
                        </td>
                        {isAdmin && (
                          <td className="cell-right">
                            {!o.blocked && (
                              <button
                                type="button"
                                className="btn btn-sm btn-danger-ghost"
                                onClick={() =>
                                  api
                                    .post('/api/arbiter/rules', { ip: o.ip, domain: o.domain, mode: 2 })
                                    .then(() => {
                                      push(`Blocked ${o.domain} for ${o.ip}`);
                                      loadAll();
                                    })
                                    .catch((err) => push(err.message, 'error'))
                                }
                              >
                                Block for host
                              </button>
                            )}
                          </td>
                        )}
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </Tabs.Content>

        <Tabs.Content value="limits" style={{ marginTop: 16, display: 'flex', flexDirection: 'column', gap: 14 }}>
          {isAdmin && (
            <form className="card" onSubmit={addRateLimit}>
              <div className="form-row">
                <div className="field" style={{ flex: '1 1 180px' }}>
                  <label className="field-label">Device IP</label>
                  <input
                    className="input mono"
                    value={rlIp}
                    onChange={(e) => setRlIp(e.target.value)}
                    placeholder="192.168.1.45"
                  />
                </div>
                <div className="field" style={{ width: 160 }}>
                  <label className="field-label">Download cap (Kbps)</label>
                  <input
                    className="input mono"
                    type="number"
                    min="0"
                    value={rlDown}
                    onChange={(e) => setRlDown(e.target.value)}
                  />
                </div>
                <div className="field" style={{ width: 160 }}>
                  <label className="field-label">Upload cap (Kbps)</label>
                  <input
                    className="input mono"
                    type="number"
                    min="0"
                    value={rlUp}
                    onChange={(e) => setRlUp(e.target.value)}
                  />
                </div>
                <button type="submit" className="btn btn-primary" disabled={!rlIp.trim()}>
                  <Gauge size={14} strokeWidth={1.5} />
                  Apply limit
                </button>
              </div>
              <span className="field-hint">
                Uses the Linux kernel tc/HTB scheduler to shape per-host throughput (set 0 for unlimited in one direction).
              </span>
            </form>
          )}

          <div className="card card-flush">
            <div className="card-head">
              <h2>Active bandwidth caps</h2>
              <span className="badge mono">{limits.length}</span>
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Device IP</th>
                    <th>Download cap</th>
                    <th>Upload cap</th>
                    <th>Kernel status</th>
                    {isAdmin && <th className="cell-right">Action</th>}
                  </tr>
                </thead>
                <tbody>
                  {limits.length === 0 ? (
                    <tr>
                      <td colSpan={isAdmin ? 5 : 4}>
                        <div className="empty-state">
                          <span className="empty-state-title">No speed limits active</span>
                        </div>
                      </td>
                    </tr>
                  ) : (
                    limits.map((l) => (
                      <tr key={l.ip}>
                        <td className="mono">{l.ip}</td>
                        <td className="mono">{l.down_kbps > 0 ? `${l.down_kbps} Kbps` : 'Unlimited'}</td>
                        <td className="mono">{l.up_kbps > 0 ? `${l.up_kbps} Kbps` : 'Unlimited'}</td>
                        <td>
                          <span className={`badge ${l.applied ? 'badge-signal' : 'badge-high'}`}>
                            {l.applied ? 'Kernel applied' : l.error_text || 'Pending'}
                          </span>
                        </td>
                        {isAdmin && (
                          <td className="cell-right">
                            <button
                              type="button"
                              className="btn btn-sm btn-danger-ghost"
                              onClick={() =>
                                api
                                  .del(`/api/arbiter/ratelimits/${encodeURIComponent(l.ip)}`)
                                  .then(() => {
                                    push(`Removed speed limit for ${l.ip}`);
                                    loadAll();
                                  })
                                  .catch((err) => push(err.message, 'error'))
                              }
                            >
                              Remove
                            </button>
                          </td>
                        )}
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </Tabs.Content>

        <Tabs.Content value="backend" style={{ marginTop: 16 }}>
          <div className="grid-2">
            <div className="card">
              <h2>Local firewall &amp; encrypted DNS control</h2>
              <div className="kv-row">
                <span className="kv-label">Active enforcement backend</span>
                <span className="kv-val mono">{backend.type}</span>
              </div>
              <div className="kv-row">
                <span className="kv-label">Linux nftables detected</span>
                <span className="kv-val">{backend.nft_available ? 'Yes (nftables)' : 'iptables fallback'}</span>
              </div>
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  paddingTop: 12,
                  borderTop: '1px solid var(--border-subtle)',
                  gap: 12,
                }}
              >
                <div>
                  <div style={{ fontWeight: 500, fontSize: 13 }}>Block DoH / DoT bypass (IPv4 &amp; IPv6)</div>
                  <div className="muted" style={{ fontSize: 12 }}>
                    Prevents browsers from bypassing domain rules via DNS-over-HTTPS or port 853 DNS-over-TLS.
                  </div>
                </div>
                <Switch.Root
                  className="switch-root"
                  checked={backend.doh_block}
                  disabled={!isAdmin}
                  onCheckedChange={(checked) => {
                    api
                      .put('/api/arbiter/backend', { doh_block: checked })
                      .then(() => {
                        push(checked ? 'DoH/DoT blocking enabled' : 'DoH/DoT blocking disabled');
                        loadAll();
                      })
                      .catch((err) => push(err.message, 'error'));
                  }}
                >
                  <Switch.Thumb className="switch-thumb" />
                </Switch.Root>
              </div>
            </div>

            <form className="card" onSubmit={saveBackend}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Router size={16} strokeWidth={1.5} />
                <h2>Router API enforcement</h2>
              </div>
              <p className="muted" style={{ fontSize: 12.5 }}>
                Optionally push blocklists straight to your gateway router (OPNsense, pfSense, MikroTik, UniFi, or OpenWrt) instead of using local ARP interception.
              </p>
              <div className="field">
                <label className="field-label">Backend type</label>
                <select className="select" value={bType} onChange={(e) => setBType(e.target.value)} disabled={!isAdmin}>
                  <option value="local">Local Linux firewall (iptables / nftables)</option>
                  <option value="opnsense">OPNsense REST API</option>
                  <option value="pfsense">pfSense REST API</option>
                  <option value="mikrotik">MikroTik RouterOS REST API</option>
                  <option value="unifi">Ubiquiti UniFi Controller</option>
                  <option value="openwrt">OpenWrt ubus / RPC</option>
                </select>
              </div>
              {bType !== 'local' && (
                <>
                  <div className="field">
                    <label className="field-label">Router API URL</label>
                    <input
                      className="input mono"
                      value={bEndpoint}
                      onChange={(e) => setBEndpoint(e.target.value)}
                      placeholder="https://192.168.1.1"
                    />
                  </div>
                  <div className="grid-2" style={{ gap: 10 }}>
                    <div className="field">
                      <label className="field-label">Username / Key</label>
                      <input className="input" value={bUser} onChange={(e) => setBUser(e.target.value)} />
                    </div>
                    <div className="field">
                      <label className="field-label">Password / Secret</label>
                      <input type="password" className="input" value={bPass} onChange={(e) => setBPass(e.target.value)} />
                    </div>
                  </div>
                  <div className="field">
                    <label className="field-label">API Token (optional)</label>
                    <input className="input mono" value={bToken} onChange={(e) => setBToken(e.target.value)} />
                  </div>
                </>
              )}
              <div>
                <button type="submit" className="btn btn-primary" disabled={!isAdmin}>
                  Save backend
                </button>
              </div>
            </form>
          </div>
        </Tabs.Content>
      </Tabs.Root>
    </>
  );
}
