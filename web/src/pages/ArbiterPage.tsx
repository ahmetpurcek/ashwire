import React, { useCallback, useEffect, useState } from 'react';
import * as Switch from '@radix-ui/react-switch';
import { ChevronDown, ChevronRight, Trash2 } from 'lucide-react';
import { api } from '../lib/api';
import { formatNum } from '../lib/format';
import type { ArbiterObservation, ArbiterRateLimit, ArbiterRule, DeviceItem, DevicesResponse } from '../lib/types';
import { useToast } from '../components/ToastContext';

const BLOCK_MODES = [
  { id: 1, label: 'DNS Sinkhole' },
  { id: 2, label: 'TCP RST Injection' },
  { id: 3, label: 'DNS + Reset (recommended)' },
];

export function ArbiterPage({ isAdmin }: { isAdmin: boolean }) {
  const { push } = useToast();
  const [subTab, setSubTab] = useState<'block' | 'limits' | 'visited' | 'router'>('block');

  const [devices, setDevices] = useState<DeviceItem[]>([]);
  const [selectedIps, setSelectedIps] = useState<string[]>([]);
  const [devSearch, setDevSearch] = useState('');

  const [stats, setStats] = useState({
    enabled: true,
    raw_ready: false,
    fw_ready: false,
    sinkholed: 0,
    rst_sent: 0,
    sinkhole_ip: '0.0.0.0',
  });
  const [rules, setRules] = useState<ArbiterRule[]>([]);
  const [obs, setObs] = useState<ArbiterObservation[]>([]);
  const [limits, setLimits] = useState<ArbiterRateLimit[]>([]);
  const [backend, setBackend] = useState({ active: false, type: 'local', nft_available: false, doh_block: false });

  // Block form
  const [domainInput, setDomainInput] = useState('');
  const [methodOpen, setMethodOpen] = useState(false);
  const [mode, setMode] = useState(3);
  const [sinkholeIp, setSinkholeIp] = useState('0.0.0.0');
  const [groupBy, setGroupBy] = useState<'website' | 'device'>('website');
  const [ruleSearch, setRuleSearch] = useState('');
  const [expandedKey, setExpandedKey] = useState('');
  const [telemetryOpen, setTelemetryOpen] = useState(false);

  // Speed limit form
  const [rlDown, setRlDown] = useState('10000');
  const [rlUp, setRlUp] = useState('2000');

  // Router backend form
  const [bType, setBType] = useState('local');
  const [bEndpoint, setBEndpoint] = useState('');
  const [bUser, setBUser] = useState('');
  const [bPass, setBPass] = useState('');
  const [bToken, setBToken] = useState('');

  const loadAll = useCallback(() => {
    api
      .get<DevicesResponse>('/api/devices')
      .then((r) => setDevices(r.devices || []))
      .catch(() => {});
    api
      .get<{ stats: typeof stats; rules: ArbiterRule[] }>('/api/arbiter/rules')
      .then((r) => {
        setStats(r.stats);
        if (r.stats.sinkhole_ip) setSinkholeIp(r.stats.sinkhole_ip);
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

  async function addBlock(e: React.FormEvent) {
    e.preventDefault();
    const dom = domainInput.trim();
    if (!dom) return;
    const targets = selectedIps.length > 0 ? selectedIps : ['*'];
    try {
      for (const ip of targets) {
        await api.post('/api/arbiter/rules', { ip, domain: dom, mode });
      }
      push(`Blocked ${dom} for ${targets.length === 1 ? targets[0] : `${targets.length} devices`}`);
      setDomainInput('');
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Failed to block domain', 'error');
    }
  }

  async function applyRateLimit(e: React.FormEvent) {
    e.preventDefault();
    if (selectedIps.length === 0) {
      push('Check one or more devices on the left first', 'error');
      return;
    }
    try {
      for (const ip of selectedIps) {
        await api.post('/api/arbiter/ratelimits', {
          ip,
          down_kbps: Number(rlDown) || 0,
          up_kbps: Number(rlUp) || 0,
        });
      }
      push(`Speed cap applied to ${selectedIps.length} device(s)`);
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Speed limit failed', 'error');
    }
  }

  const filteredDevs = devices.filter((d) => d.ip.includes(devSearch.trim()) || d.hostname.toLowerCase().includes(devSearch.trim().toLowerCase()));
  const filteredRules = rules.filter(
    (r) =>
      !ruleSearch.trim() ||
      r.domain.toLowerCase().includes(ruleSearch.trim().toLowerCase()) ||
      r.ip.includes(ruleSearch.trim()),
  );

  // Group rules by website or device
  const grouped = new Map<string, ArbiterRule[]>();
  for (const r of filteredRules) {
    const key = groupBy === 'website' ? r.domain : r.ip;
    const list = grouped.get(key) || [];
    list.push(r);
    grouped.set(key, list);
  }

  function formatCapBadge(downKbps: number): string {
    if (downKbps >= 1000) return `${Math.round(downKbps / 1000)}M`;
    return `${downKbps}k`;
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }}>
      {/* Sub-navigation Ribbon (exact arbiter.png) */}
      <div className="subnav-bar">
        <div className="subnav-tabs">
          {[
            { id: 'block', label: 'Block Websites' },
            { id: 'limits', label: 'Speed Limits' },
            { id: 'visited', label: 'Visited Sites' },
            { id: 'router', label: 'Router & DNS' },
          ].map((t) => (
            <button
              key={t.id}
              type="button"
              className="subnav-tab"
              data-active={subTab === t.id}
              onClick={() => setSubTab(t.id as typeof subTab)}
            >
              {t.label}
            </button>
          ))}
        </div>
        <span className="mono muted" style={{ fontSize: 11.5 }}>
          {formatNum(stats.sinkholed)} DNS blocked · {formatNum(stats.rst_sent)} TCP RSTs
        </span>
      </div>

      <div className="console-split">
        {/* LEFT RAIL: ARBITER + Pause + Engine Telemetry + Select Devices with per-IP ban/cap badges */}
        <aside className="console-rail">
          <div className="panel-head-plain">
            <div>
              <div className="panel-title">ARBITER</div>
              <div className="muted" style={{ fontSize: 11.5 }}>
                Website Blocking &amp; Speed Limits
              </div>
            </div>
            <span className="pill pill-amber">
              <span className={`dot ${stats.enabled ? 'dot-ember' : ''}`} />
              {stats.enabled ? 'Active' : 'Paused'}
            </span>
          </div>

          {isAdmin && (
            <button
              type="button"
              className="btn"
              style={{ alignSelf: 'flex-start' }}
              onClick={() =>
                api
                  .post('/api/arbiter/toggle', { enabled: !stats.enabled })
                  .then(() => {
                    push(stats.enabled ? 'Blocking paused' : 'Blocking resumed');
                    loadAll();
                  })
                  .catch((err) => push(err.message, 'error'))
              }
            >
              {stats.enabled ? 'Pause Blocking' : 'Resume Blocking'}
            </button>
          )}

          <div className="panel" style={{ padding: '7px 10px', gap: 6 }}>
            <button
              type="button"
              className="btn-ghost"
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                width: '100%',
                border: 0,
                padding: 0,
                fontSize: 12,
                fontWeight: 500,
              }}
              onClick={() => setTelemetryOpen((v) => !v)}
            >
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                {telemetryOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                Engine Telemetry
              </span>
              <span className="mono muted" style={{ fontSize: 11 }}>
                {rules.length} active rules
              </span>
            </button>
            {telemetryOpen && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 11.5, paddingTop: 4, borderTop: '1px solid var(--border-subtle)' }}>
                <div className="kv-row">
                  <span className="kv-label">Raw Injector</span>
                  <span className="kv-val">{stats.raw_ready ? 'Ready' : 'Standby'}</span>
                </div>
                <div className="kv-row">
                  <span className="kv-label">Firewall Layer</span>
                  <span className="kv-val">{stats.fw_ready ? 'Active' : 'Inactive'}</span>
                </div>
                <div className="kv-row">
                  <span className="kv-label">Sinkhole IP</span>
                  <span className="kv-val mono">{stats.sinkhole_ip}</span>
                </div>
              </div>
            )}
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            <div className="panel-head-plain">
              <span className="field-label">Select Devices</span>
              <span className="mono muted" style={{ fontSize: 11 }}>
                {selectedIps.length} of {devices.length} selected
              </span>
            </div>
            <input
              className="input mono"
              placeholder="Search IP..."
              value={devSearch}
              onChange={(e) => setDevSearch(e.target.value)}
            />
            <div style={{ display: 'flex', gap: 6 }}>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setSelectedIps(filteredDevs.map((d) => d.ip))}
              >
                Select All
              </button>
              <button type="button" className="btn btn-sm" onClick={() => setSelectedIps([])}>
                Clear
              </button>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 3, maxHeight: 340, overflowY: 'auto' }}>
              {filteredDevs.map((d) => {
                const banCount = rules.filter((r) => r.ip === d.ip).length;
                const rl = limits.find((l) => l.ip === d.ip);
                const checked = selectedIps.includes(d.ip);
                return (
                  <label key={d.ip} className="rail-row" style={{ cursor: 'pointer', padding: '5px 8px' }}>
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={(e) =>
                          setSelectedIps((prev) =>
                            e.target.checked ? [...prev, d.ip] : prev.filter((x) => x !== d.ip),
                          )
                        }
                      />
                      <span className="mono" style={{ fontSize: 12 }}>
                        {d.ip}
                      </span>
                    </span>
                    <span style={{ display: 'inline-flex', gap: 4 }}>
                      {banCount > 0 && <span className="pill pill-critical mono">{banCount} ban</span>}
                      {rl && rl.down_kbps > 0 && (
                        <span className="pill pill-amber mono">{formatCapBadge(rl.down_kbps)}</span>
                      )}
                    </span>
                  </label>
                );
              })}
            </div>
          </div>

          <div className="muted" style={{ fontSize: 11, marginTop: 'auto' }}>
            Scope: Dashboard Watchlist
          </div>
        </aside>

        {/* RIGHT WORKSPACE */}
        <section className="console-work">
          {subTab === 'block' && (
            <>
              <form className="panel" onSubmit={addBlock}>
                <div className="panel-head-plain">
                  <span className="panel-title">Block a Website or Domain</span>
                  <span className="muted" style={{ fontSize: 11.5 }}>
                    {selectedIps.length > 0
                      ? `Targeting ${selectedIps.length} checked device(s)`
                      : 'Check devices on the left first (or leave unchecked for all *)'}
                  </span>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span className="muted" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
                    Website / Rule:
                  </span>
                  <input
                    className="input mono"
                    value={domainInput}
                    onChange={(e) => setDomainInput(e.target.value)}
                    placeholder="e.g. instagram.com, *.youtube.com, *tiktok*"
                    disabled={!isAdmin}
                  />
                  <button type="submit" className="btn btn-amber" disabled={!isAdmin || !domainInput.trim()}>
                    Block
                  </button>
                </div>

                <div style={{ paddingTop: 4, borderTop: '1px solid var(--border-subtle)' }}>
                  <button
                    type="button"
                    className="btn-ghost"
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      width: '100%',
                      border: 0,
                      padding: 0,
                      fontSize: 12,
                    }}
                    onClick={() => setMethodOpen((v) => !v)}
                  >
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                      {methodOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                      Blocking Method &amp; Sinkhole IP
                    </span>
                    <span className="mono muted" style={{ fontSize: 11.5 }}>
                      {BLOCK_MODES.find((m) => m.id === mode)?.label} · {sinkholeIp}
                    </span>
                  </button>
                  {methodOpen && (
                    <div style={{ display: 'flex', gap: 10, marginTop: 8, flexWrap: 'wrap' }}>
                      <select
                        className="select"
                        style={{ maxWidth: 260 }}
                        value={mode}
                        onChange={(e) => setMode(Number(e.target.value))}
                      >
                        {BLOCK_MODES.map((m) => (
                          <option key={m.id} value={m.id}>
                            {m.label}
                          </option>
                        ))}
                      </select>
                      <input
                        className="input mono"
                        style={{ width: 150 }}
                        value={sinkholeIp}
                        onChange={(e) => setSinkholeIp(e.target.value)}
                        placeholder="0.0.0.0"
                      />
                      {isAdmin && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() =>
                            api
                              .post('/api/arbiter/toggle', { sinkhole_ip: sinkholeIp.trim() })
                              .then(() => push(`Sinkhole IP set to ${sinkholeIp.trim()}`))
                              .catch((err) => push(err.message, 'error'))
                          }
                        >
                          Save Sinkhole IP
                        </button>
                      )}
                    </div>
                  )}
                </div>
              </form>

              <div className="panel panel-grow">
                <div className="panel-head-plain">
                  <div className="panel-title">
                    Blocked Websites &amp; Rules
                    <span className="pill pill-critical mono">{rules.length}</span>
                  </div>
                  <div style={{ display: 'flex', gap: 6 }}>
                    <div className="seg-group">
                      <button
                        type="button"
                        className="seg-btn"
                        data-active={groupBy === 'website'}
                        onClick={() => setGroupBy('website')}
                      >
                        By Website
                      </button>
                      <button
                        type="button"
                        className="seg-btn"
                        data-active={groupBy === 'device'}
                        onClick={() => setGroupBy('device')}
                      >
                        By Device
                      </button>
                    </div>
                    {isAdmin && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() =>
                          api
                            .del('/api/arbiter/rules/all')
                            .then(() => {
                              push('All domain rules cleared');
                              loadAll();
                            })
                            .catch((err) => push(err.message, 'error'))
                        }
                      >
                        Clear All
                      </button>
                    )}
                  </div>
                </div>

                <input
                  className="input"
                  placeholder="Search blocked domains..."
                  value={ruleSearch}
                  onChange={(e) => setRuleSearch(e.target.value)}
                />

                <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
                  {Array.from(grouped.entries()).map(([key, items]) => {
                    const totalHits = items.reduce((acc, it) => acc + it.hits, 0);
                    const open = expandedKey === key;
                    return (
                      <div
                        key={key}
                        style={{
                          borderRadius: 'var(--radius-md)',
                          backgroundColor: '#0c0c10',
                          border: '1px solid var(--border-subtle)',
                          overflow: 'hidden',
                        }}
                      >
                        <button
                          type="button"
                          className="btn-ghost"
                          style={{
                            display: 'flex',
                            justifyContent: 'space-between',
                            alignItems: 'center',
                            width: '100%',
                            padding: '8px 12px',
                            border: 0,
                          }}
                          onClick={() => setExpandedKey(open ? '' : key)}
                        >
                          <span className="mono" style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12.5 }}>
                            {open ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                            {key}
                          </span>
                          <span style={{ display: 'inline-flex', gap: 6 }}>
                            <span className="pill pill-amber mono">{formatNum(totalHits)} hits</span>
                            <span className="pill mono">
                              {items.length} {groupBy === 'website' ? 'IP' : 'rules'}
                            </span>
                          </span>
                        </button>
                        {open && (
                          <div style={{ padding: '6px 12px 10px 28px', display: 'flex', flexDirection: 'column', gap: 5, borderTop: '1px solid var(--border-subtle)' }}>
                            {items.map((r) => (
                              <div key={r.index} className="kv-row">
                                <span className="mono" style={{ fontSize: 12 }}>
                                  {groupBy === 'website' ? r.ip : r.domain}{' '}
                                  <span className="muted">({BLOCK_MODES.find((m) => m.id === r.mode)?.label || 'Both'})</span>
                                </span>
                                <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                                  <span className="mono muted" style={{ fontSize: 11.5 }}>
                                    {formatNum(r.hits)} hits
                                  </span>
                                  {isAdmin && (
                                    <button
                                      type="button"
                                      className="btn btn-sm btn-ember"
                                      onClick={() =>
                                        api
                                          .del(`/api/arbiter/rules/${r.index}`)
                                          .then(() => {
                                            push(`Removed rule for ${r.domain}`);
                                            loadAll();
                                          })
                                          .catch((err) => push(err.message, 'error'))
                                      }
                                    >
                                      <Trash2 size={12} />
                                    </button>
                                  )}
                                </div>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            </>
          )}

          {subTab === 'limits' && (
            <>
              {isAdmin && (
                <form className="panel" onSubmit={applyRateLimit}>
                  <span className="panel-title">Apply Kernel Speed Limit (tc/HTB) to Checked Devices</span>
                  <div style={{ display: 'flex', gap: 10, alignItems: 'flex-end', flexWrap: 'wrap' }}>
                    <div className="field" style={{ width: 170 }}>
                      <label className="field-label">Download Cap (Kbps)</label>
                      <input className="input mono" type="number" value={rlDown} onChange={(e) => setRlDown(e.target.value)} />
                    </div>
                    <div className="field" style={{ width: 170 }}>
                      <label className="field-label">Upload Cap (Kbps)</label>
                      <input className="input mono" type="number" value={rlUp} onChange={(e) => setRlUp(e.target.value)} />
                    </div>
                    <button type="submit" className="btn btn-white">
                      Apply to {selectedIps.length} Device(s)
                    </button>
                  </div>
                </form>
              )}

              <div className="panel panel-flush panel-grow">
                <div className="panel-head">
                  <span className="panel-title">Active Bandwidth Caps ({limits.length})</span>
                </div>
                <div className="table-wrap panel-scroll-body">
                  <table className="data-table mono">
                    <thead>
                      <tr>
                        <th>Device IP</th>
                        <th>Download</th>
                        <th>Upload</th>
                        <th>Kernel Status</th>
                        {isAdmin && <th className="cell-right">Action</th>}
                      </tr>
                    </thead>
                    <tbody>
                      {limits.map((l) => (
                        <tr key={l.ip}>
                          <td>{l.ip}</td>
                          <td style={{ color: 'var(--amber)' }}>{l.down_kbps > 0 ? `${l.down_kbps} Kbps` : 'Unlimited'}</td>
                          <td>{l.up_kbps > 0 ? `${l.up_kbps} Kbps` : 'Unlimited'}</td>
                          <td>
                            <span className={`pill ${l.applied ? 'pill-signal' : 'pill-amber'}`}>
                              {l.applied ? 'Applied' : l.error_text || 'Pending'}
                            </span>
                          </td>
                          {isAdmin && (
                            <td className="cell-right">
                              <button
                                type="button"
                                className="btn btn-sm btn-ember"
                                onClick={() =>
                                  api
                                    .del(`/api/arbiter/ratelimits/${encodeURIComponent(l.ip)}`)
                                    .then(() => {
                                      push(`Removed speed cap for ${l.ip}`);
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
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          )}

          {subTab === 'visited' && (
            <div className="panel panel-flush panel-grow">
              <div className="panel-head">
                <span className="panel-title">Observed Visited Websites ({obs.length})</span>
              </div>
              <div className="table-wrap panel-scroll-body">
                <table className="data-table mono">
                  <thead>
                    <tr>
                      <th>Device IP</th>
                      <th>Domain</th>
                      <th className="cell-right">Hits</th>
                      <th>State</th>
                      {isAdmin && <th className="cell-right">Action</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {obs.map((o, i) => (
                      <tr key={i}>
                        <td>{o.ip}</td>
                        <td>{o.domain}</td>
                        <td className="cell-right">{formatNum(o.count)}</td>
                        <td>
                          <span className={`pill ${o.blocked ? 'pill-critical' : ''}`}>
                            {o.blocked ? 'Blocked' : 'Allowed'}
                          </span>
                        </td>
                        {isAdmin && (
                          <td className="cell-right">
                            {!o.blocked && (
                              <button
                                type="button"
                                className="btn btn-sm btn-ember"
                                onClick={() =>
                                  api
                                    .post('/api/arbiter/rules', { ip: o.ip, domain: o.domain, mode: 3 })
                                    .then(() => {
                                      push(`Blocked ${o.domain} for ${o.ip}`);
                                      loadAll();
                                    })
                                    .catch((err) => push(err.message, 'error'))
                                }
                              >
                                Block
                              </button>
                            )}
                          </td>
                        )}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {subTab === 'router' && (
            <div className="grid-2">
              <div className="panel">
                <span className="panel-title">Local Firewall &amp; Encrypted DNS (DoH/DoT)</span>
                <div className="kv-row">
                  <span className="kv-label">Active Backend</span>
                  <span className="kv-val mono">{backend.type}</span>
                </div>
                <div className="kv-row">
                  <span className="kv-label">Linux nftables</span>
                  <span className="kv-val">{backend.nft_available ? 'Available' : 'iptables fallback'}</span>
                </div>
                <div className="kv-row" style={{ paddingTop: 8, borderTop: '1px solid var(--border-subtle)' }}>
                  <div>
                    <div style={{ fontWeight: 500, fontSize: 12.5 }}>Block DoH / DoT Bypass (IPv4 &amp; IPv6)</div>
                    <div className="muted" style={{ fontSize: 11.5 }}>
                      Stops browsers from bypassing rules via DNS-over-HTTPS or port 853.
                    </div>
                  </div>
                  <Switch.Root
                    className="switch-root"
                    checked={backend.doh_block}
                    disabled={!isAdmin}
                    onCheckedChange={(v) =>
                      api
                        .put('/api/arbiter/backend', { doh_block: v })
                        .then(() => {
                          push(v ? 'DoH/DoT block enabled' : 'DoH/DoT block disabled');
                          loadAll();
                        })
                        .catch((err) => push(err.message, 'error'))
                    }
                  >
                    <Switch.Thumb className="switch-thumb" />
                  </Switch.Root>
                </div>
              </div>

              <form
                className="panel"
                onSubmit={async (e) => {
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
                    push('Router backend saved');
                    loadAll();
                  } catch (err) {
                    push(err instanceof Error ? err.message : 'Save failed', 'error');
                  }
                }}
              >
                <span className="panel-title">Gateway Router API Integration</span>
                <select className="select" value={bType} onChange={(e) => setBType(e.target.value)} disabled={!isAdmin}>
                  <option value="local">Local Linux Firewall (iptables / nftables)</option>
                  <option value="opnsense">OPNsense REST API</option>
                  <option value="pfsense">pfSense REST API</option>
                  <option value="mikrotik">MikroTik RouterOS REST API</option>
                  <option value="unifi">Ubiquiti UniFi Controller</option>
                  <option value="openwrt">OpenWrt ubus / RPC</option>
                </select>
                {bType !== 'local' && (
                  <>
                    <input className="input mono" value={bEndpoint} onChange={(e) => setBEndpoint(e.target.value)} placeholder="https://192.168.1.1" />
                    <div className="grid-2">
                      <input className="input" value={bUser} onChange={(e) => setBUser(e.target.value)} placeholder="Username / Key" />
                      <input type="password" className="input" value={bPass} onChange={(e) => setBPass(e.target.value)} placeholder="Password / Secret" />
                    </div>
                    <input className="input mono" value={bToken} onChange={(e) => setBToken(e.target.value)} placeholder="API Token (optional)" />
                  </>
                )}
                <button type="submit" className="btn btn-white" disabled={!isAdmin}>
                  Save Router Backend
                </button>
              </form>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
