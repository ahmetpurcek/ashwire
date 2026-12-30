import React, { useCallback, useEffect, useRef, useState } from 'react';
import * as Switch from '@radix-ui/react-switch';
import { ChevronDown, ChevronRight, Search, Trash2, X } from 'lucide-react';
import { LongList } from '../components/LongList';
import { api } from '../lib/api';
import { formatNum } from '../lib/format';
import type { ArbiterObservation, ArbiterRateLimit, ArbiterRule, DeviceItem, DevicesResponse } from '../lib/types';
import { REDIRECT_RISK, devicesText, useConfirm } from '../components/ConfirmContext';
import { useToast } from '../components/ToastContext';

const BLOCK_MODES = [
  { id: 1, label: 'DNS Sinkhole' },
  { id: 2, label: 'TCP RST Injection' },
  { id: 3, label: 'DNS + Reset (recommended)' },
];

interface PolicyReply {
  message?: string;
  needs_redirect?: boolean;
}

export function ArbiterPage({ isAdmin }: { isAdmin: boolean }) {
  const { push } = useToast();
  const confirm = useConfirm();
  const [subTab, setSubTab] = useState<'block' | 'limits' | 'visited' | 'router'>('block');

  const [devices, setDevices] = useState<DeviceItem[]>([]);
  const [selectedIps, setSelectedIps] = useState<string[]>([]);
  const [devSearch, setDevSearch] = useState('');

  const [stats, setStats] = useState({
    enabled: true,
    raw_ready: false,
    fw_ready: false,
    mitm_running: false,
    capture_mode: 0,
    sinkholed: 0,
    rst_sent: 0,
    sinkhole_ip: '0.0.0.0',
  });
  const sinkholeSyncedRef = useRef(false);
  const backendSyncedRef = useRef(false);
  const [rules, setRules] = useState<ArbiterRule[]>([]);
  const [obs, setObs] = useState<ArbiterObservation[]>([]);
  const [limits, setLimits] = useState<ArbiterRateLimit[]>([]);
  const [backend, setBackend] = useState<{
    active: boolean;
    type: string;
    nft_available: boolean;
    nft_ready?: boolean;
    nft_named_sets?: boolean;
    nft_v4_elements?: number;
    nft_v6_elements?: number;
    nft_pair_elements?: number;
    nft_table?: string;
    doh_block: boolean;
  }>({ active: false, type: 'local', nft_available: false, doh_block: false });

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
  const [bTlsVerify, setBTlsVerify] = useState(true);

  const loadAll = useCallback(() => {
    api
      .get<DevicesResponse>('/api/devices')
      .then((r) => setDevices(r.devices || []))
      .catch(() => {});
    api
      .get<{ stats: typeof stats; rules: ArbiterRule[] }>('/api/arbiter/rules')
      .then((r) => {
        setStats(r.stats);
        if (r.stats.sinkhole_ip && !sinkholeSyncedRef.current) {
          sinkholeSyncedRef.current = true;
          setSinkholeIp(r.stats.sinkhole_ip);
        }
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
        if (b.type && !backendSyncedRef.current) {
          backendSyncedRef.current = true;
          const t = b.type.toLowerCase();
          setBType(t === 'auto' || t === 'iptables' || t === 'nftables' ? 'local' : t);
        }
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    loadAll();
    const timer = window.setInterval(loadAll, 3500);
    return () => window.clearInterval(timer);
  }, [loadAll]);

  /** The rule is saved, but the traffic of these devices does not pass through Ashwire. */
  async function offerRedirect(ips: string[]) {
    const yes = await confirm({
      title: `Rule saved, but it has no effect yet on ${ips.length === 1 ? ips[0] : devicesText(ips.length)}`,
      description: `Ashwire can only act on traffic that passes through it. Redirect ${ips.join(', ')} now? ${REDIRECT_RISK}`,
      confirmLabel: 'Redirect',
      danger: true,
    });
    if (!yes) {
      push('Rule saved. It takes effect once the traffic passes through Ashwire', 'error');
      return;
    }
    for (const ip of ips) await api.post(`/api/devices/${encodeURIComponent(ip)}/mitm`, { enable: true });
    push(`Rule is active, ${devicesText(ips.length)} redirected through Ashwire`);
  }

  async function addBlock(e: React.FormEvent) {
    e.preventDefault();
    const dom = domainInput.trim();
    if (!dom) return;
    const targets = selectedIps.length > 0 ? selectedIps : ['*'];
    try {
      const waiting: string[] = [];
      for (const ip of targets) {
        const r = await api.post<PolicyReply>('/api/arbiter/rules', { ip, domain: dom, mode });
        if (r.needs_redirect) waiting.push(ip);
      }
      if (waiting.length === 0) push(`Blocked ${dom} for ${targets.length === 1 ? targets[0] : `${targets.length} devices`}`);
      else await offerRedirect(waiting);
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
      const waiting: string[] = [];
      let last: PolicyReply = {};
      for (const ip of selectedIps) {
        last = await api.post<PolicyReply>('/api/arbiter/ratelimits', {
          ip,
          down_kbps: Number(rlDown) || 0,
          up_kbps: Number(rlUp) || 0,
        });
        if (last.needs_redirect) waiting.push(ip);
      }
      if (waiting.length === 0) push(last.message || `Speed cap applied to ${selectedIps.length} device(s)`);
      else await offerRedirect(waiting);
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Speed limit failed', 'error');
    }
  }

  const filteredDevs = devices.filter(
    (d) =>
      d.ip.includes(devSearch.trim()) ||
      d.hostname.toLowerCase().includes(devSearch.trim().toLowerCase()),
  );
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
    <div className="aegis-shell">
      {/* Sub-navigation Ribbon */}
      <div className="subnav-bar">
        <div className="subnav-tabs" role="tablist" aria-label="Arbiter sections">
          {(
            [
              { id: 'block', label: 'Block websites', count: rules.length },
              { id: 'limits', label: 'Speed limits', count: limits.length },
              { id: 'visited', label: 'Visited sites', count: obs.length },
              { id: 'router', label: 'Router & DNS' },
            ] as const
          ).map((t) => (
            <button
              key={t.id}
              type="button"
              role="tab"
              aria-selected={subTab === t.id}
              className="subnav-tab"
              data-active={subTab === t.id}
              onClick={() => setSubTab(t.id)}
            >
              {t.label}
              {'count' in t && <span className="tab-strip-count">{t.count}</span>}
            </button>
          ))}
        </div>
        <span className="mono muted arbiter-subnav-stats">
          {formatNum(stats.sinkholed)} DNS blocked · {formatNum(stats.rst_sent)} TCP RSTs
        </span>
      </div>

      <div className="console-split">
        {/* LEFT RAIL: Status + Pause + Telemetry + Device Selector */}
        <aside className="console-rail">
          <div className="panel-head-plain">
            <div>
              <div className="panel-title">Arbiter policy</div>
              <div className="warden-rail-sub">Website blocking &amp; speed limits</div>
            </div>
            <span className="arbiter-status-badge" data-active={stats.enabled}>
              <span className={`dot ${stats.enabled ? 'dot-signal' : ''}`} aria-hidden="true" />
              {stats.enabled ? 'Active' : 'Paused'}
            </span>
          </div>

          {isAdmin && (
            <button
              type="button"
              className={`btn btn-sm arbiter-pause-btn ${stats.enabled ? '' : 'btn-amber'}`}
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
              {stats.enabled ? 'Pause blocking' : 'Resume blocking'}
            </button>
          )}

          {/* Collapsible Engine Telemetry (hairline section — no nested panel box) */}
          <div className="warden-section">
            <button
              type="button"
              className="warden-feeds-toggle"
              aria-expanded={telemetryOpen}
              onClick={() => setTelemetryOpen((v) => !v)}
            >
              <span className="warden-feeds-label">
                {telemetryOpen ? (
                  <ChevronDown size={14} strokeWidth={1.5} aria-hidden="true" />
                ) : (
                  <ChevronRight size={14} strokeWidth={1.5} aria-hidden="true" />
                )}
                Engine telemetry
              </span>
              <span className="mono warden-feeds-meta">{rules.length} active rules</span>
            </button>
            {telemetryOpen && (
              <div className="warden-feeds-body">
                <div className="kv-row">
                  <span className="kv-label">Raw injector</span>
                  <span className="kv-val">{stats.raw_ready ? 'Ready' : 'Standby'}</span>
                </div>
                <div className="kv-row">
                  <span className="kv-label">Firewall layer</span>
                  <span className="kv-val">{stats.fw_ready ? 'Active' : 'Inactive'}</span>
                </div>
                <div className="kv-row">
                  <span className="kv-label">Traffic path</span>
                  <span className="kv-val">
                    {stats.mitm_running ? 'Active MITM' : stats.capture_mode > 0 ? 'Local Capture' : 'Standby'}
                  </span>
                </div>
                <div className="kv-row">
                  <span className="kv-label">Sinkhole IP</span>
                  <span className="kv-val mono">{stats.sinkhole_ip}</span>
                </div>
              </div>
            )}
          </div>

          {/* Device Multi-Select */}
          <div className="warden-section arbiter-dev-section">
            <div className="panel-head-plain">
              <span className="field-label">Select devices</span>
              <span className="mono muted warden-feeds-meta">
                {selectedIps.length} of {devices.length} selected
              </span>
            </div>

            <div className="dash-search-wrap warden-filter-search">
              <Search size={14} strokeWidth={1.5} className="dash-search-icon" aria-hidden="true" />
              <input
                className="input mono"
                placeholder="Search IP or host"
                aria-label="Search devices"
                value={devSearch}
                onChange={(e) => setDevSearch(e.target.value)}
              />
              {devSearch && (
                <button
                  type="button"
                  className="dash-search-clear"
                  onClick={() => setDevSearch('')}
                  aria-label="Clear device search"
                >
                  <X size={14} strokeWidth={1.5} aria-hidden="true" />
                </button>
              )}
            </div>

            <div className="aegis-quick-row">
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setSelectedIps(filteredDevs.map((d) => d.ip))}
              >
                Select all
              </button>
              <button type="button" className="btn btn-sm" onClick={() => setSelectedIps([])}>
                Clear
              </button>
            </div>

            <div className="arbiter-dev-list">
              <LongList items={filteredDevs}>
{(d) => {
                const banCount = rules.filter((r) => r.ip === d.ip).length;
                const rl = limits.find((l) => l.ip === d.ip);
                const checked = selectedIps.includes(d.ip);
                return (
                  <label key={d.ip} className="arbiter-dev-row" data-checked={checked}>
                    <span className="arbiter-dev-left">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={(e) =>
                          setSelectedIps((prev) =>
                            e.target.checked ? [...prev, d.ip] : prev.filter((x) => x !== d.ip),
                          )
                        }
                      />
                      <span className="mono arbiter-dev-ip truncate">{d.ip}</span>
                    </span>
                    <span className="arbiter-dev-badges">
                      {banCount > 0 && <span className="pill pill-critical mono">{banCount} ban</span>}
                      {rl && rl.down_kbps > 0 && (
                        <span className="pill pill-amber mono">{formatCapBadge(rl.down_kbps)}</span>
                      )}
                    </span>
                  </label>
                );
              }}
</LongList>
            </div>
          </div>

          <div className="muted arbiter-scope-note">Scope: Dashboard watchlist</div>
        </aside>

        {/* RIGHT WORKSPACE */}
        <section className="console-work">
          {subTab === 'block' && (
            <>
              <form className="panel" onSubmit={addBlock}>
                <div className="panel-head-plain">
                  <span className="panel-title">Block a website or domain</span>
                  <span className="muted warden-feeds-meta">
                    {selectedIps.length > 0
                      ? `Targeting ${selectedIps.length} checked device(s)`
                      : 'Check devices on the left (or leave unchecked for all *)'}
                  </span>
                </div>
                <div className="arbiter-block-row">
                  <label className="muted arbiter-block-label" htmlFor="arbiter-domain-input">
                    Website / rule
                  </label>
                  <input
                    id="arbiter-domain-input"
                    className="input mono"
                    value={domainInput}
                    onChange={(e) => setDomainInput(e.target.value)}
                    placeholder="instagram.com, *.youtube.com, *tiktok*"
                    disabled={!isAdmin}
                  />
                  <button type="submit" className="btn btn-amber" disabled={!isAdmin || !domainInput.trim()}>
                    Block
                  </button>
                </div>

                <div className="arbiter-method-wrap">
                  <button
                    type="button"
                    className="warden-feeds-toggle"
                    aria-expanded={methodOpen}
                    onClick={() => setMethodOpen((v) => !v)}
                  >
                    <span className="warden-feeds-label">
                      {methodOpen ? (
                        <ChevronDown size={14} strokeWidth={1.5} aria-hidden="true" />
                      ) : (
                        <ChevronRight size={14} strokeWidth={1.5} aria-hidden="true" />
                      )}
                      Blocking method &amp; sinkhole IP
                    </span>
                    <span className="mono warden-feeds-meta">
                      {BLOCK_MODES.find((m) => m.id === mode)?.label} · {sinkholeIp}
                    </span>
                  </button>
                  {methodOpen && (
                    <div className="arbiter-method-fields">
                      <select
                        className="select arbiter-mode-select"
                        value={mode}
                        onChange={(e) => setMode(Number(e.target.value))}
                        aria-label="Blocking method"
                      >
                        {BLOCK_MODES.map((m) => (
                          <option key={m.id} value={m.id}>
                            {m.label}
                          </option>
                        ))}
                      </select>
                      <input
                        className="input mono arbiter-sinkhole-input"
                        value={sinkholeIp}
                        onChange={(e) => setSinkholeIp(e.target.value)}
                        placeholder="0.0.0.0"
                        aria-label="Sinkhole IP"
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
                          Save sinkhole IP
                        </button>
                      )}
                    </div>
                  )}
                </div>
              </form>

              <div className="panel panel-flush panel-grow">
                <div className="panel-head">
                  <div className="dash-panel-head-group">
                    <span className="panel-title">Blocked websites &amp; rules ({rules.length})</span>
                    <div className="tab-strip" role="tablist" aria-label="Group rules">
                      <button
                        type="button"
                        role="tab"
                        aria-selected={groupBy === 'website'}
                        className="tab-strip-btn"
                        data-active={groupBy === 'website'}
                        onClick={() => setGroupBy('website')}
                      >
                        By website
                      </button>
                      <button
                        type="button"
                        role="tab"
                        aria-selected={groupBy === 'device'}
                        className="tab-strip-btn"
                        data-active={groupBy === 'device'}
                        onClick={() => setGroupBy('device')}
                      >
                        By device
                      </button>
                    </div>
                  </div>
                  {isAdmin && (
                    <button
                      type="button"
                      className="btn btn-sm btn-ember"
                      onClick={async () => {
                        if (
                          !(await confirm({
                            title: 'Clear all domain block rules?',
                            description: `Remove all ${rules.length} active website block rules and restore access immediately?`,
                            confirmLabel: 'Clear all',
                            danger: true,
                          }))
                        )
                          return;
                        api
                          .del('/api/arbiter/rules/all')
                          .then(() => {
                            push('All domain rules cleared');
                            loadAll();
                          })
                          .catch((err) => push(err.message, 'error'));
                      }}
                    >
                      Clear all
                    </button>
                  )}
                </div>

                <div className="arbiter-rules-search-bar">
                  <div className="dash-search-wrap warden-filter-search">
                    <Search size={14} strokeWidth={1.5} className="dash-search-icon" aria-hidden="true" />
                    <input
                      className="input"
                      placeholder="Search blocked domains or IPs"
                      aria-label="Search blocked domains"
                      value={ruleSearch}
                      onChange={(e) => setRuleSearch(e.target.value)}
                    />
                    {ruleSearch && (
                      <button
                        type="button"
                        className="dash-search-clear"
                        onClick={() => setRuleSearch('')}
                        aria-label="Clear rule search"
                      >
                        <X size={14} strokeWidth={1.5} aria-hidden="true" />
                      </button>
                    )}
                  </div>
                </div>

                <div className="panel-scroll-body arbiter-groups-list">
                  {grouped.size === 0 ? (
                    <div className="empty-state">No blocked domains match the current filter</div>
                  ) : (
                    Array.from(grouped.entries()).map(([key, items]) => {
                      const totalHits = items.reduce((acc, it) => acc + it.hits, 0);
                      const open = expandedKey === key;
                      return (
                        <div key={key} className="arbiter-group-item">
                          <button
                            type="button"
                            className="arbiter-group-toggle"
                            aria-expanded={open}
                            onClick={() => setExpandedKey(open ? '' : key)}
                          >
                            <span className="mono arbiter-group-key truncate">
                              {open ? (
                                <ChevronDown size={14} strokeWidth={1.5} aria-hidden="true" />
                              ) : (
                                <ChevronRight size={14} strokeWidth={1.5} aria-hidden="true" />
                              )}
                              {key}
                            </span>
                            <span className="arbiter-group-badges">
                              <span className="pill pill-amber mono">{formatNum(totalHits)} hits</span>
                              <span className="pill mono">
                                {items.length} {groupBy === 'website' ? 'IP' : 'rules'}
                              </span>
                            </span>
                          </button>
                          {open && (
                            <div className="arbiter-group-children">
                              {items.map((r) => (
                                <div key={r.index} className="kv-row">
                                  <span className="mono arbiter-child-rule">
                                    {groupBy === 'website' ? r.ip : r.domain}{' '}
                                    <span className="muted">
                                      ({BLOCK_MODES.find((m) => m.id === r.mode)?.label || 'Both'})
                                    </span>
                                  </span>
                                  <div className="arbiter-child-right">
                                    <span className="mono muted warden-feeds-meta">
                                      {formatNum(r.hits)} hits
                                    </span>
                                    {isAdmin && (
                                      <button
                                        type="button"
                                        className="btn btn-sm btn-ember"
                                        aria-label={`Remove rule for ${r.domain}`}
                                        onClick={() =>
                                          api
                                            .del(
                                              `/api/arbiter/rules?ip=${encodeURIComponent(r.ip)}&domain=${encodeURIComponent(r.domain)}`,
                                            )
                                            .then(() => {
                                              push(`Removed rule for ${r.domain}`);
                                              loadAll();
                                            })
                                            .catch((err) => push(err.message, 'error'))
                                        }
                                      >
                                        <Trash2 size={14} strokeWidth={1.5} aria-hidden="true" />
                                      </button>
                                    )}
                                  </div>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      );
                    })
                  )}
                </div>
              </div>
            </>
          )}

          {subTab === 'limits' && (
            <>
              {isAdmin && (
                <form className="panel" onSubmit={applyRateLimit}>
                  <span className="panel-title">Apply kernel speed limit (tc/HTB) to checked devices</span>
                  <div className="arbiter-limits-form-row">
                    <div className="field arbiter-cap-field">
                      <label className="field-label" htmlFor="arbiter-rl-down">
                        Download cap (Kbps)
                      </label>
                      <input
                        id="arbiter-rl-down"
                        className="input mono"
                        type="number"
                        value={rlDown}
                        onChange={(e) => setRlDown(e.target.value)}
                      />
                    </div>
                    <div className="field arbiter-cap-field">
                      <label className="field-label" htmlFor="arbiter-rl-up">
                        Upload cap (Kbps)
                      </label>
                      <input
                        id="arbiter-rl-up"
                        className="input mono"
                        type="number"
                        value={rlUp}
                        onChange={(e) => setRlUp(e.target.value)}
                      />
                    </div>
                    <button type="submit" className="btn btn-white">
                      Apply to {selectedIps.length} device(s)
                    </button>
                  </div>
                </form>
              )}

              <div className="panel panel-flush panel-grow">
                <div className="panel-head">
                  <span className="panel-title">Active bandwidth caps ({limits.length})</span>
                </div>
                <div className="table-wrap panel-scroll-body">
                  <table className="data-table data-table-sticky mono">
                    <thead>
                      <tr>
                        <th>Device IP</th>
                        <th>Download</th>
                        <th>Upload</th>
                        <th>Kernel status</th>
                        {isAdmin && <th className="cell-right">Action</th>}
                      </tr>
                    </thead>
                    <tbody>
                      {limits.length === 0 ? (
                        <tr>
                          <td colSpan={isAdmin ? 5 : 4}>
                            <div className="empty-state">No active bandwidth caps</div>
                          </td>
                        </tr>
                      ) : (
                        limits.map((l) => (
                          <tr key={l.ip}>
                            <td>{l.ip}</td>
                            <td className="arbiter-cap-down">
                              {l.down_kbps > 0 ? `${l.down_kbps} Kbps` : 'Unlimited'}
                            </td>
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
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          )}

          {subTab === 'visited' && (
            <div className="panel panel-flush panel-grow">
              <div className="panel-head">
                <span className="panel-title">Observed visited websites ({obs.length})</span>
              </div>
              <div className="table-wrap panel-scroll-body">
                <table className="data-table data-table-sticky mono">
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
                    {obs.length === 0 ? (
                      <tr>
                        <td colSpan={isAdmin ? 5 : 4}>
                          <div className="empty-state">No website observations recorded yet</div>
                        </td>
                      </tr>
                    ) : (
                      <LongList items={obs} colSpan={isAdmin ? 5 : 4}>
{(o, i) => (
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
                              {o.blocked ? (
                                <button
                                  type="button"
                                  className="btn btn-sm btn-ghost"
                                  onClick={() =>
                                    api
                                      .post('/api/arbiter/unblock', { ip: o.ip, domain: o.domain })
                                      .then(() => {
                                        push(`Unblocked ${o.domain} for ${o.ip}`);
                                        loadAll();
                                      })
                                      .catch((err) => push(err.message, 'error'))
                                  }
                                >
                                  Unblock
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  className="btn btn-sm btn-ember"
                                  onClick={() =>
                                    api
                                      .post<PolicyReply>('/api/arbiter/rules', { ip: o.ip, domain: o.domain, mode: 3 })
                                      .then(async (r) => {
                                        if (r.needs_redirect) await offerRedirect([o.ip]);
                                        else push(`Blocked ${o.domain} for ${o.ip}`);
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
                      )}
</LongList>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {subTab === 'router' && (
            <div className="grid-2">
              <div className="panel">
                <span className="panel-title">Local firewall &amp; encrypted DNS (DoH/DoT)</span>
                <div className="kv-row">
                  <span className="kv-label">Active backend</span>
                  <span className="kv-val mono">{backend.type}</span>
                </div>
                <div className="kv-row">
                  <span className="kv-label">Linux nftables</span>
                  <span className="kv-val mono">
                    {backend.nft_available
                      ? backend.nft_named_sets
                        ? `Named Sets O(1) (${backend.nft_table || 'inet ashwire_sb'} · v4:${backend.nft_v4_elements ?? 0} v6:${backend.nft_v6_elements ?? 0} pairs:${backend.nft_pair_elements ?? 0})`
                        : 'Available (IPv4+IPv6 Named Sets ready)'
                      : 'iptables fallback'}
                  </span>
                </div>
                <div className="kv-row arbiter-doh-row">
                  <div>
                    <div className="arbiter-doh-title">Block DoH / DoT bypass (IPv4 &amp; IPv6)</div>
                    <div className="muted arbiter-doh-desc">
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
                      tls_verify: bTlsVerify,
                    });
                    push('Router backend saved');
                    loadAll();
                  } catch (err) {
                    push(err instanceof Error ? err.message : 'Save failed', 'error');
                  }
                }}
              >
                <span className="panel-title">Gateway router API integration</span>
                <select
                  className="select"
                  value={bType}
                  onChange={(e) => setBType(e.target.value)}
                  aria-label="Router backend type"
                  disabled={!isAdmin}
                >
                  <option value="local">Local Linux Firewall (iptables / nftables)</option>
                  <option value="opnsense">OPNsense REST API</option>
                  <option value="pfsense">pfSense REST API</option>
                  <option value="mikrotik">MikroTik RouterOS REST API</option>
                  <option value="unifi">Ubiquiti UniFi Controller</option>
                  <option value="openwrt">OpenWrt ubus / RPC</option>
                </select>
                {bType !== 'local' && (
                  <>
                    <input
                      className="input mono"
                      value={bEndpoint}
                      onChange={(e) => setBEndpoint(e.target.value)}
                      placeholder="https://192.168.1.1"
                      aria-label="Router API endpoint"
                    />
                    <div className="grid-2">
                      <input
                        className="input"
                        value={bUser}
                        onChange={(e) => setBUser(e.target.value)}
                        placeholder="Username / Key"
                        aria-label="Router API username"
                      />
                      <input
                        type="password"
                        className="input"
                        value={bPass}
                        onChange={(e) => setBPass(e.target.value)}
                        placeholder="Password / Secret"
                        aria-label="Router API password"
                      />
                    </div>
                    <input
                      className="input mono"
                      value={bToken}
                      onChange={(e) => setBToken(e.target.value)}
                      placeholder="API Token (optional)"
                      aria-label="Router API token"
                    />
                    <div className="kv-row settings-switch-row">
                      <span>Verify router TLS certificate (disable for self-signed router UI)</span>
                      <Switch.Root
                        className="switch-root"
                        checked={bTlsVerify}
                        disabled={!isAdmin}
                        onCheckedChange={setBTlsVerify}
                      >
                        <Switch.Thumb className="switch-thumb" />
                      </Switch.Root>
                    </div>
                  </>
                )}
                <button type="submit" className="btn btn-white" disabled={!isAdmin}>
                  Save router backend
                </button>
              </form>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
