import React, { useCallback, useEffect, useState } from 'react';
import * as Switch from '@radix-ui/react-switch';
import { ChevronDown, ChevronRight, Download, RefreshCw, Search, Trash2, Upload, X } from 'lucide-react';
import { api } from '../lib/api';
import { ashWs } from '../lib/ws';
import {
  decodeEvidenceBits,
  decodeIdsFlags,
  formatBytes,
  formatNum,
  formatUnixTime,
  severityClass,
} from '../lib/format';
import type { NavKey } from '../App';
import type {
  WardenAlert,
  WardenAlertsResponse,
  WardenRiskyResponse,
  WardenRulesInfo,
  WardenSuppressRule,
} from '../lib/types';
import { useToast } from '../components/ToastContext';

const TRIAGE_STATUSES = [
  { id: 0, label: 'New' },
  { id: 1, label: 'Reviewing' },
  { id: 2, label: 'Confirmed' },
  { id: 3, label: 'False Alarm' },
];

export function WardenPage({
  isAdmin,
  onNavigate,
  onAskAi,
}: {
  isAdmin: boolean;
  onNavigate: (page: NavKey, param?: string) => void;
  onAskAi: (prompt?: string) => void;
}) {
  const { push } = useToast();
  const [mainTab, setMainTab] = useState<'alerts' | 'traffic' | 'muted'>('alerts');
  const [riskTab, setRiskTab] = useState<'devices' | 'incidents'>('devices');
  const [feedsOpen, setFeedsOpen] = useState(false);

  // Filters
  const [query, setQuery] = useState('');
  const [severity, setSeverity] = useState('');
  const [direction, setDirection] = useState('');
  const [hideFalse, setHideFalse] = useState(false);
  const [scopeOnly, setScopeOnly] = useState(false);
  const [ipFilter, setIpFilter] = useState('');

  // Data
  const [alertsResp, setAlertsResp] = useState<WardenAlertsResponse | null>(null);
  const [risky, setRisky] = useState<WardenRiskyResponse | null>(null);
  const [rulesInfo, setRulesInfo] = useState<WardenRulesInfo | null>(null);
  const [suppressRules, setSuppressRules] = useState<WardenSuppressRule[]>([]);
  const [selected, setSelected] = useState<WardenAlert | null>(null);
  const [noteDraft, setNoteDraft] = useState('');

  // Traffic logs
  const [logKind, setLogKind] = useState<'flows' | 'dns' | 'tls' | 'http' | 'smb'>('flows');
  const [logQ, setLogQ] = useState('');
  const [logData, setLogData] = useState<{ counts: Record<string, number>; items: Array<Record<string, any>> } | null>(
    null,
  );

  // Rules upload & Suricata Rule Manager
  const [ruleFile, setRuleFile] = useState('custom.rules');
  const [ruleBody, setRuleBody] = useState('');
  const [ruleSearch, setRuleSearch] = useState('');
  const [extRules, setExtRules] = useState<{
    total: number;
    rules: Array<{
      sid: number;
      sig: string;
      severity: string;
      mitre_id: string;
      enabled: boolean;
      hits: number;
    }>;
  }>({ total: 0, rules: [] });
  const [drySample, setDrySample] = useState('GET /admin.php?id=1234 HTTP/1.1\r\nHost: evil.test\r\n\r\n');
  const [dryResult, setDryResult] = useState<string | null>(null);

  // Behavioral Baseline & Slow-Scan Window Tuning
  const [tuning, setTuning] = useState<{
    behavior: {
      ready: boolean;
      profiled_hosts: number;
      learned_edges: number;
      anomalies_raised: number;
      learning_sec: number;
      min_samples: number;
      min_exfil_mb: number;
    };
    scan_window: {
      idle_gap_sec: number;
      max_window_sec: number;
      min_span_sec: number;
      long_unique_thr: number;
    };
  } | null>(null);

  const loadAlerts = useCallback(() => {
    const params = new URLSearchParams({ limit: '200' });
    if (severity) params.set('severity', severity);
    if (direction) params.set('direction', direction);
    const mergedQ = ipFilter || query.trim();
    if (mergedQ) params.set('q', mergedQ);
    if (scopeOnly) params.set('scope_only', '1');
    api
      .get<WardenAlertsResponse>(`/api/warden/alerts?${params.toString()}`)
      .then((res) => {
        setAlertsResp(res);
        setSelected((prev) => {
          if (prev) {
            const match = res.alerts.find((a) => a.index === prev.index);
            if (match) return match;
          }
          return res.alerts[0] || null;
        });
      })
      .catch(() => {});
  }, [severity, direction, query, ipFilter, scopeOnly]);

  const loadSide = useCallback(() => {
    api.get<WardenRiskyResponse>('/api/warden/risky-devices').then(setRisky).catch(() => {});
    api.get<WardenRulesInfo>('/api/warden/rules').then(setRulesInfo).catch(() => {});
    api
      .get<{ rules: WardenSuppressRule[] }>('/api/warden/suppress')
      .then((r) => setSuppressRules(r.rules || []))
      .catch(() => {});
    api
      .get<NonNullable<typeof tuning>>('/api/warden/tuning')
      .then(setTuning)
      .catch(() => {});
  }, []);

  const loadLogs = useCallback(() => {
    const params = new URLSearchParams({ type: logKind, limit: '120' });
    if (logQ.trim()) params.set('q', logQ.trim());
    api
      .get<{ counts: Record<string, number>; items: Array<Record<string, any>> }>(
        `/api/warden/traffic-log?${params.toString()}`,
      )
      .then(setLogData)
      .catch(() => {});
  }, [logKind, logQ]);

  const loadExtRules = useCallback(() => {
    const params = new URLSearchParams({ limit: '100' });
    if (ruleSearch.trim()) params.set('q', ruleSearch.trim());
    api
      .get<typeof extRules>(`/api/warden/rules/list?${params.toString()}`)
      .then((res) => setExtRules({ total: res.total ?? 0, rules: res.rules || [] }))
      .catch(() => {});
  }, [ruleSearch]);

  useEffect(() => {
    if (mainTab === 'muted') loadExtRules();
  }, [mainTab, loadExtRules]);

  useEffect(() => {
    loadAlerts();
    loadSide();
    const unsub = ashWs.subscribe((ev) => {
      if (ev.type === 'alerts_updated') {
        loadAlerts();
        loadSide();
      }
    });
    return unsub;
  }, [loadAlerts, loadSide]);

  useEffect(() => {
    if (selected) setNoteDraft(selected.note || '');
  }, [selected?.seq, selected?.index]);

  useEffect(() => {
    if (mainTab === 'traffic') loadLogs();
  }, [mainTab, loadLogs]);

  const rawAlerts = alertsResp?.alerts || [];
  const alerts = hideFalse ? rawAlerts.filter((a) => a.status !== 3) : rawAlerts;

  const critN = rawAlerts.filter((a) => a.severity.toUpperCase() === 'CRITICAL').length;
  const highN = rawAlerts.filter((a) => a.severity.toUpperCase() === 'HIGH').length;
  const medN = rawAlerts.filter((a) => a.severity.toUpperCase() === 'MEDIUM').length;
  const lowN = rawAlerts.filter((a) => a.severity.toUpperCase() === 'LOW').length;

  function alertApiPath(a: Pick<WardenAlert, 'index' | 'seq'>) {
    return a.seq > 0 ? `/api/warden/alerts/${a.seq}?by=seq` : `/api/warden/alerts/${a.index}`;
  }

  async function updateAlert(a: Pick<WardenAlert, 'index' | 'seq'>, patch: { status?: number; note?: string }) {
    try {
      await api.patch(alertApiPath(a), patch);
      push('Alert updated');
      loadAlerts();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Update failed', 'error');
    }
  }

  async function deleteAlert(a: Pick<WardenAlert, 'index' | 'seq'>) {
    try {
      await api.del(alertApiPath(a));
      push('Alert deleted');
      setSelected(null);
      loadAlerts();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Delete failed', 'error');
    }
  }

  async function muteSelected() {
    if (!selected) return;
    try {
      await api.post('/api/warden/suppress', {
        sig_pattern: selected.sig_name,
        host_ip: selected.src_ip,
        reason: 'Muted from WARDEN console',
      });
      push(`Muted "${selected.sig_name}" for ${selected.src_ip}`);
      loadSide();
      loadAlerts();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Mute failed', 'error');
    }
  }

  function onSeverityKey(e: React.KeyboardEvent, target: string) {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      setSeverity(severity === target ? '' : target);
    }
  }

  const totalRules = alertsResp?.stats.rules ?? (26 + (rulesInfo?.ext_rules_loaded ?? 0));
  const riskyCount = (risky?.hosts || []).filter((h) => h.attack_score >= 15 || h.victim_score >= 15).length;

  return (
    <div className="console-split">
      {/* LEFT RAIL: Engine Feeds + Filters + Risky Devices */}
      <aside className="console-rail">
        <div className="panel-head-plain">
          <div>
            <div className="panel-title">Warden IDS</div>
            <div className="warden-rail-sub">Intrusion detection</div>
          </div>
          <span className="warden-live-badge">
            <span className="dot dot-ember" aria-hidden="true" />
            Active
          </span>
        </div>

        {/* Collapsible Engine & Threat Feeds (hairline section, no nested panel box) */}
        <div className="warden-section">
          <button
            type="button"
            className="warden-feeds-toggle"
            aria-expanded={feedsOpen}
            onClick={() => setFeedsOpen((v) => !v)}
          >
            <span className="warden-feeds-label">
              {feedsOpen ? (
                <ChevronDown size={14} strokeWidth={1.5} aria-hidden="true" />
              ) : (
                <ChevronRight size={14} strokeWidth={1.5} aria-hidden="true" />
              )}
              Engine &amp; threat feeds
            </span>
            <span className="mono warden-feeds-meta">
              {totalRules} rules · {formatNum(alertsResp?.stats.packets ?? 0)} pkts
            </span>
          </button>

          {feedsOpen && (
            <div className="warden-feeds-body">
              <div className="kv-row">
                <span className="kv-label">Malicious IPs / domains</span>
                <span className="kv-val mono">
                  {formatNum(rulesInfo?.ti_ips ?? 0)} / {formatNum(rulesInfo?.ti_domains ?? 0)}
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-label">External Suricata rules</span>
                <span className="kv-val mono">{formatNum(rulesInfo?.ext_rules_loaded ?? 0)}</span>
              </div>
              {isAdmin && (
                <button
                  type="button"
                  className="btn btn-sm btn-amber"
                  disabled={rulesInfo?.ti_syncing}
                  onClick={() =>
                    api
                      .post('/api/warden/intel/sync')
                      .then(() => {
                        push('Threat intel sync started');
                        loadSide();
                      })
                      .catch((err) => push(err.message, 'error'))
                  }
                >
                  <RefreshCw size={14} strokeWidth={1.5} aria-hidden="true" />
                  {rulesInfo?.ti_syncing ? 'Syncing...' : 'Sync threat feeds'}
                </button>
              )}
            </div>
          )}
        </div>

        {/* Filter Alerts */}
        <div className="warden-section">
          <div className="panel-head-plain">
            <span className="field-label">Filter alerts</span>
            {ipFilter ? (
              <button type="button" className="btn btn-sm btn-amber" onClick={() => setIpFilter('')}>
                IP: {ipFilter} ×
              </button>
            ) : (
              <span className="mono muted warden-feeds-meta">All hosts</span>
            )}
          </div>

          <div className="dash-search-wrap warden-filter-search">
            <Search size={14} strokeWidth={1.5} className="dash-search-icon" aria-hidden="true" />
            <input
              className="input"
              placeholder="Search alerts, IP, port"
              aria-label="Search alerts"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            {query && (
              <button
                type="button"
                className="dash-search-clear"
                onClick={() => setQuery('')}
                aria-label="Clear search"
              >
                <X size={14} strokeWidth={1.5} aria-hidden="true" />
              </button>
            )}
          </div>

          <div className="chip-group">
            {[
              { id: '', label: 'All' },
              { id: 'CRITICAL', label: 'Critical' },
              { id: 'HIGH', label: 'High' },
              { id: 'MEDIUM', label: 'Med' },
              { id: 'LOW', label: 'Low' },
            ].map((s) => (
              <button
                key={s.label}
                type="button"
                className="chip"
                data-active={severity === s.id}
                onClick={() => setSeverity(s.id)}
              >
                {s.label}
              </button>
            ))}
          </div>

          <div className="chip-group">
            {[
              { id: '', label: 'Any dir' },
              { id: 'INBOUND', label: 'Inbound' },
              { id: 'OUTBOUND', label: 'Outbound' },
              { id: 'LATERAL', label: 'Internal' },
            ].map((d) => (
              <button
                key={d.label}
                type="button"
                className="chip"
                data-active={direction === d.id}
                onClick={() => setDirection(d.id)}
              >
                {d.label}
              </button>
            ))}
          </div>

          <div className="warden-switch-row">
            <span>Hide false alarms</span>
            <Switch.Root className="switch-root" checked={hideFalse} onCheckedChange={setHideFalse}>
              <Switch.Thumb className="switch-thumb" />
            </Switch.Root>
          </div>
          <div className="warden-switch-row">
            <span>Watched devices only</span>
            <Switch.Root className="switch-root" checked={scopeOnly} onCheckedChange={setScopeOnly}>
              <Switch.Thumb className="switch-thumb" />
            </Switch.Root>
          </div>
        </div>

        {/* Risky Devices / Incidents */}
        <div className="warden-section warden-risk-section">
          <div className="panel-head-plain">
            <span className="field-label">Risky devices</span>
            <span className="mono warden-risk-meta">
              {risky?.hosts.length ?? 0} hosts · {riskyCount} risky
            </span>
          </div>

          <div className="panel-head-plain">
            <div className="tab-strip" role="tablist" aria-label="Risk views">
              <button
                type="button"
                role="tab"
                aria-selected={riskTab === 'devices'}
                className="tab-strip-btn"
                data-active={riskTab === 'devices'}
                onClick={() => setRiskTab('devices')}
              >
                Devices <span className="tab-strip-count">{risky?.hosts.length ?? 0}</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={riskTab === 'incidents'}
                className="tab-strip-btn"
                data-active={riskTab === 'incidents'}
                onClick={() => setRiskTab('incidents')}
              >
                Incidents <span className="tab-strip-count">{risky?.incidents.length ?? 0}</span>
              </button>
            </div>
            {isAdmin && (
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                onClick={() =>
                  api
                    .post('/api/warden/risky-devices/reset')
                    .then(() => {
                      push('Host threat scores reset');
                      loadSide();
                    })
                    .catch((err) => push(err.message, 'error'))
                }
              >
                Reset
              </button>
            )}
          </div>

          <div className="warden-risk-list">
            {riskTab === 'devices'
              ? (risky?.hosts || []).map((h) => {
                  const tags = decodeIdsFlags(h.flags);
                  const pct = Math.min(100, Math.max(h.attack_score, h.victim_score));
                  const tone = pct >= 70 ? 'crimson' : pct >= 35 ? 'amber' : 'signal';
                  const tierLabel =
                    pct >= 80 ? 'Critical' : pct >= 45 ? 'High risk' : pct >= 15 ? 'Suspicious' : 'Normal';
                  return (
                    <button
                      key={h.ip}
                      type="button"
                      className="warden-risk-row"
                      data-selected={ipFilter === h.ip}
                      onClick={() => setIpFilter((cur) => (cur === h.ip ? '' : h.ip))}
                    >
                      <div className="warden-risk-top">
                        <span className="warden-risk-ip-group">
                          <span className={`dot ${pct >= 70 ? 'dot-ember' : 'dot-amber'}`} aria-hidden="true" />
                          <span className="mono warden-risk-ip">{h.ip}</span>
                        </span>
                        <span className="warden-risk-tier" data-tone={pct >= 70 ? 'crimson' : pct >= 15 ? 'amber' : undefined}>
                          {tierLabel}
                        </span>
                      </div>
                      <div className="warden-risk-bar-row">
                        <div className="risk-bar-track warden-risk-bar-flex">
                          <div className="risk-bar-fill" data-tone={tone} style={{ width: `${pct}%` }} />
                        </div>
                        <span className="mono muted warden-risk-score-text">
                          Atk {h.attack_score} · Tgt {h.victim_score}
                        </span>
                      </div>
                      {tags.length > 0 ? (
                        <div className="chip-group">
                          {tags.map((tg) => (
                            <span
                              key={tg}
                              className={`pill warden-tag-inline ${pct >= 70 ? 'pill-critical' : 'pill-amber'}`}
                            >
                              {tg}
                            </span>
                          ))}
                        </div>
                      ) : (
                        <span className="mono muted warden-risk-sub">
                          {h.unique_ips ?? 0} dst IPs · {h.unique_ports ?? 0} ports ·{' '}
                          {formatNum(h.sent_pkts + h.recv_pkts)} pkt
                        </span>
                      )}
                    </button>
                  );
                })
              : (risky?.incidents || []).map((inc, i) => (
                  <button
                    key={i}
                    type="button"
                    className="warden-risk-row"
                    data-selected={ipFilter === inc.attacker_ip}
                    onClick={() => setIpFilter(inc.attacker_ip)}
                  >
                    <div className="warden-risk-top">
                      <span className="mono warden-inc-route">
                        {inc.attacker_ip} → {inc.victim_ip}
                      </span>
                      <span className={`pill ${severityClass(inc.worst_severity)}`}>{inc.worst_severity}</span>
                    </div>
                    <span className="warden-inc-sig">
                      {inc.last_sig} ({inc.alert_count} alerts)
                    </span>
                  </button>
                ))}
          </div>
        </div>
      </aside>

      {/* RIGHT WORKSPACE */}
      <section className="console-work">
        {/* Unified Clear-Glass Severity Ribbon */}
        <div className="dash-metrics-ribbon" role="region" aria-label="Alert severity breakdown">
          <div
            className="dash-metric-cell dash-metric-cell-clickable"
            data-active={severity === 'CRITICAL'}
            role="button"
            tabIndex={0}
            onClick={() => setSeverity(severity === 'CRITICAL' ? '' : 'CRITICAL')}
            onKeyDown={(e) => onSeverityKey(e, 'CRITICAL')}
          >
            <span className="kpi-label">
              <span className="dot dot-ember" aria-hidden="true" /> Critical
            </span>
            <span className="kpi-value kpi-value-ember">{critN}</span>
            <span className="kpi-sub">Action needed now</span>
          </div>

          <div
            className="dash-metric-cell dash-metric-cell-clickable"
            data-active={severity === 'HIGH'}
            role="button"
            tabIndex={0}
            onClick={() => setSeverity(severity === 'HIGH' ? '' : 'HIGH')}
            onKeyDown={(e) => onSeverityKey(e, 'HIGH')}
          >
            <span className="kpi-label">
              <span className="dot dot-amber" aria-hidden="true" /> High
            </span>
            <span className="kpi-value kpi-value-amber">{highN}</span>
            <span className="kpi-sub">Review soon</span>
          </div>

          <div
            className="dash-metric-cell dash-metric-cell-clickable"
            data-active={severity === 'MEDIUM'}
            role="button"
            tabIndex={0}
            onClick={() => setSeverity(severity === 'MEDIUM' ? '' : 'MEDIUM')}
            onKeyDown={(e) => onSeverityKey(e, 'MEDIUM')}
          >
            <span className="kpi-label">
              <span className="dot dot-amber" aria-hidden="true" /> Medium
            </span>
            <span className="kpi-value">{medN}</span>
            <span className="kpi-sub">Monitor activity</span>
          </div>

          <div
            className="dash-metric-cell dash-metric-cell-clickable"
            data-active={severity === 'LOW'}
            role="button"
            tabIndex={0}
            onClick={() => setSeverity(severity === 'LOW' ? '' : 'LOW')}
            onKeyDown={(e) => onSeverityKey(e, 'LOW')}
          >
            <span className="kpi-label">
              <span className="dot dot-signal" aria-hidden="true" /> Low
            </span>
            <span className="kpi-value">{lowN}</span>
            <span className="kpi-sub">Informational</span>
          </div>
        </div>

        {/* Main Tabbed Table Panel */}
        <div className="panel panel-flush panel-grow">
          <div className="panel-head">
            <div className="tab-strip" role="tablist" aria-label="Warden views">
              <button
                type="button"
                role="tab"
                aria-selected={mainTab === 'alerts'}
                className="tab-strip-btn"
                data-active={mainTab === 'alerts'}
                onClick={() => setMainTab('alerts')}
              >
                Alerts <span className="tab-strip-count">{alerts.length}</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mainTab === 'traffic'}
                className="tab-strip-btn"
                data-active={mainTab === 'traffic'}
                onClick={() => setMainTab('traffic')}
              >
                Traffic log
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mainTab === 'muted'}
                className="tab-strip-btn"
                data-active={mainTab === 'muted'}
                onClick={() => setMainTab('muted')}
              >
                Muted &amp; rules <span className="tab-strip-count">{suppressRules.length}</span>
              </button>
            </div>

            {isAdmin && mainTab === 'alerts' && (
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                onClick={() =>
                  api
                    .del('/api/warden/alerts')
                    .then(() => {
                      push('All alerts cleared');
                      setSelected(null);
                      loadAlerts();
                    })
                    .catch((err) => push(err.message, 'error'))
                }
              >
                Clear all
              </button>
            )}
          </div>

          {mainTab === 'alerts' && (
            <div className="table-wrap panel-scroll-body">
              <table className="data-table data-table-sticky">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Dir</th>
                    <th>Time</th>
                    <th>Threat detected</th>
                    <th>Source → Target</th>
                    <th className="cell-right">Risk</th>
                    <th className="cell-right">Certainty</th>
                    <th>Status</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {alerts.length === 0 ? (
                    <tr>
                      <td colSpan={9}>
                        <div className="empty-state">No alerts match the active filter</div>
                      </td>
                    </tr>
                  ) : (
                    alerts.map((a) => {
                      const riskPct = Math.round(a.score <= 1 ? a.score * 100 : a.score);
                      return (
                        <tr
                          key={`${a.seq}-${a.index}`}
                          className="warden-alert-row"
                          data-selected={selected?.index === a.index}
                          onClick={() => setSelected(a)}
                        >
                          <td>
                            <span className={`pill ${severityClass(a.severity)}`}>{a.severity}</span>
                          </td>
                          <td>
                            <span className="warden-dir-label" data-dir={a.direction}>
                              {a.direction === 'LATERAL'
                                ? 'Internal'
                                : a.direction === 'OUTBOUND'
                                  ? 'Out'
                                  : a.direction}
                            </span>
                          </td>
                          <td className="mono muted warden-nowrap-meta">{a.timestamp}</td>
                          <td className="warden-threat-name">
                            {a.sig_name}{' '}
                            {a.mitre_id && <span className="mono muted">[{a.mitre_id}]</span>}
                          </td>
                          <td className="mono warden-nowrap-meta">
                            {a.src_ip}
                            {a.src_port > 0 ? `:${a.src_port}` : ''} → {a.dst_ip}
                            {a.dst_port > 0 ? `:${a.dst_port}` : ''}
                          </td>
                          <td
                            className="cell-right mono warden-score-cell"
                            data-tone={riskPct >= 85 ? 'crimson' : 'amber'}
                          >
                            {riskPct}%
                          </td>
                          <td className="cell-right mono muted">{a.confidence}%</td>
                          <td>
                            <span className="pill">{TRIAGE_STATUSES[a.status]?.label || 'New'}</span>
                          </td>
                          <td onClick={(e) => e.stopPropagation()}>
                            {isAdmin && (
                              <button
                                type="button"
                                className="btn btn-ghost btn-sm warden-row-delete"
                                onClick={() => deleteAlert(a)}
                                aria-label="Delete alert"
                              >
                                <X size={14} strokeWidth={1.5} aria-hidden="true" />
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          )}

          {mainTab === 'traffic' && (
            <div className="warden-traffic-wrap">
              <div className="warden-traffic-bar">
                <div className="tab-strip" role="tablist" aria-label="Traffic log protocol">
                  {(['flows', 'dns', 'tls', 'http', 'smb'] as const).map((k) => (
                    <button
                      key={k}
                      type="button"
                      role="tab"
                      aria-selected={logKind === k}
                      className="tab-strip-btn"
                      data-active={logKind === k}
                      onClick={() => setLogKind(k)}
                    >
                      {k === 'flows' ? 'Flows' : k.toUpperCase()}{' '}
                      <span className="tab-strip-count">{logData?.counts?.[k] ?? 0}</span>
                    </button>
                  ))}
                </div>
                <div className="warden-traffic-search">
                  <input
                    className="input"
                    value={logQ}
                    onChange={(e) => setLogQ(e.target.value)}
                    placeholder="Filter IP, domain, SNI, JA4, JA4S, JA4H, HASSH"
                    aria-label="Filter traffic logs"
                  />
                  <button type="button" className="btn" onClick={loadLogs} aria-label="Run log filter">
                    <Search size={14} strokeWidth={1.5} aria-hidden="true" />
                  </button>
                </div>
              </div>
              <div className="table-wrap panel-scroll-body">
                <table className="data-table data-table-sticky">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Source → Destination</th>
                      <th>Detail</th>
                      <th className="cell-right">Meta</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(logData?.items || []).map((row, idx) => (
                      <tr key={idx}>
                        <td className="mono muted warden-nowrap-meta">
                          {formatUnixTime(row.last_seen || row.ts)}
                        </td>
                        <td className="mono warden-nowrap-meta">
                          {row.src_ip}
                          {row.src_port ? `:${row.src_port}` : ''} → {row.dst_ip || ''}
                          {row.dst_port ? `:${row.dst_port}` : ''}
                        </td>
                        <td className="mono secondary">
                          {logKind === 'dns' ? (
                            <>
                              {row.query}
                              {row.answers ? <span className="muted"> → {row.answers}</span> : null}
                              {row.dga_suspect ? <span className="pill pill-ember" style={{ marginLeft: 6 }}>DGA</span> : null}
                            </>
                          ) : logKind === 'tls' ? (
                            <>
                              {row.sni || '(no SNI)'}
                              {row.cert_note ? <span className="muted"> · {row.cert_note}</span> : null}
                            </>
                          ) : logKind === 'http' ? (
                            `${row.method || ''} ${row.host || ''}${row.uri || ''}`
                          ) : (
                            row.detail || row.source || ''
                          )}
                        </td>
                        <td className="cell-right mono muted">
                          {logKind === 'flows'
                            ? `${row.packets ?? 0} pkts · ${formatBytes(row.bytes ?? 0)}`
                            : logKind === 'dns'
                              ? `${row.qtype || 'A'} · ${row.rcode || 'QUERY'}${row.min_ttl ? ` · TTL ${row.min_ttl}s` : ''}`
                              : logKind === 'tls'
                                ? [
                                    row.ja4 ? `JA4:${row.ja4}` : '',
                                    row.ja4s ? `JA4S:${row.ja4s}` : '',
                                    row.ja4x ? `JA4X:${row.ja4x}` : '',
                                    !row.ja4 && !row.ja4s && !row.ja4x && row.ja3s ? `JA3S:${row.ja3s}` : '',
                                  ]
                                    .filter(Boolean)
                                    .join(' · ')
                                : logKind === 'http'
                                  ? row.ja4h
                                    ? `JA4H:${row.ja4h}`
                                    : ''
                                  : row.service || ''}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {mainTab === 'muted' && (
            <div className="warden-rules-split">
              <div className="warden-rules-col">
                <span className="panel-title">Muted false-positive rules ({suppressRules.length})</span>
                <div className="table-wrap panel-scroll-body">
                  <table className="data-table data-table-sticky">
                    <thead>
                      <tr>
                        <th>Signature</th>
                        <th>Host</th>
                        <th className="cell-right">Remove</th>
                      </tr>
                    </thead>
                    <tbody>
                      {suppressRules.map((r) => (
                        <tr key={r.id}>
                          <td className="mono">{r.sig_pattern}</td>
                          <td className="mono muted">{r.host_ip || '*'}</td>
                          <td className="cell-right">
                            <button
                              type="button"
                              className="btn btn-sm btn-ember"
                              aria-label={`Remove mute rule ${r.sig_pattern}`}
                              onClick={() =>
                                api
                                  .del(`/api/warden/suppress/${r.id}`)
                                  .then(() => {
                                    push('Rule removed');
                                    loadSide();
                                  })
                                  .catch((err) => push(err.message, 'error'))
                              }
                            >
                              <Trash2 size={14} strokeWidth={1.5} aria-hidden="true" />
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              <form
                className="warden-rules-col"
                onSubmit={async (e) => {
                  e.preventDefault();
                  if (!ruleBody.trim()) return;
                  try {
                    const res = await api.post<{ ext_rules_loaded?: number; ext_rules_skipped?: number }>(
                      '/api/warden/rules',
                      { filename: ruleFile.trim(), content: ruleBody },
                    );
                    push(
                      `Suricata rules reloaded (${res.ext_rules_loaded ?? 0} loaded, ${res.ext_rules_skipped ?? 0} skipped)`,
                    );
                    setRuleBody('');
                    loadSide();
                    loadExtRules();
                    loadAlerts();
                  } catch (err) {
                    push(err instanceof Error ? err.message : 'Upload failed', 'error');
                  }
                }}
              >
                <span className="panel-title">Upload custom Suricata rules</span>
                <input
                  className="input mono"
                  value={ruleFile}
                  onChange={(e) => setRuleFile(e.target.value)}
                  aria-label="Rule filename"
                  disabled={!isAdmin}
                />
                <textarea
                  className="textarea mono"
                  value={ruleBody}
                  onChange={(e) => setRuleBody(e.target.value)}
                  placeholder='alert tcp any any -> any 4444 (msg:"Custom C2"; sid:900001; rev:1;)'
                  aria-label="Suricata rule content"
                  disabled={!isAdmin}
                />
                <button type="submit" className="btn btn-white" disabled={!isAdmin || !ruleBody.trim()}>
                  <Upload size={14} strokeWidth={1.5} aria-hidden="true" />
                  Upload &amp; reload rules
                </button>
                <div style={{ marginTop: 10, display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <span className="panel-title">Dry-run rule tester</span>
                  <input
                    className="input mono"
                    value={drySample}
                    onChange={(e) => setDrySample(e.target.value)}
                    placeholder="Sample payload to test against first rule line"
                    aria-label="Dry-run sample payload"
                    disabled={!isAdmin}
                  />
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={!isAdmin || !ruleBody.trim()}
                      onClick={async () => {
                        const firstRule = ruleBody
                          .split('\n')
                          .map((l) => l.trim())
                          .find((l) => l && !l.startsWith('#'));
                        if (!firstRule) return;
                        try {
                          const res = await api.post<{ matched: boolean }>('/api/warden/rules/test', {
                            rule: firstRule,
                            sample: drySample,
                          });
                          setDryResult(res.matched ? 'MATCHED' : 'NO MATCH');
                        } catch (err) {
                          setDryResult(err instanceof Error ? `ERROR: ${err.message}` : 'ERROR');
                        }
                      }}
                    >
                      Dry-run test
                    </button>
                    {dryResult && <span className="mono muted">{dryResult}</span>}
                  </div>
                </div>
              </form>
            </div>
          )}

          {mainTab === 'muted' && (
            <div style={{ marginTop: 12 }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 8 }}>
                <span className="panel-title">Suricata rule manager ({extRules.total} loaded)</span>
                <input
                  className="input mono"
                  style={{ maxWidth: 260 }}
                  value={ruleSearch}
                  onChange={(e) => setRuleSearch(e.target.value)}
                  placeholder="Filter by SID, signature, MITRE..."
                  aria-label="Search Suricata rules"
                />
              </div>
              <div className="table-wrap panel-scroll-body" style={{ maxHeight: 260 }}>
                <table className="data-table data-table-sticky">
                  <thead>
                    <tr>
                      <th>SID</th>
                      <th>Signature</th>
                      <th>Severity</th>
                      <th>MITRE</th>
                      <th className="cell-right">Hits</th>
                      <th className="cell-right">State</th>
                    </tr>
                  </thead>
                  <tbody>
                    {extRules.rules.map((r) => (
                      <tr key={r.sid} style={{ opacity: r.enabled ? 1 : 0.55 }}>
                        <td className="mono">{r.sid}</td>
                        <td className="mono">{r.sig}</td>
                        <td>
                          <select
                            className="input mono"
                            style={{ padding: '2px 6px', fontSize: 11 }}
                            value={r.severity}
                            disabled={!isAdmin}
                            aria-label={`Severity for SID ${r.sid}`}
                            onChange={(e) =>
                              api
                                .patch(`/api/warden/rules/${r.sid}`, { severity: e.target.value })
                                .then(() => {
                                  push(`SID ${r.sid} severity updated`);
                                  loadExtRules();
                                })
                                .catch((err) => push(err.message, 'error'))
                            }
                          >
                            <option value="CRITICAL">CRITICAL</option>
                            <option value="HIGH">HIGH</option>
                            <option value="MEDIUM">MEDIUM</option>
                            <option value="LOW">LOW</option>
                          </select>
                        </td>
                        <td className="mono muted">{r.mitre_id || '-'}</td>
                        <td className="cell-right mono">{r.hits}</td>
                        <td className="cell-right">
                          <button
                            type="button"
                            className={`btn btn-sm ${r.enabled ? '' : 'btn-ember'}`}
                            disabled={!isAdmin}
                            onClick={() =>
                              api
                                .patch(`/api/warden/rules/${r.sid}`, { enabled: !r.enabled })
                                .then(() => {
                                  push(`SID ${r.sid} ${r.enabled ? 'disabled' : 'enabled'}`);
                                  loadExtRules();
                                })
                                .catch((err) => push(err.message, 'error'))
                            }
                          >
                            {r.enabled ? 'Enabled' : 'Disabled'}
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {mainTab === 'muted' && tuning && (
            <form
              className="warden-tuning-bar"
              onSubmit={async (e) => {
                e.preventDefault();
                try {
                  await api.put('/api/warden/tuning', {
                    behavior: {
                      learning_sec: tuning.behavior.learning_sec,
                      min_samples: tuning.behavior.min_samples,
                      min_exfil_mb: tuning.behavior.min_exfil_mb,
                    },
                    scan_window: tuning.scan_window,
                  });
                  push('Behavioral & slow-scan detection tuning saved');
                  loadSide();
                } catch (err) {
                  push(err instanceof Error ? err.message : 'Failed to save tuning', 'error');
                }
              }}
            >
              <div className="panel-head-plain">
                <div>
                  <span className="panel-title">Behavioral Baseline &amp; Slow-Scan Tuning</span>
                  <div className="muted warden-tuning-sub mono">
                    {tuning.behavior.profiled_hosts} profiled hosts · {tuning.behavior.learned_edges} lateral edges ·{' '}
                    {tuning.behavior.anomalies_raised} anomalies
                  </div>
                </div>
                {isAdmin && (
                  <div className="warden-tuning-actions">
                    <button
                      type="button"
                      className="btn btn-sm btn-ghost"
                      onClick={() =>
                        api
                          .post('/api/warden/behavior/reset')
                          .then(() => {
                            push('Behavioral baseline reset');
                            loadSide();
                          })
                          .catch((err) => push(err.message, 'error'))
                      }
                    >
                      Reset baseline
                    </button>
                    <button type="submit" className="btn btn-sm btn-white">
                      Save tuning
                    </button>
                  </div>
                )}
              </div>

              <div className="warden-tuning-grid">
                <label className="field">
                  <span className="field-label">Learning window (h)</span>
                  <input
                    type="number"
                    min={0}
                    max={168}
                    className="input mono"
                    value={Math.round(tuning.behavior.learning_sec / 3600)}
                    onChange={(e) =>
                      setTuning({
                        ...tuning,
                        behavior: { ...tuning.behavior, learning_sec: Math.max(0, Number(e.target.value)) * 3600 },
                      })
                    }
                    disabled={!isAdmin}
                  />
                </label>
                <label className="field">
                  <span className="field-label">Baseline min samples</span>
                  <input
                    type="number"
                    min={1}
                    max={500}
                    className="input mono"
                    value={tuning.behavior.min_samples}
                    onChange={(e) =>
                      setTuning({
                        ...tuning,
                        behavior: { ...tuning.behavior, min_samples: Number(e.target.value) },
                      })
                    }
                    disabled={!isAdmin}
                  />
                </label>
                <label className="field">
                  <span className="field-label">Exfil floor (MB)</span>
                  <input
                    type="number"
                    min={1}
                    max={10240}
                    className="input mono"
                    value={tuning.behavior.min_exfil_mb}
                    onChange={(e) =>
                      setTuning({
                        ...tuning,
                        behavior: { ...tuning.behavior, min_exfil_mb: Number(e.target.value) },
                      })
                    }
                    disabled={!isAdmin}
                  />
                </label>
                <label className="field">
                  <span className="field-label">Slow-scan idle gap (s)</span>
                  <input
                    type="number"
                    min={5}
                    max={3600}
                    className="input mono"
                    value={tuning.scan_window.idle_gap_sec}
                    onChange={(e) =>
                      setTuning({
                        ...tuning,
                        scan_window: { ...tuning.scan_window, idle_gap_sec: Number(e.target.value) },
                      })
                    }
                    disabled={!isAdmin}
                  />
                </label>
                <label className="field">
                  <span className="field-label">Slow-scan max window (s)</span>
                  <input
                    type="number"
                    min={30}
                    max={86400}
                    className="input mono"
                    value={tuning.scan_window.max_window_sec}
                    onChange={(e) =>
                      setTuning({
                        ...tuning,
                        scan_window: { ...tuning.scan_window, max_window_sec: Number(e.target.value) },
                      })
                    }
                    disabled={!isAdmin}
                  />
                </label>
                <label className="field">
                  <span className="field-label">Unique ports threshold</span>
                  <input
                    type="number"
                    min={3}
                    max={500}
                    className="input mono"
                    value={tuning.scan_window.long_unique_thr}
                    onChange={(e) =>
                      setTuning({
                        ...tuning,
                        scan_window: { ...tuning.scan_window, long_unique_thr: Number(e.target.value) },
                      })
                    }
                    disabled={!isAdmin}
                  />
                </label>
              </div>
            </form>
          )}
        </div>

        {/* Bottom Inline Alert Inspector */}
        {mainTab === 'alerts' && selected && (
          <div className="panel warden-inspector">
            <div className="panel-head-plain">
              <div className="warden-inspector-head">
                <span className="panel-title">Alert details</span>
                <span className="warden-inspector-sig">{selected.sig_name}</span>
                <span className={`pill ${severityClass(selected.severity)}`}>{selected.severity}</span>
                <span className="pill">
                  {selected.direction === 'LATERAL' ? 'Internal' : selected.direction}
                </span>
                {selected.mitre_id && <span className="pill pill-amber mono">{selected.mitre_id}</span>}
                <span className="pill pill-critical mono">
                  Risk {Math.round(selected.score <= 1 ? selected.score * 100 : selected.score)}%
                </span>
                <span className="pill mono">Conf {selected.confidence}%</span>
              </div>
              <span className="mono muted warden-inspector-time">{selected.timestamp}</span>
            </div>

            <div className="warden-inspector-grid">
              <div className="warden-meta-list">
                <div className="warden-meta-row">
                  <span className="warden-meta-key">Connection</span>
                  <span className="mono warden-conn-val">
                    {selected.src_ip}
                    {selected.src_port > 0 ? `:${selected.src_port}` : ''} → {selected.dst_ip}
                    {selected.dst_port > 0 ? `:${selected.dst_port}` : ''}
                    {selected.mitre_tactic ? ` · ${selected.mitre_tactic}` : ''}
                  </span>
                </div>
                <div className="warden-meta-row">
                  <span className="warden-meta-key">Summary</span>
                  <span>{selected.description}</span>
                </div>
                <div className="warden-meta-row">
                  <span className="warden-meta-key">Reason</span>
                  <div className="chip-group">
                    {decodeEvidenceBits(selected.evidence_bits || 0).map((b) => (
                      <span key={b} className="pill pill-amber mono">
                        {b}
                      </span>
                    ))}
                    {!selected.evidence_bits && <span className="pill mono">SIGNATURE</span>}
                  </div>
                </div>
                <div className="warden-meta-row">
                  <span className="warden-meta-key">Evidence</span>
                  {selected.evidence_pcap ? (
                    <a
                      className="btn btn-sm btn-amber"
                      href={`/api/siphon/evidence/${encodeURIComponent(
                        selected.evidence_pcap.split('/').pop() || selected.evidence_pcap,
                      )}`}
                    >
                      <Download size={14} strokeWidth={1.5} aria-hidden="true" />
                      Download {selected.evidence_pcap.split('/').pop() || selected.evidence_pcap}
                    </a>
                  ) : (
                    <span className="muted">No packet capture attached to this alert</span>
                  )}
                </div>
              </div>

              <div className="warden-note-col">
                <div className="warden-note-row">
                  <span className="warden-meta-key">Note</span>
                  <input
                    className="input"
                    value={noteDraft}
                    onChange={(e) => setNoteDraft(e.target.value)}
                    placeholder="Add investigation note"
                    aria-label="Investigation note"
                  />
                  <button
                    type="button"
                    className="btn"
                    onClick={() => updateAlert(selected, { note: noteDraft })}
                  >
                    Save
                  </button>
                </div>
                <div className="warden-actions-row">
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => onNavigate('dossier', selected.src_ip)}
                  >
                    Device profile
                  </button>
                  {isAdmin && (
                    <button
                      type="button"
                      className="btn btn-sm btn-ember"
                      onClick={() =>
                        api
                          .post(`/api/devices/${encodeURIComponent(selected.src_ip)}/arp-block`, { block: true })
                          .then(() => push(`Isolated ${selected.src_ip}`))
                          .catch((err) => push(err.message, 'error'))
                      }
                    >
                      Block IP
                    </button>
                  )}
                </div>
              </div>
            </div>

            <div className="warden-inspector-foot">
              <div className="warden-status-bar">
                <span className="warden-meta-key">Status</span>
                <div className="tab-strip" role="tablist" aria-label="Alert triage status">
                  {TRIAGE_STATUSES.map((st) => (
                    <button
                      key={st.id}
                      type="button"
                      role="tab"
                      aria-selected={selected.status === st.id}
                      className="tab-strip-btn"
                      data-active={selected.status === st.id}
                      onClick={() => updateAlert(selected, { status: st.id })}
                    >
                      {st.label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="warden-actions-row">
                <button
                  type="button"
                  className="btn btn-sm btn-white"
                  onClick={() =>
                    onAskAi(
                      `Analyze WARDEN alert "${selected.sig_name}" (${selected.severity}, ${selected.mitre_id}) from ${selected.src_ip} to ${selected.dst_ip}: ${selected.description}`,
                    )
                  }
                >
                  Ask AI
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => onNavigate('siphon', `ip == ${selected.src_ip}`)}
                >
                  View packets
                </button>
                <button type="button" className="btn btn-sm" onClick={muteSelected}>
                  Mute rule
                </button>
                {isAdmin && (
                  <button
                    type="button"
                    className="btn btn-sm btn-ember"
                    onClick={() => deleteAlert(selected)}
                  >
                    Delete
                  </button>
                )}
              </div>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
