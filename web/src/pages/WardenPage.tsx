import React, { useCallback, useEffect, useState } from 'react';
import * as Switch from '@radix-ui/react-switch';
import { ChevronDown, ChevronRight, Download, RefreshCw, Search, Trash2, Upload, X } from 'lucide-react';
import { api } from '../lib/api';
import { ashWs } from '../lib/ws';
import { formatAge,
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
  WardenBehaviorResponse,
  WardenMitreHeatmapResponse,
  WardenRiskyResponse,
  WardenRulesInfo,
  WardenStorylinesResponse,
  WardenSuppressRule,
} from '../lib/types';
import { RISK_MEDIUM, riskText, riskTone } from '../lib/risk';
import { useToast } from '../components/ToastContext';

const TRIAGE_STATUSES = [
  { id: 0, label: 'New' },
  { id: 1, label: 'Reviewing' },
  { id: 2, label: 'Confirmed' },
  { id: 3, label: 'False Alarm' },
];

function formatActiveHours(mask: number): string {
  if (!mask) return '—';
  const hrs: number[] = [];
  for (let h = 0; h < 24; h++) {
    if (mask & (1 << h)) hrs.push(h);
  }
  if (hrs.length === 0) return '—';
  const first = String(hrs[0]).padStart(2, '0');
  const last = String(hrs[hrs.length - 1]).padStart(2, '0');
  return hrs.length === 1 ? `${first}:00 (1h)` : `${first}–${last}h (${hrs.length}h)`;
}

function killchainLabel(kc: number): string {
  if (kc >= 3) return 'Stage 3 · C2 / Exfil';
  if (kc === 2) return 'Stage 2 · Exploit / Lateral';
  return 'Stage 1 · Recon';
}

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
  const [mainTab, setMainTab] = useState<'alerts' | 'storylines' | 'attack' | 'traffic' | 'muted'>('alerts');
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

  // Faz 2: Attack Storylines, MITRE ATT&CK Heatmap & Behavioral Engine
  const [storylines, setStorylines] = useState<WardenStorylinesResponse | null>(null);
  const [mitreHeatmap, setMitreHeatmap] = useState<WardenMitreHeatmapResponse | null>(null);
  const [behaviorData, setBehaviorData] = useState<WardenBehaviorResponse | null>(null);
  const [beaconWlInput, setBeaconWlInput] = useState('');

  // Traffic logs (Faz 4: KQL + SQLite Archive + 1-Click Pivot Hunting)
  const [logKind, setLogKind] = useState<'flows' | 'dns' | 'tls' | 'http' | 'smb'>('flows');
  const [logQ, setLogQ] = useState('');
  const [logArchive, setLogArchive] = useState(false);
  const [logDays, setLogDays] = useState(7);
  const [logData, setLogData] = useState<{ counts: Record<string, number>; items: Array<Record<string, any>> } | null>(
    null,
  );
  const [pivotResp, setPivotResp] = useState<{
    kind: string;
    value: string;
    hosts: Array<{
      host_ip: string;
      first_seen: number;
      last_seen: number;
      hit_count: number;
      total_bytes: number;
      protocols: string;
      sample_detail: string;
    }>;
  } | null>(null);

  // Faz 4: Server-Signed 1-Click AI Alert Proposals & SOC Story Brief
  const [alertProposals, setAlertProposals] = useState<
    Array<{
      proposal_id: string;
      action_type: string;
      title: string;
      summary: string;
      target_ip: string;
      value: string;
      extra: string;
    }>
  >([]);
  const [storyBrief, setStoryBrief] = useState<{ lang: string; count: number; summary: string } | null>(null);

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
    api.get<WardenStorylinesResponse>('/api/warden/storylines').then(setStorylines).catch(() => {});
    api.get<WardenMitreHeatmapResponse>('/api/warden/mitre-heatmap').then(setMitreHeatmap).catch(() => {});
    api.get<WardenBehaviorResponse>('/api/warden/behavior').then(setBehaviorData).catch(() => {});
  }, []);

  const loadLogs = useCallback(() => {
    const params = new URLSearchParams({ type: logKind, limit: '120' });
    if (logQ.trim()) params.set('q', logQ.trim());
    if (logArchive) {
      params.set('archive', '1');
      params.set('days', String(logDays));
    }
    api
      .get<{ counts: Record<string, number>; items: Array<Record<string, any>> }>(
        `/api/warden/traffic-log?${params.toString()}`,
      )
      .then(setLogData)
      .catch(() => {});
  }, [logKind, logQ, logArchive, logDays]);

  async function runPivot(kind: string, value: string) {
    if (!value) return;
    try {
      const params = new URLSearchParams({ kind, value, days: String(logDays) });
      const res = await api.get<NonNullable<typeof pivotResp>>(`/api/warden/traffic-log/pivot?${params.toString()}`);
      setPivotResp(res);
      push(`Pivot hunt (${kind}:${value}): ${res.hosts.length} host(s)`);
    } catch (err) {
      push(err instanceof Error ? err.message : 'Pivot hunt failed', 'error');
    }
  }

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
    if (mainTab === 'storylines' || mainTab === 'attack') loadSide();
  }, [mainTab, loadExtRules, loadSide]);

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
  const riskyCount = (risky?.hosts || []).filter((h) => (h.risk ?? 0) >= RISK_MEDIUM).length;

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
              {(rulesInfo?.feeds ?? []).map((f) => {
                const old = f.updated > 0 && Date.now() / 1000 - f.updated > 3 * 86400;
                const text =
                  f.state === 'off'
                    ? 'off'
                    : f.state === 'needs_key'
                      ? 'needs a free abuse.ch key (Settings)'
                      : f.updated
                        ? `${f.entries ? formatNum(f.entries) : 'empty at the source'} · ${formatAge(f.updated)}`
                        : f.error || 'not fetched yet';
                return (
                  <div className="kv-row" key={f.name} title={f.error || undefined}>
                    <span className="kv-label">{f.name}</span>
                    <span
                      className="kv-val mono"
                      style={f.state === 'failed' || f.state === 'needs_key' || old ? { color: 'var(--amber)' } : undefined}
                    >
                      {text}
                    </span>
                  </div>
                );
              })}
              <div className="muted warden-feeds-meta">
                {rulesInfo?.auto_update === false
                  ? 'Automatic updates are off: lists change only when you sync them.'
                  : 'Lists are updated once a day.'}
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
            <span className="field-label">Threat activity</span>
            <span className="mono warden-risk-meta">
              {risky?.hosts.length ?? 0} hosts · {riskyCount} at risk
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
                        {h.risk !== undefined && (
                          <span className="warden-risk-tier" data-tone={riskTone(h.risk)} title={h.risk_label}>
                            Risk {riskText(h.risk, h.risk_label)}
                          </span>
                        )}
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
                aria-selected={mainTab === 'storylines'}
                className="tab-strip-btn"
                data-active={mainTab === 'storylines'}
                onClick={() => setMainTab('storylines')}
              >
                Storylines <span className="tab-strip-count">{storylines?.count ?? 0}</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mainTab === 'attack'}
                className="tab-strip-btn"
                data-active={mainTab === 'attack'}
                onClick={() => setMainTab('attack')}
              >
                ATT&amp;CK &amp; Behavior{' '}
                {mitreHeatmap && (
                  <span className="tab-strip-count">
                    {mitreHeatmap.covered_tactics}/{mitreHeatmap.total_tactics}
                  </span>
                )}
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
                    <th className="cell-right">Score</th>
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
                            {a.description?.includes('CONFIRMED EXPLOITATION RISK') && (
                              <span className="pill pill-critical" style={{ marginLeft: 6, fontSize: 10 }}>
                                KEV EXPLOIT
                              </span>
                            )}
                            {a.description?.includes('POST-EXPLOITATION CONFIRMED') && (
                              <span className="pill pill-critical" style={{ marginLeft: 6, fontSize: 10 }}>
                                POST-EXPLOIT
                              </span>
                            )}
                            {a.description?.includes('Attempted/Blocked') && (
                              <span className="pill" style={{ marginLeft: 6, fontSize: 10 }}>
                                PORT CLOSED
                              </span>
                            )}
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

          {mainTab === 'storylines' && (
            <div className="panel-scroll-body" style={{ padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div className="panel-head-plain">
                <div>
                  <div className="panel-title">Graph-Based Attack Storylines ({storylines?.count ?? 0})</div>
                  <div className="muted" style={{ fontSize: 12 }}>
                    Multi-target scans, lateral pivots, and C2/exfiltration chains correlated across connected hosts
                  </div>
                </div>
                <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                  <button
                    type="button"
                    className="btn btn-sm btn-white"
                    onClick={async () => {
                      try {
                        const r = await api.post<{ alerts_condensed: number; summary: string }>(
                          '/api/ai/summarize-story',
                          { lang: 'tr', max_alerts: 50 },
                        );
                        setStoryBrief({ lang: 'TR', count: r.alerts_condensed, summary: r.summary });
                      } catch (err) {
                        push(err instanceof Error ? err.message : 'Summary failed', 'error');
                      }
                    }}
                  >
                    SOC Brief (TR)
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={async () => {
                      try {
                        const r = await api.post<{ alerts_condensed: number; summary: string }>(
                          '/api/ai/summarize-story',
                          { lang: 'en', max_alerts: 50 },
                        );
                        setStoryBrief({ lang: 'EN', count: r.alerts_condensed, summary: r.summary });
                      } catch (err) {
                        push(err instanceof Error ? err.message : 'Summary failed', 'error');
                      }
                    }}
                  >
                    SOC Brief (EN)
                  </button>
                  <button type="button" className="btn btn-sm btn-ghost" onClick={loadSide}>
                    <RefreshCw size={13} strokeWidth={1.5} aria-hidden="true" /> Refresh
                  </button>
                </div>
              </div>

              {storyBrief && (
                <div
                  style={{
                    border: '1px solid rgba(255,255,255,0.12)',
                    borderRadius: 10,
                    padding: '12px 14px',
                    background: 'rgba(255,255,255,0.03)',
                  }}
                >
                  <div className="panel-head-plain" style={{ marginBottom: 6 }}>
                    <span className="panel-title">AI SOC Incident Brief ({storyBrief.lang} · {storyBrief.count} alerts)</span>
                    <button type="button" className="btn btn-sm btn-ghost" onClick={() => setStoryBrief(null)}>
                      Close
                    </button>
                  </div>
                  <pre style={{ whiteSpace: 'pre-wrap', fontFamily: 'inherit', fontSize: 12.5, margin: 0 }}>
                    {storyBrief.summary}
                  </pre>
                </div>
              )}

              {(storylines?.storylines || []).length === 0 ? (
                <div className="empty-state">
                  No multi-hop attack storylines correlated yet. Incoming alerts sharing source or target hosts will automatically merge here.
                </div>
              ) : (
                (storylines?.storylines || []).map((st) => (
                  <div
                    key={st.story_id}
                    style={{
                      border: '1px solid var(--border-subtle, rgba(255,255,255,0.09))',
                      borderRadius: 10,
                      padding: '12px 14px',
                      background: 'rgba(255,255,255,0.02)',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 10,
                    }}
                  >
                    <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                      <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 8 }}>
                        <span className={`pill ${severityClass(st.worst_severity)}`}>{st.worst_severity || 'MEDIUM'}</span>
                        <span className="mono" style={{ fontWeight: 600 }}>Story #{st.story_id}</span>
                        <span className="pill pill-amber">{killchainLabel(st.killchain)}</span>
                        <span className="mono muted" style={{ fontSize: 12 }}>
                          {st.host_count} hosts · {st.tactic_count} tactics · {st.alert_count} alerts · {formatUnixTime(st.last_seen)}
                        </span>
                      </div>
                      <button
                        type="button"
                        className="btn btn-sm btn-ghost"
                        onClick={() =>
                          onAskAi(
                            `Analyze WARDEN Attack Storyline #${st.story_id}: ${st.narrative}. Root attacker: ${st.root_attacker}, involved hosts: ${st.hosts.join(', ')}. Hops: ${st.hops.map((h) => `${h.src_ip}->${h.dst_ip} (${h.sig} [${h.mitre_id}])`).join('; ')}. Suggest containment steps.`,
                          )
                        }
                      >
                        Ask AI
                      </button>
                    </div>

                    <div style={{ fontSize: 13 }}>{st.narrative}</div>

                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center' }}>
                      <span className="muted" style={{ fontSize: 11, textTransform: 'uppercase', letterSpacing: 0.4 }}>Hosts:</span>
                      {st.hosts.map((ip) => (
                        <button
                          key={ip}
                          type="button"
                          className="chip mono"
                          data-active={ip === st.root_attacker}
                          title="Filter Alerts by this host"
                          onClick={() => {
                            setQuery('');
                            setIpFilter(ip);
                            setMainTab('alerts');
                          }}
                        >
                          {ip}{ip === st.root_attacker ? ' (root)' : ''}
                        </button>
                      ))}
                    </div>

                    {st.tactics.length > 0 && (
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center' }}>
                        <span className="muted" style={{ fontSize: 11, textTransform: 'uppercase', letterSpacing: 0.4 }}>ATT&amp;CK:</span>
                        {st.tactics.map((t) => (
                          <button
                            key={t}
                            type="button"
                            className="pill"
                            style={{ cursor: 'pointer' }}
                            onClick={() => {
                              setIpFilter('');
                              setQuery(t);
                              setMainTab('alerts');
                            }}
                          >
                            {t}
                          </button>
                        ))}
                      </div>
                    )}

                    <div style={{ display: 'flex', flexDirection: 'column', gap: 4, borderTop: '1px solid rgba(255,255,255,0.06)', paddingTop: 8 }}>
                      {st.hops.map((hp, hi) => (
                        <div
                          key={hi}
                          className="mono"
                          style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 8, fontSize: 12 }}
                        >
                          <span>
                            <span className="muted">{hi + 1}.</span> {hp.src_ip} → {hp.dst_ip}{' '}
                            <span style={{ color: 'var(--text-primary, #f4f4f5)' }}>· {hp.sig}</span>{' '}
                            {hp.mitre_id && <span className="muted">[{hp.mitre_id}]</span>}
                          </span>
                          <span style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                            {hp.tactic && <span className="muted">{hp.tactic}</span>}
                            <span className={`pill ${severityClass(hp.severity)}`}>{hp.severity}</span>
                            <span className="muted">{formatUnixTime(hp.ts)}</span>
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                ))
              )}
            </div>
          )}

          {mainTab === 'attack' && (
            <div className="panel-scroll-body" style={{ padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: 18 }}>
              {/* 1. MITRE ATT&CK 14-Tactic Coverage Heatmap */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <div className="panel-head-plain">
                  <div>
                    <div className="panel-title">MITRE ATT&amp;CK Enterprise Coverage Matrix (14 Tactics)</div>
                    <div className="mono muted" style={{ fontSize: 12 }}>
                      Covered {mitreHeatmap?.covered_tactics ?? 0}/{mitreHeatmap?.total_tactics ?? 14} · Strong {mitreHeatmap?.strong_tactics ?? 0} · Partial {mitreHeatmap?.partial_tactics ?? 0} · Blind Spots {mitreHeatmap?.blind_spots ?? 0} · {formatNum(mitreHeatmap?.total_rules ?? 0)} active rules
                    </div>
                  </div>
                  <button type="button" className="btn btn-sm btn-ghost" onClick={loadSide}>
                    <RefreshCw size={13} strokeWidth={1.5} aria-hidden="true" /> Refresh
                  </button>
                </div>

                <div
                  style={{
                    display: 'grid',
                    gridTemplateColumns: 'repeat(auto-fill, minmax(175px, 1fr))',
                    gap: 8,
                  }}
                >
                  {(mitreHeatmap?.tactics || []).map((cell) => {
                    const isBlind = cell.coverage === 'BLIND_SPOT';
                    const isStrong = cell.coverage === 'STRONG';
                    const borderCol =
                      cell.crit_count > 0
                        ? 'rgba(239, 68, 68, 0.55)'
                        : isStrong
                          ? 'rgba(34, 197, 94, 0.35)'
                          : isBlind
                            ? 'rgba(255, 255, 255, 0.08)'
                            : 'rgba(245, 158, 11, 0.35)';
                    return (
                      <button
                        key={cell.id}
                        type="button"
                        onClick={() => {
                          setIpFilter('');
                          setQuery(cell.name);
                          setMainTab('alerts');
                        }}
                        style={{
                          textAlign: 'left',
                          padding: '10px 11px',
                          borderRadius: 8,
                          border: `1px solid ${borderCol}`,
                          background: cell.crit_count > 0 ? 'rgba(239,68,68,0.08)' : 'rgba(255,255,255,0.02)',
                          cursor: 'pointer',
                          display: 'flex',
                          flexDirection: 'column',
                          gap: 6,
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
                          <span className="mono muted" style={{ fontSize: 11 }}>{cell.id}</span>
                          <span
                            className={`pill ${isStrong ? 'pill-signal' : isBlind ? '' : 'pill-amber'}`}
                            style={{ fontSize: 10 }}
                          >
                            {isBlind ? 'BLIND SPOT' : cell.coverage}
                          </span>
                        </div>
                        <div style={{ fontSize: 13, fontWeight: 600, color: 'var(--text-primary, #f4f4f5)' }}>
                          {cell.name}
                        </div>
                        <div className="mono muted" style={{ fontSize: 11, display: 'flex', justifyContent: 'space-between' }}>
                          <span>{cell.builtin_rules} core + {cell.ext_rules} ext</span>
                          <span style={{ color: cell.alert_count > 0 ? (cell.crit_count > 0 ? '#f87171' : '#fbbf24') : undefined }}>
                            {cell.alert_count} alerts
                          </span>
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* 2. 16K Multi-Signal C2 Beaconing Radar */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <div className="panel-head-plain" style={{ flexWrap: 'wrap', gap: 8 }}>
                  <div>
                    <div className="panel-title">Multi-Signal C2 Beaconing Radar (16K FFT + IQR + Payload Size CV)</div>
                    <div className="mono muted" style={{ fontSize: 12 }}>
                      Tracked periodic flows: {behaviorData?.stats.tracked_beacons ?? 0} · Alerted beacons: {behaviorData?.stats.alerted_beacons ?? 0} · Custom whitelist: {behaviorData?.stats.whitelist_count ?? 0}
                    </div>
                  </div>
                  {isAdmin && (
                    <form
                      style={{ display: 'flex', gap: 6, alignItems: 'center' }}
                      onSubmit={async (e) => {
                        e.preventDefault();
                        if (!beaconWlInput.trim()) return;
                        try {
                          await api.post('/api/warden/behavior/whitelist', { entry: beaconWlInput.trim() });
                          push(`Whitelisted benign beacon target "${beaconWlInput.trim()}"`);
                          setBeaconWlInput('');
                          loadSide();
                        } catch (err) {
                          push(err instanceof Error ? err.message : 'Whitelist failed', 'error');
                        }
                      }}
                    >
                      <input
                        className="input"
                        style={{ width: 210 }}
                        value={beaconWlInput}
                        onChange={(e) => setBeaconWlInput(e.target.value)}
                        placeholder="Whitelist benign domain / IP"
                        aria-label="Whitelist benign beacon domain or IP"
                      />
                      <button type="submit" className="btn btn-sm">Whitelist</button>
                    </form>
                  )}
                </div>

                {(behaviorData?.whitelist || []).length > 0 && (
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center' }}>
                    <span className="muted" style={{ fontSize: 11, textTransform: 'uppercase', letterSpacing: 0.4 }}>
                      Custom whitelist:
                    </span>
                    {(behaviorData?.whitelist || []).map((entry) => (
                      <span
                        key={entry}
                        className="chip mono"
                        style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}
                      >
                        {entry}
                        {isAdmin && (
                          <button
                            type="button"
                            aria-label={`Remove ${entry} from beacon whitelist`}
                            style={{
                              background: 'none',
                              border: 'none',
                              color: 'inherit',
                              cursor: 'pointer',
                              padding: 0,
                              lineHeight: 1,
                            }}
                            onClick={async () => {
                              try {
                                await api.del(
                                  `/api/warden/behavior/whitelist?entry=${encodeURIComponent(entry)}`,
                                );
                                push(`Removed "${entry}" from beacon whitelist`);
                                loadSide();
                              } catch (err) {
                                push(err instanceof Error ? err.message : 'Remove failed', 'error');
                              }
                            }}
                          >
                            ×
                          </button>
                        )}
                      </span>
                    ))}
                  </div>
                )}

                <div className="table-wrap" style={{ maxHeight: 240 }}>
                  <table className="data-table data-table-sticky">
                    <thead>
                      <tr>
                        <th>Status</th>
                        <th>Source → Destination</th>
                        <th>Domain / SNI</th>
                        <th className="cell-right">Samples</th>
                        <th className="cell-right">Median</th>
                        <th className="cell-right">Jitter</th>
                        <th className="cell-right">FFT</th>
                        <th className="cell-right">Size CV</th>
                        <th className="cell-right">Score</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(behaviorData?.beacons || []).length === 0 ? (
                        <tr>
                          <td colSpan={9}>
                            <div className="empty-state">No periodic outbound callbacks tracked yet (minimum 4 samples required)</div>
                          </td>
                        </tr>
                      ) : (
                        (behaviorData?.beacons || []).map((bc, idx) => (
                          <tr key={idx}>
                            <td>
                              <span className={`pill ${bc.level === 3 ? 'pill-critical' : bc.level === 2 ? 'pill-amber' : ''}`}>
                                {['Tracking', 'Periodic', 'Suspicious', 'C2 BEACON'][bc.level] ?? 'Tracking'}
                              </span>
                            </td>
                            <td className="mono warden-nowrap-meta">
                              {bc.src_ip} → {bc.dst_ip}:{bc.dst_port}
                            </td>
                            <td className="mono muted">{bc.domain || '—'}</td>
                            <td className="cell-right mono">{bc.samples}</td>
                            <td className="cell-right mono">{bc.median_sec > 0 ? `${bc.median_sec.toFixed(1)}s` : '—'}</td>
                            <td className="cell-right mono">{bc.median_sec > 0 ? `±${Math.round(bc.jitter_pct)}%` : '—'}</td>
                            <td className="cell-right mono">{bc.fft_score.toFixed(2)}</td>
                            <td className="cell-right mono">{bc.size_cv >= 0 ? bc.size_cv.toFixed(2) : 'n/a'}</td>
                            <td className="cell-right mono" style={{ fontWeight: 600 }}>{bc.score}/100</td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* 3. Behavioral Host Baselines (Time-of-Day, Processes, GeoIP/ASN) */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <div className="panel-head-plain">
                  <div>
                    <div className="panel-title">Behavioral Host Baselines (Time-of-Day · Processes · GeoIP/ASN)</div>
                    <div className="mono muted" style={{ fontSize: 12 }}>
                      Profiled hosts: {behaviorData?.stats.profiled_hosts ?? 0} · Learned lateral edges: {behaviorData?.stats.learned_edges ?? 0} · Anomalies: {behaviorData?.stats.anomalies_raised ?? 0} · SQLite batch flushes: {behaviorData?.stats.batch_flushes ?? 0}
                    </div>
                  </div>
                  <button type="button" className="btn btn-sm btn-ghost" onClick={() => setMainTab('muted')}>
                    Tuning &amp; Reset
                  </button>
                </div>

                <div className="table-wrap" style={{ maxHeight: 260 }}>
                  <table className="data-table data-table-sticky">
                    <thead>
                      <tr>
                        <th>Host IP</th>
                        <th>State</th>
                        <th className="cell-right">Samples</th>
                        <th>Active Hours</th>
                        <th className="cell-right">Edges</th>
                        <th className="cell-right">Upload Mean</th>
                        <th>Known Countries</th>
                        <th>Known Processes</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(behaviorData?.profiles || []).length === 0 ? (
                        <tr>
                          <td colSpan={8}>
                            <div className="empty-state">No host behavioral profiles learned yet</div>
                          </td>
                        </tr>
                      ) : (
                        (behaviorData?.profiles || []).map((pr) => (
                          <tr
                            key={pr.host_ip}
                            style={{ cursor: 'pointer' }}
                            onClick={() => {
                              setQuery('');
                              setIpFilter(pr.host_ip);
                              setMainTab('alerts');
                            }}
                          >
                            <td className="mono">{pr.host_ip}</td>
                            <td>
                              <span className={`pill ${pr.baseline_ready ? 'pill-signal' : 'pill-amber'}`}>
                                {pr.baseline_ready ? 'Ready' : 'Learning'}
                              </span>
                            </td>
                            <td className="cell-right mono">{pr.samples}</td>
                            <td className="mono muted">{formatActiveHours(pr.active_hours_mask)}</td>
                            <td className="cell-right mono">{pr.edge_count}</td>
                            <td className="cell-right mono">
                              {pr.upload_count > 0 ? formatBytes(pr.upload_mean) : '—'}
                            </td>
                            <td className="mono muted">{pr.countries || '—'}</td>
                            <td className="mono muted">{pr.procs || '—'}</td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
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
                <div className="warden-traffic-search" style={{ flexWrap: 'wrap', gap: 6 }}>
                  <input
                    className="input mono"
                    style={{ minWidth: 260 }}
                    value={logQ}
                    onChange={(e) => setLogQ(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') loadLogs();
                    }}
                    placeholder="KQL: bytes>5MB and dir:outbound and not domain:*.microsoft.com"
                    aria-label="KQL telemetry hunt query"
                  />
                  <div className="seg-group">
                    <button
                      type="button"
                      className="seg-btn"
                      data-active={!logArchive}
                      onClick={() => setLogArchive(false)}
                    >
                      Live
                    </button>
                    <button
                      type="button"
                      className="seg-btn"
                      data-active={logArchive && logDays === 7}
                      onClick={() => {
                        setLogArchive(true);
                        setLogDays(7);
                      }}
                    >
                      Archive 7d
                    </button>
                    <button
                      type="button"
                      className="seg-btn"
                      data-active={logArchive && logDays === 30}
                      onClick={() => {
                        setLogArchive(true);
                        setLogDays(30);
                      }}
                    >
                      30d
                    </button>
                  </div>
                  <button type="button" className="btn" onClick={loadLogs} aria-label="Run KQL hunt">
                    <Search size={14} strokeWidth={1.5} aria-hidden="true" />
                  </button>
                </div>
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, padding: '0 14px 8px' }}>
                {[
                  'bytes>1MB and dir:outbound',
                  'ti:true',
                  'dga:true',
                  'not domain:*.microsoft.com and dir:outbound',
                ].map((preset) => (
                  <button
                    key={preset}
                    type="button"
                    className="chip mono"
                    style={{ fontSize: 11 }}
                    onClick={() => setLogQ(preset)}
                  >
                    {preset}
                  </button>
                ))}
              </div>
              {pivotResp && (
                <div
                  style={{
                    margin: '0 14px 10px',
                    padding: '10px 12px',
                    border: '1px solid rgba(255,255,255,0.1)',
                    borderRadius: 8,
                    background: 'rgba(255,255,255,0.025)',
                  }}
                >
                  <div className="panel-head-plain" style={{ marginBottom: 6 }}>
                    <span className="panel-title mono">
                      Pivot Hunt: {pivotResp.kind}:{pivotResp.value} ({pivotResp.hosts.length} host(s))
                    </span>
                    <button type="button" className="btn btn-sm btn-ghost" onClick={() => setPivotResp(null)}>
                      Close
                    </button>
                  </div>
                  {pivotResp.hosts.length === 0 ? (
                    <span className="muted" style={{ fontSize: 12 }}>No hosts matched this indicator.</span>
                  ) : (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                      {pivotResp.hosts.map((h) => (
                        <div key={h.host_ip} className="mono" style={{ fontSize: 12, display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                          <span>
                            <strong>{h.host_ip}</strong> · {h.protocols} · {h.hit_count} hits · {formatBytes(h.total_bytes)}
                          </span>
                          <span className="muted truncate" style={{ maxWidth: 340 }}>{h.sample_detail}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
              <div className="table-wrap panel-scroll-body">
                <table className="data-table data-table-sticky">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Source → Destination</th>
                      <th>Detail</th>
                      <th className="cell-right">Meta &amp; Pivot</th>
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
                          <span style={{ marginRight: 8 }}>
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
                          </span>
                          {row.ja4 && (
                            <button type="button" className="btn btn-sm btn-ghost" onClick={() => runPivot('ja4', row.ja4)}>
                              Pivot JA4
                            </button>
                          )}
                          {(row.query || row.sni || row.host) && (
                            <button
                              type="button"
                              className="btn btn-sm btn-ghost"
                              onClick={() => runPivot('domain', row.query || row.sni || row.host)}
                            >
                              Pivot Domain
                            </button>
                          )}
                          {row.dst_ip && (
                            <button type="button" className="btn btn-sm btn-ghost" onClick={() => runPivot('ip', row.dst_ip)}>
                              Pivot IP
                            </button>
                          )}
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
                  Score {Math.round(selected.score <= 1 ? selected.score * 100 : selected.score)}%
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
                  className="btn btn-sm btn-amber"
                  onClick={async () => {
                    try {
                      const res = await api.post<{ proposals: typeof alertProposals }>(
                        '/api/ai/alert-proposals',
                        {
                          sig_name: selected.sig_name,
                          src_ip: selected.src_ip,
                          dst_ip: selected.dst_ip,
                          dst_port: selected.dst_port,
                          description: selected.description,
                        },
                      );
                      setAlertProposals(res.proposals || []);
                      push(`Generated ${res.proposals?.length || 0} signed AI proposals`);
                    } catch (err) {
                      push(err instanceof Error ? err.message : 'Proposal generation failed', 'error');
                    }
                  }}
                >
                  AI Rule / Suppress / Hunt
                </button>
                {isAdmin && (
                  <button
                    type="button"
                    className="btn btn-sm btn-ember"
                    onClick={async () => {
                      try {
                        const res = await api.post<{ ok: boolean; summary: string }>(
                          '/api/aegis/playbook-chain',
                          {
                            target_ip: selected.src_ip,
                            reason: `${selected.sig_name} (${selected.severity})`,
                          },
                        );
                        push(`AEGIS Playbook Chain: ${res.summary}`);
                      } catch (err) {
                        push(err instanceof Error ? err.message : 'Playbook chain failed', 'error');
                      }
                    }}
                  >
                    Playbook Chain
                  </button>
                )}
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

            {alertProposals.length > 0 && (
              <div
                style={{
                  marginTop: 10,
                  paddingTop: 10,
                  borderTop: '1px solid rgba(255,255,255,0.08)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 6,
                }}
              >
                <div className="panel-head-plain">
                  <span className="field-label">Signed 1-Click AI Proposals (single-use verified)</span>
                  <button type="button" className="btn btn-sm btn-ghost" onClick={() => setAlertProposals([])}>
                    Dismiss
                  </button>
                </div>
                {alertProposals.map((p) => (
                  <div
                    key={p.proposal_id}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 10,
                      padding: '8px 10px',
                      borderRadius: 8,
                      border: '1px solid rgba(255,255,255,0.09)',
                      background: 'rgba(255,255,255,0.02)',
                    }}
                  >
                    <div style={{ minWidth: 0 }}>
                      <div style={{ fontSize: 12.5, fontWeight: 600 }}>{p.title}</div>
                      <div className="mono muted truncate" style={{ fontSize: 11 }} title={p.value}>
                        {p.value}
                      </div>
                    </div>
                    <button
                      type="button"
                      className="btn btn-sm btn-white"
                      disabled={!isAdmin && p.action_type !== 'telemetry_hunt'}
                      onClick={async () => {
                        try {
                          if (p.action_type === 'telemetry_hunt') {
                            setLogQ(p.value);
                            setMainTab('traffic');
                            setAlertProposals((prev) => prev.filter((x) => x.proposal_id !== p.proposal_id));
                            push(`Loaded KQL Hunt: ${p.value}`);
                            return;
                          }
                          const res = await api.post<{ ok: boolean; message: string }>('/api/ai/execute-action', {
                            action: p,
                          });
                          push(res.message || `Applied ${p.title}`);
                          setAlertProposals((prev) => prev.filter((x) => x.proposal_id !== p.proposal_id));
                          loadSide();
                        } catch (err) {
                          push(err instanceof Error ? err.message : 'Execution failed', 'error');
                        }
                      }}
                    >
                      Apply
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
