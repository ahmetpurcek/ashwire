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

  // Rules upload
  const [ruleFile, setRuleFile] = useState('custom.rules');
  const [ruleBody, setRuleBody] = useState('');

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
  }, [selected?.index]);

  useEffect(() => {
    if (mainTab === 'traffic') loadLogs();
  }, [mainTab, loadLogs]);

  const rawAlerts = alertsResp?.alerts || [];
  const alerts = hideFalse ? rawAlerts.filter((a) => a.status !== 3) : rawAlerts;

  const critN = rawAlerts.filter((a) => a.severity.toUpperCase() === 'CRITICAL').length;
  const highN = rawAlerts.filter((a) => a.severity.toUpperCase() === 'HIGH').length;
  const medN = rawAlerts.filter((a) => a.severity.toUpperCase() === 'MEDIUM').length;
  const lowN = rawAlerts.filter((a) => a.severity.toUpperCase() === 'LOW').length;

  async function updateAlert(idx: number, patch: { status?: number; note?: string }) {
    try {
      await api.patch(`/api/warden/alerts/${idx}`, patch);
      push('Alert updated');
      loadAlerts();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Update failed', 'error');
    }
  }

  async function deleteAlert(idx: number) {
    try {
      await api.del(`/api/warden/alerts/${idx}`);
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

  return (
    <div className="console-split">
      {/* LEFT RAIL: Filter Alerts + Engine Feeds + Risky Devices */}
      <aside className="console-rail">
        <div className="panel-head-plain">
          <div>
            <div className="panel-title">WARDEN</div>
            <div className="muted" style={{ fontSize: 11.5 }}>
              Intrusion Detection
            </div>
          </div>
          <span className="pill pill-amber">
            <span className="dot dot-ember" />
            Active
          </span>
        </div>

        {/* Collapsible Engine & Threat Feeds */}
        <div className="panel" style={{ padding: '7px 10px', gap: 8 }}>
          <button
            type="button"
            className="btn-ghost"
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              width: '100%',
              border: 0,
              padding: 0,
              fontSize: 12,
              fontWeight: 500,
            }}
            onClick={() => setFeedsOpen((v) => !v)}
          >
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
              {feedsOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
              Engine &amp; Threat Feeds
            </span>
            <span className="mono muted" style={{ fontSize: 11 }}>
              {(alertsResp?.stats.rules ?? 0) + (rulesInfo?.ext_rules_loaded ?? 0)} rules ·{' '}
              {formatNum(alertsResp?.stats.packets ?? 0)} pkts
            </span>
          </button>

          {feedsOpen && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 7, paddingTop: 6, borderTop: '1px solid var(--border-subtle)' }}>
              <div className="kv-row">
                <span className="kv-label">Malicious IPs / Domains</span>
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
                  <RefreshCw size={12} />
                  {rulesInfo?.ti_syncing ? 'Syncing...' : 'Sync Threat Feeds'}
                </button>
              )}
            </div>
          )}
        </div>

        {/* Filter Alerts */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 7 }}>
          <div className="panel-head-plain">
            <span className="field-label">Filter Alerts</span>
            {ipFilter ? (
              <button type="button" className="btn btn-sm btn-amber" onClick={() => setIpFilter('')}>
                IP: {ipFilter} ×
              </button>
            ) : (
              <span className="mono muted" style={{ fontSize: 11 }}>
                all
              </span>
            )}
          </div>

          <input
            className="input"
            placeholder="Search IP, alert name, or port..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />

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
              { id: '', label: 'Any Dir' },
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

          <div className="kv-row" style={{ paddingTop: 2 }}>
            <span style={{ fontSize: 12, color: 'var(--ink-secondary)' }}>Hide false alarms</span>
            <Switch.Root className="switch-root" checked={hideFalse} onCheckedChange={setHideFalse}>
              <Switch.Thumb className="switch-thumb" />
            </Switch.Root>
          </div>
          <div className="kv-row">
            <span style={{ fontSize: 12, color: 'var(--ink-secondary)' }}>Watched devices only</span>
            <Switch.Root className="switch-root" checked={scopeOnly} onCheckedChange={setScopeOnly}>
              <Switch.Thumb className="switch-thumb" />
            </Switch.Root>
          </div>
        </div>

        {/* Risky Devices / Incidents */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 7, paddingTop: 6, borderTop: '1px solid var(--border-subtle)' }}>
          <div className="panel-head-plain">
            <span className="field-label">Risky Devices</span>
            <span className="mono" style={{ fontSize: 11, color: 'var(--ember-bright)' }}>
              {risky?.hosts.length ?? 0} devices ·{' '}
              {(risky?.hosts || []).filter((h) => h.attack_score >= 15 || h.victim_score >= 15).length} risky
            </span>
          </div>

          <div className="panel-head-plain">
            <div className="seg-group">
              <button
                type="button"
                className="seg-btn"
                data-active={riskTab === 'devices'}
                onClick={() => setRiskTab('devices')}
              >
                Devices ({risky?.hosts.length ?? 0})
              </button>
              <button
                type="button"
                className="seg-btn"
                data-active={riskTab === 'incidents'}
                onClick={() => setRiskTab('incidents')}
              >
                Incidents ({risky?.incidents.length ?? 0})
              </button>
            </div>
            {isAdmin && (
              <button
                type="button"
                className="btn btn-sm"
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

          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            {riskTab === 'devices'
              ? (risky?.hosts || []).map((h) => {
                  const tags = decodeIdsFlags(h.flags);
                  const pct = Math.min(100, Math.max(h.attack_score, h.victim_score));
                  const barColor = pct >= 70 ? 'var(--ember)' : pct >= 35 ? 'var(--amber)' : '#4e8a6b';
                  const tierLabel =
                    pct >= 80 ? 'Critical' : pct >= 45 ? 'High Risk' : pct >= 15 ? 'Suspicious' : 'Normal';
                  return (
                    <button
                      key={h.ip}
                      type="button"
                      className="rail-row"
                      data-selected={ipFilter === h.ip}
                      style={{ flexDirection: 'column', alignItems: 'stretch', gap: 5, textAlign: 'left' }}
                      onClick={() => setIpFilter((cur) => (cur === h.ip ? '' : h.ip))}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                          <span className={`dot ${pct >= 70 ? 'dot-ember' : 'dot-amber'}`} />
                          <span className="mono" style={{ fontWeight: 600, fontSize: 12.5 }}>
                            {h.ip}
                          </span>
                        </span>
                        <span className={`pill ${pct >= 70 ? 'pill-critical' : pct >= 15 ? 'pill-amber' : ''}`}>
                          {tierLabel}
                        </span>
                      </div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <div className="risk-bar-track" style={{ flex: 1 }}>
                          <div className="risk-bar-fill" style={{ width: `${pct}%`, background: barColor }} />
                        </div>
                        <span className="mono muted" style={{ fontSize: 10.5, whiteSpace: 'nowrap' }}>
                          Atk {h.attack_score} · Tgt {h.victim_score}
                        </span>
                      </div>
                      {tags.length > 0 ? (
                        <div className="chip-group">
                          {tags.map((tg) => (
                            <span key={tg} className={`pill ${pct >= 70 ? 'pill-critical' : 'pill-amber'}`} style={{ fontSize: 10 }}>
                              {tg}
                            </span>
                          ))}
                        </div>
                      ) : (
                        <span className="mono muted" style={{ fontSize: 10.5 }}>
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
                    className="rail-row"
                    style={{ flexDirection: 'column', alignItems: 'stretch', gap: 4, textAlign: 'left' }}
                    onClick={() => setIpFilter(inc.attacker_ip)}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <span className="mono" style={{ fontSize: 11.5, color: 'var(--ember-bright)' }}>
                        {inc.attacker_ip} → {inc.victim_ip}
                      </span>
                      <span className={`pill ${severityClass(inc.worst_severity)}`}>{inc.worst_severity}</span>
                    </div>
                    <span className="secondary" style={{ fontSize: 11.5 }}>
                      {inc.last_sig} ({inc.alert_count} alerts)
                    </span>
                  </button>
                ))}
          </div>
        </div>
      </aside>

      {/* RIGHT WORKSPACE */}
      <section className="console-work">
        {/* Top 4 Severity KPIs */}
        <div className="grid-4">
          <div className="kpi-card" style={{ cursor: 'pointer' }} onClick={() => setSeverity(severity === 'CRITICAL' ? '' : 'CRITICAL')}>
            <span className="kpi-label">
              <span className="dot dot-ember" /> Critical
            </span>
            <span className="kpi-value" style={{ color: 'var(--ember-bright)' }}>
              {critN}
            </span>
            <span className="kpi-sub">Action needed now</span>
          </div>
          <div className="kpi-card" style={{ cursor: 'pointer' }} onClick={() => setSeverity(severity === 'HIGH' ? '' : 'HIGH')}>
            <span className="kpi-label">
              <span className="dot dot-amber" /> High
            </span>
            <span className="kpi-value" style={{ color: 'var(--amber)' }}>
              {highN}
            </span>
            <span className="kpi-sub">Review soon</span>
          </div>
          <div className="kpi-card" style={{ cursor: 'pointer' }} onClick={() => setSeverity(severity === 'MEDIUM' ? '' : 'MEDIUM')}>
            <span className="kpi-label">
              <span className="dot dot-amber" /> Medium
            </span>
            <span className="kpi-value">{medN}</span>
            <span className="kpi-sub">Keep an eye on</span>
          </div>
          <div className="kpi-card" style={{ cursor: 'pointer' }} onClick={() => setSeverity(severity === 'LOW' ? '' : 'LOW')}>
            <span className="kpi-label">
              <span className="dot dot-signal" /> Low
            </span>
            <span className="kpi-value">{lowN}</span>
            <span className="kpi-sub">Informational</span>
          </div>
        </div>

        {/* Main Tabbed Table */}
        <div className="panel panel-flush panel-grow">
          <div className="panel-head">
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <div className="seg-group">
                <button
                  type="button"
                  className="seg-btn"
                  data-active={mainTab === 'alerts'}
                  onClick={() => setMainTab('alerts')}
                >
                  Alerts
                </button>
                <button
                  type="button"
                  className="seg-btn"
                  data-active={mainTab === 'traffic'}
                  onClick={() => setMainTab('traffic')}
                >
                  Traffic Log
                </button>
                <button
                  type="button"
                  className="seg-btn"
                  data-active={mainTab === 'muted'}
                  onClick={() => setMainTab('muted')}
                >
                  Muted &amp; Rules
                </button>
              </div>
              <span className="pill pill-critical mono">{alerts.length}</span>
            </div>

            {isAdmin && mainTab === 'alerts' && (
              <button
                type="button"
                className="btn btn-sm"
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
                Clear All
              </button>
            )}
          </div>

          {mainTab === 'alerts' && (
            <div className="table-wrap panel-scroll-body">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Dir</th>
                    <th>Time</th>
                    <th>Threat Detected</th>
                    <th>Source -&gt; Target</th>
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
                        <div className="empty-state">No alerts match the active filter.</div>
                      </td>
                    </tr>
                  ) : (
                    alerts.map((a) => (
                      <tr
                        key={`${a.seq}-${a.index}`}
                        data-selected={selected?.index === a.index}
                        style={{ cursor: 'pointer' }}
                        onClick={() => setSelected(a)}
                      >
                        <td>
                          <span className={`pill ${severityClass(a.severity)}`}>{a.severity}</span>
                        </td>
                        <td>
                          <span className={`pill ${a.direction === 'OUTBOUND' ? 'pill-critical' : 'pill-amber'}`}>
                            {a.direction === 'LATERAL' ? 'Internal' : a.direction === 'OUTBOUND' ? 'Out' : a.direction}
                          </span>
                        </td>
                        <td className="mono muted" style={{ fontSize: 11.5, whiteSpace: 'nowrap' }}>
                          {a.timestamp}
                        </td>
                        <td style={{ fontWeight: 500 }}>
                          {a.sig_name}{' '}
                          {a.mitre_id && <span className="mono muted">[{a.mitre_id}]</span>}
                        </td>
                        <td className="mono" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
                          {a.src_ip}
                          {a.src_port > 0 ? `:${a.src_port}` : ''} → {a.dst_ip}
                          {a.dst_port > 0 ? `:${a.dst_port}` : ''}
                        </td>
                        <td
                          className="cell-right mono"
                          style={{
                            color: (a.score <= 1 ? a.score * 100 : a.score) >= 85 ? 'var(--ember-bright)' : 'var(--amber)',
                          }}
                        >
                          {Math.round(a.score <= 1 ? a.score * 100 : a.score)}%
                        </td>
                        <td className="cell-right mono muted">{a.confidence}%</td>
                        <td>
                          <span className="pill pill-amber">
                            {TRIAGE_STATUSES[a.status]?.label || 'New'}
                          </span>
                        </td>
                        <td onClick={(e) => e.stopPropagation()}>
                          {isAdmin && (
                            <button
                              type="button"
                              className="btn btn-ghost btn-sm"
                              style={{ padding: '0 4px' }}
                              onClick={() => deleteAlert(a.index)}
                              aria-label="Delete alert"
                            >
                              <X size={12} />
                            </button>
                          )}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          )}

          {mainTab === 'traffic' && (
            <div style={{ padding: 12, display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
                <div className="seg-group">
                  {(['flows', 'dns', 'tls', 'http', 'smb'] as const).map((k) => (
                    <button
                      key={k}
                      type="button"
                      className="seg-btn"
                      data-active={logKind === k}
                      onClick={() => setLogKind(k)}
                    >
                      {k.toUpperCase()} ({logData?.counts?.[k] ?? 0})
                    </button>
                  ))}
                </div>
                <div style={{ display: 'flex', gap: 6, width: 260 }}>
                  <input
                    className="input"
                    value={logQ}
                    onChange={(e) => setLogQ(e.target.value)}
                    placeholder="Filter IP, domain, SNI, JA3..."
                  />
                  <button type="button" className="btn" onClick={loadLogs}>
                    <Search size={13} />
                  </button>
                </div>
              </div>
              <div className="table-wrap" style={{ maxHeight: 420, overflowY: 'auto' }}>
                <table className="data-table">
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
                        <td className="mono muted" style={{ fontSize: 11.5 }}>
                          {formatUnixTime(row.last_seen || row.ts)}
                        </td>
                        <td className="mono" style={{ fontSize: 12 }}>
                          {row.src_ip}
                          {row.src_port ? `:${row.src_port}` : ''} → {row.dst_ip || ''}
                          {row.dst_port ? `:${row.dst_port}` : ''}
                        </td>
                        <td className="mono secondary">
                          {row.query || row.sni || (row.method ? `${row.method} ${row.host}${row.uri}` : row.detail || row.source)}
                        </td>
                        <td className="cell-right mono muted">
                          {row.bytes ? `${row.packets} pkts · ${formatBytes(row.bytes)}` : row.ja4 || row.qtype || row.service || ''}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {mainTab === 'muted' && (
            <div style={{ padding: 12, display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div className="grid-2">
                <div className="panel panel-flush">
                  <div className="panel-head">
                    <span className="panel-title">Muted False-Positive Rules ({suppressRules.length})</span>
                  </div>
                  <div className="table-wrap">
                    <table className="data-table">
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
                                <Trash2 size={12} />
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>

                <form
                  className="panel"
                  onSubmit={async (e) => {
                    e.preventDefault();
                    if (!ruleBody.trim()) return;
                    try {
                      await api.post('/api/warden/rules', { filename: ruleFile.trim(), content: ruleBody });
                      push('Suricata rules uploaded & reloaded');
                      setRuleBody('');
                      loadSide();
                    } catch (err) {
                      push(err instanceof Error ? err.message : 'Upload failed', 'error');
                    }
                  }}
                >
                  <span className="panel-title">Upload Custom Suricata Rules</span>
                  <input
                    className="input mono"
                    value={ruleFile}
                    onChange={(e) => setRuleFile(e.target.value)}
                    disabled={!isAdmin}
                  />
                  <textarea
                    className="textarea mono"
                    value={ruleBody}
                    onChange={(e) => setRuleBody(e.target.value)}
                    placeholder='alert tcp any any -> any 4444 (msg:"Custom C2"; sid:900001; rev:1;)'
                    disabled={!isAdmin}
                  />
                  <button type="submit" className="btn btn-white" disabled={!isAdmin || !ruleBody.trim()}>
                    <Upload size={13} />
                    Upload &amp; Reload Rules
                  </button>
                </form>
              </div>
            </div>
          )}
        </div>

        {/* Bottom Inline Alert Details Bar (exact match to warden.png) */}
        {mainTab === 'alerts' && selected && (
          <div className="panel" style={{ gap: 10 }}>
            <div className="panel-head-plain">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <span className="panel-title">Alert Details</span>
                <span style={{ fontWeight: 600 }}>{selected.sig_name}</span>
                <span className={`pill ${severityClass(selected.severity)}`}>{selected.severity}</span>
                <span className="pill pill-amber">
                  {selected.direction === 'LATERAL' ? 'Internal' : selected.direction}
                </span>
                {selected.mitre_id && <span className="pill pill-amber mono">{selected.mitre_id}</span>}
                <span className="pill pill-critical mono">
                  Risk {Math.round(selected.score <= 1 ? selected.score * 100 : selected.score)}%
                </span>
                <span className="pill mono">Conf {selected.confidence}%</span>
              </div>
              <span className="mono muted" style={{ fontSize: 12 }}>
                {selected.timestamp}
              </span>
            </div>

            <div className="grid-2" style={{ gap: 12 }}>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: 12.5 }}>
                <div>
                  <span className="muted" style={{ marginRight: 10 }}>
                    Connection
                  </span>
                  <span className="mono" style={{ color: 'var(--amber)' }}>
                    {selected.src_ip}
                    {selected.src_port > 0 ? `:${selected.src_port}` : ''} -&gt; {selected.dst_ip}
                    {selected.dst_port > 0 ? `:${selected.dst_port}` : ''}
                    {selected.mitre_tactic ? ` · ${selected.mitre_tactic}` : ''}
                  </span>
                </div>
                <div>
                  <span className="muted" style={{ marginRight: 10 }}>
                    Summary
                  </span>
                  <span>{selected.description}</span>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                  <span className="muted" style={{ marginRight: 4 }}>
                    Reason
                  </span>
                  {decodeEvidenceBits(selected.evidence_bits || 0).map((b) => (
                    <span key={b} className="pill pill-amber mono">
                      {b}
                    </span>
                  ))}
                  {!selected.evidence_bits && <span className="pill">SIGNATURE</span>}
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span className="muted">Evidence</span>
                  {selected.evidence_pcap ? (
                    <a
                      className="btn btn-sm btn-amber"
                      href={`/api/siphon/evidence/${encodeURIComponent(selected.evidence_pcap)}`}
                    >
                      <Download size={12} />
                      Download {selected.evidence_pcap}
                    </a>
                  ) : (
                    <span className="muted">No packet capture attached to this alert</span>
                  )}
                </div>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                  <span className="muted" style={{ fontSize: 12 }}>
                    Note
                  </span>
                  <input
                    className="input"
                    value={noteDraft}
                    onChange={(e) => setNoteDraft(e.target.value)}
                    placeholder="Add analyst investigation note..."
                  />
                  <button
                    type="button"
                    className="btn"
                    onClick={() => updateAlert(selected.index, { note: noteDraft })}
                  >
                    Save
                  </button>
                </div>
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => onNavigate('dossier', selected.src_ip)}
                  >
                    Device Profile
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

            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                flexWrap: 'wrap',
                gap: 8,
                paddingTop: 8,
                borderTop: '1px solid var(--border-subtle)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span className="muted" style={{ fontSize: 12 }}>
                  Status
                </span>
                <div className="seg-group">
                  {TRIAGE_STATUSES.map((st) => (
                    <button
                      key={st.id}
                      type="button"
                      className="seg-btn"
                      data-active={selected.status === st.id}
                      onClick={() => updateAlert(selected.index, { status: st.id })}
                    >
                      {st.label}
                    </button>
                  ))}
                </div>
              </div>

              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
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
                  View Packets
                </button>
                <button type="button" className="btn btn-sm" onClick={muteSelected}>
                  Mute Rule
                </button>
                {isAdmin && (
                  <button
                    type="button"
                    className="btn btn-sm btn-ember"
                    onClick={() => deleteAlert(selected.index)}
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
