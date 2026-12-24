import React, { useCallback, useEffect, useRef, useState } from 'react';
import * as Tabs from '@radix-ui/react-tabs';
import { BellOff, Download, RefreshCw, Search, ShieldAlert, Trash2, Upload } from 'lucide-react';
import { api } from '../lib/api';
import { ashWs } from '../lib/ws';
import { formatBytes, formatNum, formatUnixTime, severityClass } from '../lib/format';
import type {
  WardenAlert,
  WardenAlertsResponse,
  WardenRiskyResponse,
  WardenRulesInfo,
  WardenSuppressRule,
} from '../lib/types';
import { useToast } from '../components/ToastContext';

const TRIAGE_LABELS = ['New', 'Investigating', 'Resolved', 'False positive'];

export function WardenPage({ isAdmin }: { isAdmin: boolean }) {
  const { push } = useToast();
  const [tab, setTab] = useState('alerts');

  // Alerts state
  const [alertsData, setAlertsData] = useState<WardenAlertsResponse | null>(null);
  const [severity, setSeverity] = useState('');
  const [direction, setDirection] = useState('');
  const [query, setQuery] = useState('');
  const [scopeOnly, setScopeOnly] = useState(false);
  const [selectedAlert, setSelectedAlert] = useState<WardenAlert | null>(null);
  const [triageNote, setTriageNote] = useState('');
  const [triageStatus, setTriageStatus] = useState(0);
  const inspectorRef = useRef<HTMLDivElement | null>(null);

  // Risky devices
  const [risky, setRisky] = useState<WardenRiskyResponse | null>(null);

  // Zeek-style traffic logs
  const [logType, setLogType] = useState<'flows' | 'dns' | 'tls' | 'http' | 'smb'>('flows');
  const [logQ, setLogQ] = useState('');
  const [logResp, setLogResp] = useState<{
    counts: Record<string, number>;
    items: Array<Record<string, any>>;
  } | null>(null);

  // Intel, rules & suppression
  const [rulesInfo, setRulesInfo] = useState<WardenRulesInfo | null>(null);
  const [suppressRules, setSuppressRules] = useState<WardenSuppressRule[]>([]);
  const [ruleFilename, setRuleFilename] = useState('custom.rules');
  const [ruleContent, setRuleContent] = useState('');

  const loadAlerts = useCallback(() => {
    const params = new URLSearchParams();
    if (severity) params.set('severity', severity);
    if (direction) params.set('direction', direction);
    if (query.trim()) params.set('q', query.trim());
    if (scopeOnly) params.set('scope_only', '1');
    params.set('limit', '120');
    api.get<WardenAlertsResponse>(`/api/warden/alerts?${params.toString()}`).then(setAlertsData).catch(() => {});
  }, [severity, direction, query, scopeOnly]);

  const loadRisky = useCallback(() => {
    api.get<WardenRiskyResponse>('/api/warden/risky-devices').then(setRisky).catch(() => {});
  }, []);

  const loadLogs = useCallback(() => {
    const params = new URLSearchParams({ type: logType, limit: '100' });
    if (logQ.trim()) params.set('q', logQ.trim());
    api
      .get<{ counts: Record<string, number>; items: Array<Record<string, any>> }>(
        `/api/warden/traffic-log?${params.toString()}`,
      )
      .then(setLogResp)
      .catch(() => {});
  }, [logType, logQ]);

  const loadIntel = useCallback(() => {
    api.get<WardenRulesInfo>('/api/warden/rules').then(setRulesInfo).catch(() => {});
    api
      .get<{ rules: WardenSuppressRule[] }>('/api/warden/suppress')
      .then((r) => setSuppressRules(r.rules || []))
      .catch(() => {});
  }, []);

  useEffect(() => {
    loadAlerts();
    const unsub = ashWs.subscribe((ev) => {
      if (ev.type === 'alerts_updated') loadAlerts();
    });
    return unsub;
  }, [loadAlerts]);

  useEffect(() => {
    if (tab === 'risky') loadRisky();
    if (tab === 'logs') loadLogs();
    if (tab === 'intel') loadIntel();
  }, [tab, loadRisky, loadLogs, loadIntel]);

  async function saveTriage() {
    if (!selectedAlert) return;
    try {
      await api.patch(`/api/warden/alerts/${selectedAlert.index}`, {
        status: triageStatus,
        note: triageNote,
      });
      push('Alert triage updated');
      loadAlerts();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Update failed', 'error');
    }
  }

  async function muteAlert(a: WardenAlert) {
    try {
      await api.post('/api/warden/suppress', {
        sig_pattern: a.sig_name,
        host_ip: a.src_ip,
        reason: 'Muted from Warden alerts console',
      });
      push(`Muted "${a.sig_name}" for ${a.src_ip}`);
      loadAlerts();
      loadIntel();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Failed to mute', 'error');
    }
  }

  async function uploadSuricataRules(e: React.FormEvent) {
    e.preventDefault();
    if (!ruleContent.trim()) return;
    try {
      await api.post('/api/warden/rules', { filename: ruleFilename.trim(), content: ruleContent });
      push('Custom Suricata rules loaded');
      setRuleContent('');
      loadIntel();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Rules upload failed', 'error');
    }
  }

  return (
    <>
      <div className="page-header">
        <div className="page-header-copy">
          <h1>Warden IDS</h1>
          <p className="page-subtitle">
            Real-time intrusion alerts, correlated host incidents, Zeek-style metadata logs, and threat intelligence feeds.
          </p>
        </div>
        <div className="page-actions">
          <span className="badge mono">
            {formatNum(alertsData?.stats.alerts ?? 0)} total alerts · {formatNum(alertsData?.stats.suppressed ?? 0)} muted
          </span>
          <button
            type="button"
            className="btn"
            onClick={() => {
              loadAlerts();
              if (tab === 'risky') loadRisky();
              if (tab === 'logs') loadLogs();
              if (tab === 'intel') loadIntel();
            }}
          >
            <RefreshCw size={14} strokeWidth={1.5} />
            Refresh
          </button>
        </div>
      </div>

      <Tabs.Root value={tab} onValueChange={setTab}>
        <Tabs.List className="tabs-list">
          <Tabs.Trigger className="tabs-trigger" value="alerts">
            Alerts
            <span className="nav-badge">{alertsData?.total ?? 0}</span>
          </Tabs.Trigger>
          <Tabs.Trigger className="tabs-trigger" value="risky">
            Risky devices &amp; incidents
          </Tabs.Trigger>
          <Tabs.Trigger className="tabs-trigger" value="logs">
            Traffic logs
          </Tabs.Trigger>
          <Tabs.Trigger className="tabs-trigger" value="intel">
            Threat intel &amp; rules
          </Tabs.Trigger>
        </Tabs.List>

        <Tabs.Content value="alerts" style={{ marginTop: 16, display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div className="card">
            <div className="form-row">
              <div className="field" style={{ flex: '1 1 220px' }}>
                <label className="field-label" htmlFor="w-search">
                  Search signature, IP, or MITRE ID
                </label>
                <div style={{ position: 'relative' }}>
                  <input
                    id="w-search"
                    className="input"
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    placeholder="e.g. T1046, 192.168., SSH, DNS..."
                  />
                </div>
              </div>
              <div className="field" style={{ width: 150 }}>
                <label className="field-label" htmlFor="w-sev">
                  Severity
                </label>
                <select id="w-sev" className="select" value={severity} onChange={(e) => setSeverity(e.target.value)}>
                  <option value="">All severities</option>
                  <option value="CRITICAL">Critical</option>
                  <option value="HIGH">High</option>
                  <option value="MEDIUM">Medium</option>
                  <option value="LOW">Low</option>
                </select>
              </div>
              <div className="field" style={{ width: 150 }}>
                <label className="field-label" htmlFor="w-dir">
                  Direction
                </label>
                <select id="w-dir" className="select" value={direction} onChange={(e) => setDirection(e.target.value)}>
                  <option value="">All directions</option>
                  <option value="INBOUND">Inbound</option>
                  <option value="OUTBOUND">Outbound</option>
                  <option value="LATERAL">Lateral</option>
                </select>
              </div>
              <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, height: 34, fontSize: 13 }}>
                <input type="checkbox" checked={scopeOnly} onChange={(e) => setScopeOnly(e.target.checked)} />
                Watchlist only
              </label>
            </div>
          </div>

          <div className="grid-split">
            <div className="card card-flush">
              <div className="table-wrap" style={{ maxHeight: 540, overflowY: 'auto' }}>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Severity</th>
                      <th>Signature &amp; MITRE</th>
                      <th>Source → Destination</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(alertsData?.alerts || []).length === 0 ? (
                      <tr>
                        <td colSpan={5}>
                          <div className="empty-state">
                            <span className="empty-state-title">No alerts found</span>
                            <span>Traffic currently looks clean for the active filter.</span>
                          </div>
                        </td>
                      </tr>
                    ) : (
                      (alertsData?.alerts || []).map((a) => (
                        <tr
                          key={`${a.seq}-${a.index}`}
                          data-selected={selectedAlert?.index === a.index}
                          style={{ cursor: 'pointer' }}
                          onClick={() => {
                            setSelectedAlert(a);
                            setTriageStatus(a.status);
                            setTriageNote(a.note || '');
                            if (window.innerWidth < 1120) {
                              window.setTimeout(
                                () => inspectorRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' }),
                                40,
                              );
                            }
                          }}
                        >
                          <td className="mono muted" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
                            {a.timestamp}
                          </td>
                          <td>
                            <span className={`badge ${severityClass(a.severity)}`}>{a.severity}</span>
                          </td>
                          <td>
                            <div style={{ fontWeight: 500 }}>{a.sig_name}</div>
                            <div className="muted" style={{ fontSize: 11.5 }}>
                              {a.mitre_id ? `${a.mitre_id} · ${a.mitre_tactic}` : a.direction}
                              {a.process_name ? ` · proc ${a.process_name}` : ''}
                            </div>
                          </td>
                          <td className="mono" style={{ fontSize: 12 }}>
                            {a.src_ip}
                            {a.src_port ? `:${a.src_port}` : ''} → {a.dst_ip}
                            {a.dst_port ? `:${a.dst_port}` : ''}
                          </td>
                          <td>
                            <span className="badge">{TRIAGE_LABELS[a.status] || 'New'}</span>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Alert Triage Inspector */}
            <div className="card" ref={inspectorRef}>
              {selectedAlert ? (
                <>
                  <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: 10 }}>
                    <div>
                      <span className={`badge ${severityClass(selectedAlert.severity)}`}>{selectedAlert.severity}</span>
                      <h2 style={{ marginTop: 8 }}>{selectedAlert.sig_name}</h2>
                    </div>
                    <span className="mono muted" style={{ fontSize: 12 }}>
                      Score {selectedAlert.score.toFixed(0)} · {selectedAlert.confidence}% conf
                    </span>
                  </div>

                  <p className="secondary" style={{ fontSize: 13, lineHeight: 1.5 }}>
                    {selectedAlert.description || 'Triggered by Warden network signature or behavioral analyzer.'}
                  </p>

                  <div className="card" style={{ padding: 12, backgroundColor: 'var(--bg-surface-2)', gap: 6 }}>
                    <div className="kv-row">
                      <span className="kv-label">Source</span>
                      <span className="kv-val mono">
                        {selectedAlert.src_ip}
                        {selectedAlert.src_port > 0 ? `:${selectedAlert.src_port}` : ''}
                      </span>
                    </div>
                    <div className="kv-row">
                      <span className="kv-label">Destination</span>
                      <span className="kv-val mono">
                        {selectedAlert.dst_ip}
                        {selectedAlert.dst_port > 0 ? `:${selectedAlert.dst_port}` : ''}
                      </span>
                    </div>
                    <div className="kv-row">
                      <span className="kv-label">Direction / Sensor</span>
                      <span className="kv-val">
                        {selectedAlert.direction} · {selectedAlert.sensor_id || 'local'}
                      </span>
                    </div>
                    {selectedAlert.mitre_id && (
                      <div className="kv-row">
                        <span className="kv-label">MITRE ATT&amp;CK</span>
                        <span className="kv-val mono">
                          {selectedAlert.mitre_id} ({selectedAlert.mitre_tactic})
                        </span>
                      </div>
                    )}
                    {selectedAlert.process_name && (
                      <div className="kv-row">
                        <span className="kv-label">Endpoint process</span>
                        <span className="kv-val mono">
                          {selectedAlert.process_name} (PID {selectedAlert.process_pid})
                          {selectedAlert.username ? ` · ${selectedAlert.username}` : ''}
                        </span>
                      </div>
                    )}
                  </div>

                  <div className="field">
                    <label className="field-label" htmlFor="triage-st">
                      Triage status
                    </label>
                    <select
                      id="triage-st"
                      className="select"
                      value={triageStatus}
                      onChange={(e) => setTriageStatus(Number(e.target.value))}
                    >
                      {TRIAGE_LABELS.map((lbl, idx) => (
                        <option key={lbl} value={idx}>
                          {lbl}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div className="field">
                    <label className="field-label" htmlFor="triage-note">
                      Analyst note
                    </label>
                    <textarea
                      id="triage-note"
                      className="textarea"
                      value={triageNote}
                      onChange={(e) => setTriageNote(e.target.value)}
                      placeholder="Record context, verification, or remediation taken..."
                    />
                  </div>

                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                    <button type="button" className="btn btn-primary" onClick={saveTriage}>
                      Save triage
                    </button>
                    <button type="button" className="btn" onClick={() => muteAlert(selectedAlert)}>
                      <BellOff size={14} strokeWidth={1.5} />
                      Mute false positive
                    </button>
                    {selectedAlert.evidence_pcap && (
                      <a
                        className="btn"
                        href={`/api/siphon/evidence/${encodeURIComponent(selectedAlert.evidence_pcap)}`}
                      >
                        <Download size={14} strokeWidth={1.5} />
                        Evidence PCAP
                      </a>
                    )}
                  </div>
                </>
              ) : (
                <div className="empty-state">
                  <ShieldAlert size={20} strokeWidth={1.5} />
                  <span className="empty-state-title">Select an alert to inspect</span>
                  <span>View MITRE mapping, endpoint process context, evidence PCAP, and record triage notes.</span>
                </div>
              )}
            </div>
          </div>
        </Tabs.Content>

        <Tabs.Content value="risky" style={{ marginTop: 16, display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div className="grid-2">
            <div className="card card-flush">
              <div className="card-head">
                <h2>Correlated incidents</h2>
                <span className="badge mono">{risky?.incidents.length ?? 0}</span>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Attacker → Victim</th>
                      <th>Severity</th>
                      <th>Alerts</th>
                      <th>Latest signature</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(risky?.incidents || []).length === 0 ? (
                      <tr>
                        <td colSpan={4}>
                          <div className="empty-state">
                            <span className="empty-state-title">No correlated multi-stage incidents</span>
                          </div>
                        </td>
                      </tr>
                    ) : (
                      (risky?.incidents || []).map((inc, i) => (
                        <tr key={i}>
                          <td className="mono" style={{ fontSize: 12 }}>
                            {inc.attacker_ip} → {inc.victim_ip}
                          </td>
                          <td>
                            <span className={`badge ${severityClass(inc.worst_severity)}`}>{inc.worst_severity}</span>
                          </td>
                          <td className="mono">{inc.alert_count}</td>
                          <td>
                            <div>{inc.last_sig}</div>
                            <div className="muted" style={{ fontSize: 11.5 }}>
                              Max score {inc.max_score.toFixed(0)} · {formatUnixTime(inc.last_seen)}
                            </div>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="card card-flush">
              <div className="card-head">
                <h2>Host threat scores</h2>
                <span className="badge mono">{risky?.hosts.length ?? 0}</span>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Host</th>
                      <th>Attack</th>
                      <th>Victim</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(risky?.hosts || []).length === 0 ? (
                      <tr>
                        <td colSpan={4}>
                          <div className="empty-state">
                            <span className="empty-state-title">No elevated host threat scores</span>
                          </div>
                        </td>
                      </tr>
                    ) : (
                      (risky?.hosts || []).map((h) => (
                        <tr key={h.ip}>
                          <td>
                            <div className="mono" style={{ fontSize: 12.5 }}>
                              {h.ip}
                            </div>
                            <div className="muted" style={{ fontSize: 11.5 }}>
                              {h.hostname || '—'}
                            </div>
                          </td>
                          <td className="mono">{h.attack_score}</td>
                          <td className="mono">{h.victim_score}</td>
                          <td>
                            <span className="badge">{h.status || 'Observed'}</span>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </Tabs.Content>

        <Tabs.Content value="logs" style={{ marginTop: 16, display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div className="card">
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}>
              <div className="tabs-list">
                {(['flows', 'dns', 'tls', 'http', 'smb'] as const).map((k) => (
                  <button
                    key={k}
                    type="button"
                    className="tabs-trigger"
                    data-state={logType === k ? 'active' : 'inactive'}
                    onClick={() => setLogType(k)}
                  >
                    {k.toUpperCase()}
                    <span className="nav-badge">{logResp?.counts?.[k] ?? 0}</span>
                  </button>
                ))}
              </div>
              <div style={{ display: 'flex', gap: 8, width: 280 }}>
                <input
                  className="input"
                  value={logQ}
                  onChange={(e) => setLogQ(e.target.value)}
                  placeholder="Search IP, domain, SNI, JA3..."
                />
                <button type="button" className="btn" onClick={loadLogs} aria-label="Search logs">
                  <Search size={14} strokeWidth={1.5} />
                </button>
              </div>
            </div>
          </div>

          <div className="card card-flush">
            <div className="table-wrap" style={{ maxHeight: 520, overflowY: 'auto' }}>
              <table className="data-table">
                <thead>
                  {logType === 'flows' && (
                    <tr>
                      <th>Time</th>
                      <th>Source → Destination</th>
                      <th>Direction</th>
                      <th>Packets / Bytes</th>
                      <th>Source / Process</th>
                    </tr>
                  )}
                  {logType === 'dns' && (
                    <tr>
                      <th>Time</th>
                      <th>Client</th>
                      <th>Query</th>
                      <th>Type / Code</th>
                      <th>Flags</th>
                    </tr>
                  )}
                  {logType === 'tls' && (
                    <tr>
                      <th>Time</th>
                      <th>Client → Server</th>
                      <th>SNI</th>
                      <th>JA3 / JA4</th>
                    </tr>
                  )}
                  {logType === 'http' && (
                    <tr>
                      <th>Time</th>
                      <th>Client</th>
                      <th>Request</th>
                      <th>Status</th>
                    </tr>
                  )}
                  {logType === 'smb' && (
                    <tr>
                      <th>Time</th>
                      <th>Source → Target</th>
                      <th>Service</th>
                      <th>Detail</th>
                    </tr>
                  )}
                </thead>
                <tbody>
                  {(logResp?.items || []).length === 0 ? (
                    <tr>
                      <td colSpan={5}>
                        <div className="empty-state">
                          <span className="empty-state-title">No {logType.toUpperCase()} telemetry entries yet</span>
                        </div>
                      </td>
                    </tr>
                  ) : (
                    (logResp?.items || []).map((row, idx) => {
                      if (logType === 'flows') {
                        return (
                          <tr key={idx}>
                            <td className="mono muted" style={{ fontSize: 12 }}>
                              {formatUnixTime(row.last_seen)}
                            </td>
                            <td className="mono" style={{ fontSize: 12 }}>
                              {row.src_ip}:{row.src_port} → {row.dst_ip}:{row.dst_port}
                            </td>
                            <td>
                              <span className="badge">{row.direction}</span>
                            </td>
                            <td className="mono" style={{ fontSize: 12 }}>
                              {row.packets} pkts · {formatBytes(row.bytes)}
                            </td>
                            <td className="secondary">
                              {row.source} {row.process_name ? `· ${row.process_name}` : ''}
                              {row.ti_hit && (
                                <span className="badge badge-critical" style={{ marginLeft: 6 }}>
                                  TI hit
                                </span>
                              )}
                            </td>
                          </tr>
                        );
                      }
                      if (logType === 'dns') {
                        return (
                          <tr key={idx}>
                            <td className="mono muted" style={{ fontSize: 12 }}>
                              {formatUnixTime(row.ts)}
                            </td>
                            <td className="mono" style={{ fontSize: 12 }}>
                              {row.src_ip}
                            </td>
                            <td className="mono">{row.query}</td>
                            <td className="mono muted">
                              {row.qtype} / {row.rcode}
                            </td>
                            <td>
                              {row.ti_hit && <span className="badge badge-critical">TI hit</span>}
                              {row.dga_suspect && (
                                <span className="badge badge-high" style={{ marginLeft: 4 }}>
                                  DGA
                                </span>
                              )}
                            </td>
                          </tr>
                        );
                      }
                      if (logType === 'tls') {
                        return (
                          <tr key={idx}>
                            <td className="mono muted" style={{ fontSize: 12 }}>
                              {formatUnixTime(row.ts)}
                            </td>
                            <td className="mono" style={{ fontSize: 12 }}>
                              {row.src_ip} → {row.dst_ip}:{row.dst_port}
                            </td>
                            <td className="mono">{row.sni || '—'}</td>
                            <td className="mono muted" style={{ fontSize: 11.5 }}>
                              {row.ja4 || row.ja3 || '—'}
                            </td>
                          </tr>
                        );
                      }
                      if (logType === 'http') {
                        return (
                          <tr key={idx}>
                            <td className="mono muted" style={{ fontSize: 12 }}>
                              {formatUnixTime(row.ts)}
                            </td>
                            <td className="mono" style={{ fontSize: 12 }}>
                              {row.src_ip}
                            </td>
                            <td className="mono" style={{ fontSize: 12 }}>
                              {row.method} {row.host}
                              {row.uri}
                            </td>
                            <td className="mono">{row.status_code || '—'}</td>
                          </tr>
                        );
                      }
                      return (
                        <tr key={idx}>
                          <td className="mono muted" style={{ fontSize: 12 }}>
                            {formatUnixTime(row.ts)}
                          </td>
                          <td className="mono" style={{ fontSize: 12 }}>
                            {row.src_ip} → {row.dst_ip}:{row.dst_port}
                          </td>
                          <td>
                            <span className="badge">{row.service}</span>
                          </td>
                          <td className="secondary">{row.detail}</td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </Tabs.Content>

        <Tabs.Content value="intel" style={{ marginTop: 16, display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div className="grid-2">
            <div className="card">
              <div className="card-head-plain">
                <h2>Threat intelligence feeds</h2>
                {isAdmin && (
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={rulesInfo?.ti_syncing}
                    onClick={() => {
                      api
                        .post('/api/warden/intel/sync')
                        .then(() => {
                          push('Threat intelligence sync started');
                          loadIntel();
                        })
                        .catch((err) => push(err.message, 'error'));
                    }}
                  >
                    <RefreshCw size={13} strokeWidth={1.5} />
                    {rulesInfo?.ti_syncing ? 'Syncing...' : 'Sync feeds'}
                  </button>
                )}
              </div>
              <p className="muted" style={{ fontSize: 12.5 }}>
                Checks observed traffic against malicious IPs, C2 domains, and JA3 fingerprints.
              </p>
              <div className="grid-3" style={{ gap: 10 }}>
                <div className="stat-card">
                  <span className="stat-label">Malicious IPs</span>
                  <span className="stat-value">{formatNum(rulesInfo?.ti_ips ?? 0)}</span>
                </div>
                <div className="stat-card">
                  <span className="stat-label">C2 Domains</span>
                  <span className="stat-value">{formatNum(rulesInfo?.ti_domains ?? 0)}</span>
                </div>
                <div className="stat-card">
                  <span className="stat-label">Suricata Rules</span>
                  <span className="stat-value">{formatNum(rulesInfo?.ext_rules_loaded ?? 0)}</span>
                </div>
              </div>
              <div className="kv-row">
                <span className="kv-label">Feed status</span>
                <span className="kv-val secondary">{rulesInfo?.ti_status || 'Ready'}</span>
              </div>
            </div>

            <form className="card" onSubmit={uploadSuricataRules}>
              <h2>Upload custom Suricata rules</h2>
              <p className="muted" style={{ fontSize: 12.5 }}>
                Paste standard <code className="mono">.rules</code> signatures to reload Warden immediately.
              </p>
              <div className="field">
                <label className="field-label" htmlFor="sr-file">
                  Filename
                </label>
                <input
                  id="sr-file"
                  className="input mono"
                  value={ruleFilename}
                  onChange={(e) => setRuleFilename(e.target.value)}
                  disabled={!isAdmin}
                />
              </div>
              <div className="field">
                <label className="field-label" htmlFor="sr-body">
                  Rule content
                </label>
                <textarea
                  id="sr-body"
                  className="textarea mono"
                  value={ruleContent}
                  onChange={(e) => setRuleContent(e.target.value)}
                  placeholder='alert tcp any any -> any 4444 (msg:"Custom C2 Port"; sid:900001; rev:1;)'
                  disabled={!isAdmin}
                />
              </div>
              <div>
                <button type="submit" className="btn btn-primary" disabled={!isAdmin || !ruleContent.trim()}>
                  <Upload size={14} strokeWidth={1.5} />
                  Upload &amp; reload rules
                </button>
              </div>
            </form>
          </div>

          <div className="card card-flush">
            <div className="card-head">
              <h2>False-positive suppression rules</h2>
              <span className="badge mono">{suppressRules.length}</span>
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Signature pattern</th>
                    <th>Host IP</th>
                    <th>Reason</th>
                    <th className="cell-right">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {suppressRules.length === 0 ? (
                    <tr>
                      <td colSpan={4}>
                        <div className="empty-state">
                          <span className="empty-state-title">No suppression rules configured</span>
                        </div>
                      </td>
                    </tr>
                  ) : (
                    suppressRules.map((r) => (
                      <tr key={r.id}>
                        <td className="mono">{r.sig_pattern}</td>
                        <td className="mono">{r.host_ip || '*'}</td>
                        <td className="secondary">{r.reason || '—'}</td>
                        <td className="cell-right">
                          <button
                            type="button"
                            className="btn btn-sm btn-danger-ghost"
                            onClick={() => {
                              api
                                .del(`/api/warden/suppress/${r.id}`)
                                .then(() => {
                                  push('Suppression removed');
                                  loadIntel();
                                })
                                .catch((err) => push(err.message, 'error'));
                            }}
                          >
                            <Trash2 size={13} strokeWidth={1.5} />
                            Remove
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </Tabs.Content>
      </Tabs.Root>
    </>
  );
}
