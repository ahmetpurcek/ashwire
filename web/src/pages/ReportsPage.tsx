import { useCallback, useEffect, useState } from 'react';
import { Download, RefreshCw, X } from 'lucide-react';
import { api } from '../lib/api';
import { formatBps, formatUnixTime, severityClass } from '../lib/format';
import type { NavKey } from '../App';
import type { DossierCheck, DossierHostItem, DossierSummary } from '../lib/types';
import { useToast } from '../components/ToastContext';

interface TrendPoint {
  ts: number;
  grade: string;
  avg_score: number;
  crit_cves: number;
  active_alerts: number;
  host_count: number;
}

export function ReportsPage({
  initialTarget = '',
  onNavigate,
  onAskAi,
}: {
  initialTarget?: string;
  onNavigate: (page: NavKey, param?: string) => void;
  onAskAi: (prompt?: string) => void;
}) {
  const { push } = useToast();
  const [subTab, setSubTab] = useState<'devices' | 'timeline' | 'history' | 'checks' | 'export'>('devices');
  const [summary, setSummary] = useState<DossierSummary | null>(null);
  const [checks, setChecks] = useState<DossierCheck[]>([]);
  const [trend, setTrend] = useState<TrendPoint[]>([]);

  const [search, setSearch] = useState('');
  const [sortBy, setSortBy] = useState<'risk' | 'ip' | 'alerts' | 'ports'>('risk');
  const [selectedIp, setSelectedIp] = useState(initialTarget || '');

  const [tagDraft, setTagDraft] = useState('');
  const [noteDraft, setNoteDraft] = useState('');
  const [exporting, setExporting] = useState('');

  const loadAll = useCallback(() => {
    api
      .get<DossierSummary>('/api/dossier/summary')
      .then((s) => {
        setSummary(s);
        if (!selectedIp && s.hosts.length > 0) setSelectedIp(s.hosts[0].ip);
      })
      .catch(() => {});
    api
      .get<{ checks: DossierCheck[] }>('/api/dossier/checks')
      .then((r) => setChecks(r.checks || []))
      .catch(() => {});
    api
      .get<{ points: TrendPoint[] }>('/api/dossier/trend')
      .then((r) => setTrend(r.points || []))
      .catch(() => {});
  }, [selectedIp]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  useEffect(() => {
    if (initialTarget) setSelectedIp(initialTarget);
  }, [initialTarget]);

  const hosts = (summary?.hosts || [])
    .filter((h) => {
      const q = search.trim().toLowerCase();
      if (!q) return true;
      return (
        h.ip.includes(q) ||
        h.hostname.toLowerCase().includes(q) ||
        h.vendor.toLowerCase().includes(q) ||
        h.analyst_tag.toLowerCase().includes(q)
      );
    })
    .sort((a, b) => {
      if (sortBy === 'ip') return a.ip.localeCompare(b.ip);
      if (sortBy === 'alerts') return b.alert_total - a.alert_total;
      if (sortBy === 'ports') return b.open_ports - a.open_ports;
      return b.risk_total - a.risk_total;
    });

  const activeHost: DossierHostItem | null = hosts.find((h) => h.ip === selectedIp) || hosts[0] || null;

  useEffect(() => {
    if (activeHost) {
      setTagDraft(activeHost.analyst_tag || '');
      setNoteDraft(activeHost.analyst_note || '');
    }
  }, [activeHost?.ip]);

  async function saveNote() {
    if (!activeHost) return;
    const key = activeHost.mac || activeHost.ip;
    try {
      await api.put(`/api/dossier/notes/${encodeURIComponent(key)}`, {
        tag: tagDraft.trim(),
        note: noteDraft.trim(),
      });
      push('Saved device label & notes');
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Save failed', 'error');
    }
  }

  async function exportReport(format: string, hostIp?: string) {
    setExporting(`${format}-${hostIp || 'all'}`);
    try {
      await api.downloadPost(
        '/api/dossier/export',
        { format, ...(hostIp ? { host_ip: hostIp } : {}) },
        hostIp ? `ashwire-${hostIp}.${format}` : `ashwire-report.${format}`,
      );
      push(`Exported ${format.toUpperCase()} report`);
    } catch (err) {
      push(err instanceof Error ? err.message : 'Export failed', 'error');
    } finally {
      setExporting('');
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }}>
      {/* Subnav Ribbon (exact dossier.png!) */}
      <div className="subnav-bar">
        <div className="subnav-tabs">
          {[
            { id: 'devices', label: 'Devices' },
            { id: 'timeline', label: 'Timeline' },
            { id: 'history', label: 'History' },
            { id: 'checks', label: 'Security Checks' },
            { id: 'export', label: 'Export Report' },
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
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <span className="pill pill-critical mono">
            Grade: {summary?.posture_grade || '—'} · Avg Risk {summary?.risk_avg ?? 0}/100
          </span>
          <button type="button" className="btn btn-sm" onClick={loadAll}>
            <RefreshCw size={12} />
            Refresh
          </button>
        </div>
      </div>

      {subTab === 'devices' && (
        <div className="console-split">
          {/* LEFT RAIL: Network Devices sorted by Risk/IP/Alerts/Ports */}
          <aside className="console-rail">
            <div className="panel-head-plain">
              <span className="panel-title">Network Devices</span>
              <span className="mono muted" style={{ fontSize: 11.5 }}>
                {hosts.length} devices
              </span>
            </div>
            <input
              className="input"
              placeholder="Search IP, name, vendor, label..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            <div className="seg-group">
              {(
                [
                  { id: 'risk', label: 'Risk' },
                  { id: 'ip', label: 'IP' },
                  { id: 'alerts', label: 'Alerts' },
                  { id: 'ports', label: 'Ports' },
                ] as const
              ).map((s) => (
                <button
                  key={s.id}
                  type="button"
                  className="seg-btn"
                  data-active={sortBy === s.id}
                  onClick={() => setSortBy(s.id)}
                >
                  {s.label}
                </button>
              ))}
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
              {hosts.map((h) => {
                const badgeSub = h.is_arp_blocked
                  ? 'Blocked'
                  : h.vuln_total > 0
                    ? `${h.vuln_total} CVEs`
                    : h.alert_total > 0
                      ? `${h.alert_total} ${h.alert_total === 1 ? 'alert' : 'alerts'}`
                      : '';
                return (
                  <button
                    key={h.ip}
                    type="button"
                    className="rail-row"
                    data-selected={activeHost?.ip === h.ip}
                    style={{ textAlign: 'left', padding: '7px 9px' }}
                    onClick={() => setSelectedIp(h.ip)}
                  >
                    <div style={{ minWidth: 0 }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                        <span className={`dot ${h.risk_total >= 60 ? 'dot-ember' : h.risk_total >= 25 ? 'dot-amber' : ''}`} />
                        <span className="mono" style={{ fontSize: 12.5, fontWeight: 600 }}>
                          {h.is_gateway ? `Router · ${h.ip}` : h.is_local ? `This PC · ${h.ip}` : h.ip}
                        </span>
                      </div>
                      <div className="muted truncate" style={{ fontSize: 11, paddingLeft: 13 }}>
                        {h.hostname || h.vendor || '—'}
                      </div>
                    </div>
                    <div style={{ textAlign: 'right', flexShrink: 0 }}>
                      <span className={`pill mono ${h.risk_total >= 60 ? 'pill-critical' : h.risk_total >= 25 ? 'pill-amber' : ''}`}>
                        {h.risk_total}
                      </span>
                      {badgeSub && (
                        <div style={{ fontSize: 10.5, color: 'var(--ember-bright)', marginTop: 2 }}>{badgeSub}</div>
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
          </aside>

          {/* RIGHT WORKSPACE: Per-Host 360° Security Dossier (exact dossier.png!) */}
          <section className="console-work">
            {activeHost ? (
              <>
                <div className="panel" style={{ gap: 12 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12 }}>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 4, minWidth: 0, flex: 1 }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                        <span className="dot dot-ember" />
                        <span className="mono" style={{ fontSize: 18, fontWeight: 700 }}>
                          {activeHost.ip}
                        </span>
                        {activeHost.analyst_tag && (
                          <span className="pill pill-amber mono">{activeHost.analyst_tag}</span>
                        )}
                        {activeHost.is_arp_blocked && <span className="pill pill-critical">BLOCKED</span>}
                      </div>
                      <div className="secondary" style={{ fontSize: 12 }}>
                        {activeHost.device_type || 'Device'} · <span className="mono">{activeHost.mac || '—'}</span> ·{' '}
                        {activeHost.vendor || 'Unknown'} · {activeHost.hostname || '—'}
                      </div>
                      <div className="mono muted" style={{ fontSize: 11.5 }}>
                        {activeHost.os_guess ? `OS: ${activeHost.os_guess} · ` : ''}
                        First seen: {formatUnixTime(activeHost.discovered_at || 0)} · Last seen:{' '}
                        {formatUnixTime(activeHost.last_seen || 0)} · Down {formatBps(activeHost.bps_in || 0)} · Up{' '}
                        {formatBps(activeHost.bps_out || 0)}
                      </div>
                    </div>

                    <div
                      className="kpi-card"
                      style={{
                        minWidth: 115,
                        alignItems: 'center',
                        textAlign: 'center',
                        borderColor: activeHost.risk_total >= 60 ? 'var(--ember-border)' : 'var(--amber-border)',
                        backgroundColor: activeHost.risk_total >= 60 ? 'var(--ember-soft)' : 'var(--amber-soft)',
                      }}
                    >
                      <span
                        className="kpi-value"
                        style={{ color: activeHost.risk_total >= 60 ? 'var(--ember-bright)' : 'var(--amber)' }}
                      >
                        {activeHost.risk_total}
                      </span>
                      <span className="mono" style={{ fontSize: 11, fontWeight: 600, color: 'var(--ember-bright)' }}>
                        {activeHost.risk_label.toUpperCase()}
                      </span>
                      <span className="kpi-sub">Risk / 100</span>
                    </div>
                  </div>

                  {/* Quick Jump & Per-Host Export */}
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                      <button type="button" className="btn btn-sm" onClick={() => onNavigate('sonar', activeHost.ip)}>
                        Scan Ports
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => onNavigate('siphon', `ip == ${activeHost.ip}`)}
                      >
                        Packets
                      </button>
                      <button type="button" className="btn btn-sm" onClick={() => onNavigate('arbiter')}>
                        Block / Limit
                      </button>
                      <button type="button" className="btn btn-sm" onClick={() => onNavigate('aegis')}>
                        Auto-Defense
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() =>
                          onAskAi(
                            `Provide a concise risk triage and hardening checklist for host ${activeHost.ip} (${activeHost.hostname}, OS ${activeHost.os_guess || 'unknown'}, risk ${activeHost.risk_total}/100, ${activeHost.alert_total} alerts, ${activeHost.vuln_total} CVEs).`,
                          )
                        }
                      >
                        Ask AI
                      </button>
                    </div>

                    <div style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
                      <span className="muted" style={{ fontSize: 11.5 }}>
                        Export:
                      </span>
                      {(['html', 'md', 'json', 'pdf'] as const).map((fmt) => (
                        <button
                          key={fmt}
                          type="button"
                          className="btn btn-sm"
                          disabled={exporting === `${fmt}-${activeHost.ip}`}
                          onClick={() => exportReport(fmt, activeHost.ip)}
                        >
                          {fmt.toUpperCase()}
                        </button>
                      ))}
                    </div>
                  </div>

                  {/* 4-Layer Security Risk Breakdown (0-100) */}
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 8, paddingTop: 6, borderTop: '1px solid var(--border-subtle)' }}>
                    <div className="panel-head-plain">
                      <span className="panel-title">Security Risk Breakdown (0-100)</span>
                      <span className="muted" style={{ fontSize: 11.5 }}>
                        {activeHost.risk_reasons || `${activeHost.vuln_total} CVEs · ${activeHost.alert_total} alerts`}
                      </span>
                    </div>
                    <div className="grid-2" style={{ gap: 12 }}>
                      {[
                        { label: 'WARDEN · Threat Alerts', val: activeHost.risk_warden ?? 0, max: 40, color: '#f05258' },
                        { label: 'SONAR · Open Ports & Vulnerabilities', val: activeHost.risk_sonar ?? 0, max: 35, color: '#f26a2e' },
                        { label: 'ARBITER · Website Blocks & Limits', val: activeHost.risk_arbiter ?? 0, max: 15, color: '#fab024' },
                        { label: 'AEGIS · Auto-Defense Actions', val: activeHost.risk_aegis ?? 0, max: 10, color: '#e8b954' },
                      ].map((bar) => (
                        <div key={bar.label} style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                          <div className="kv-row" style={{ fontSize: 11.5 }}>
                            <span className="secondary">{bar.label}</span>
                            <span className="mono" style={{ color: bar.color }}>
                              {bar.val} / {bar.max}
                            </span>
                          </div>
                          <div className="risk-bar-track" style={{ height: 7 }}>
                            <div
                              className="risk-bar-fill"
                              style={{ width: `${Math.min(100, (bar.val / bar.max) * 100)}%`, background: bar.color }}
                            />
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* Inline Device Label & Notes */}
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6, paddingTop: 6, borderTop: '1px solid var(--border-subtle)' }}>
                    <div className="panel-head-plain">
                      <span className="panel-title">Device Label &amp; Notes</span>
                      <span className="muted" style={{ fontSize: 11 }}>
                        saved locally
                      </span>
                    </div>
                    <div style={{ display: 'flex', gap: 8 }}>
                      <input
                        className="input mono"
                        style={{ width: 170 }}
                        value={tagDraft}
                        onChange={(e) => setTagDraft(e.target.value)}
                        placeholder="TAG (e.g. ISOLATED IOT)"
                      />
                      <input
                        className="input"
                        value={noteDraft}
                        onChange={(e) => setNoteDraft(e.target.value)}
                        placeholder="Analyst note for this device..."
                      />
                      <button type="button" className="btn" onClick={saveNote}>
                        Save
                      </button>
                      <button
                        type="button"
                        className="btn btn-ghost"
                        title="Clear device label & notes"
                        onClick={async () => {
                          setTagDraft('');
                          setNoteDraft('');
                          const key = activeHost.mac || activeHost.ip;
                          try {
                            await api.put(`/api/dossier/notes/${encodeURIComponent(key)}`, { tag: '', note: '' });
                            push('Cleared device label & notes');
                            loadAll();
                          } catch (err) {
                            push(err instanceof Error ? err.message : 'Clear failed', 'error');
                          }
                        }}
                      >
                        <X size={13} />
                      </button>
                    </div>
                  </div>
                </div>

                {/* Open Ports & Known Vulnerabilities (SONAR) */}
                <div className="panel panel-grow" style={{ gap: 10 }}>
                  <div className="panel-head-plain">
                    <span className="panel-title">Open Ports &amp; Known Vulnerabilities (SONAR)</span>
                    <span className="mono muted" style={{ fontSize: 11.5 }}>
                      {activeHost.open_ports} open ports · {activeHost.vuln_total} CVEs
                      {activeHost.max_cvss ? ` (max ${activeHost.max_cvss.toFixed(1)})` : ''}
                    </span>
                  </div>

                  {(activeHost.ports || []).length > 0 && (
                    <div className="table-wrap">
                      <table className="data-table mono" style={{ fontSize: 12 }}>
                        <thead>
                          <tr>
                            <th>Port</th>
                            <th>Service</th>
                            <th>Software / Version</th>
                            <th>Details / Encryption</th>
                          </tr>
                        </thead>
                        <tbody>
                          {activeHost.ports!.map((p) => (
                            <tr key={p.port}>
                              <td style={{ color: 'var(--amber)' }}>{p.port}</td>
                              <td>{p.service}</td>
                              <td>
                                {p.product} {p.version}
                              </td>
                              <td className="secondary">{p.info || (p.is_ssl ? 'TLS encrypted' : '—')}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}

                  {(activeHost.cves || []).length > 0 && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                      <span className="mono" style={{ fontSize: 11.5, color: 'var(--ember-bright)' }}>
                        Matched Vulnerabilities
                      </span>
                      {activeHost.cves!.map((c, idx) => (
                        <div key={idx} style={{ display: 'flex', flexDirection: 'column', gap: 2, fontSize: 12 }}>
                          <div>
                            <span className="pill pill-critical mono" style={{ marginRight: 8 }}>
                              {c.cvss.toFixed(1)}
                            </span>
                            <span className="mono" style={{ fontWeight: 600 }}>
                              {c.cve_id} (Port {c.port})
                            </span>
                            {' · '}
                            <span className="secondary">{c.description}</span>
                          </div>
                          {c.recommendation && (
                            <div style={{ color: 'var(--amber)', paddingLeft: 42, fontSize: 11.5 }}>
                              Fix: {c.recommendation}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </>
            ) : (
              <div className="panel">
                <div className="empty-state">Select a device on the left to inspect its 360° security dossier.</div>
              </div>
            )}
          </section>
        </div>
      )}

      {subTab === 'timeline' && (
        <div className="page-scroll">
          <div className="panel panel-flush">
            <div className="panel-head">
              <span className="panel-title">Unified Incident Timeline ({summary?.timeline.length ?? 0})</span>
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Source</th>
                    <th>Host</th>
                    <th>Event</th>
                  </tr>
                </thead>
                <tbody>
                  {(summary?.timeline || []).map((t, i) => (
                    <tr key={i}>
                      <td className="mono muted" style={{ fontSize: 11.5 }}>
                        {t.time_str || formatUnixTime(t.ts)}
                      </td>
                      <td>
                        <span className="pill pill-amber">{t.source}</span>
                      </td>
                      <td className="mono">{t.host_ip || '—'}</td>
                      <td>
                        <div style={{ fontWeight: 500 }}>{t.title}</div>
                        <div className="muted" style={{ fontSize: 11.5 }}>
                          {t.detail}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {subTab === 'history' && (
        <div className="page-scroll">
          <div className="panel panel-flush">
            <div className="panel-head">
              <span className="panel-title">Historical Risk Posture Trend</span>
            </div>
            <div className="table-wrap">
              <table className="data-table mono">
                <thead>
                  <tr>
                    <th>Snapshot</th>
                    <th>Grade</th>
                    <th>Avg Score</th>
                    <th>Critical CVEs</th>
                    <th>Active Alerts</th>
                    <th>Hosts</th>
                  </tr>
                </thead>
                <tbody>
                  {trend.map((pt, i) => (
                    <tr key={i}>
                      <td className="muted">{formatUnixTime(pt.ts)}</td>
                      <td style={{ color: 'var(--amber)', fontWeight: 600 }}>{pt.grade}</td>
                      <td>{pt.avg_score.toFixed(1)}</td>
                      <td style={{ color: 'var(--ember-bright)' }}>{pt.crit_cves}</td>
                      <td>{pt.active_alerts}</td>
                      <td>{pt.host_count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {subTab === 'checks' && (
        <div className="page-scroll">
          <div className="panel panel-flush">
            <div className="panel-head">
              <span className="panel-title">CIS v8 / ISO 27001 / NIS2 / KVKK Security Checks ({checks.length})</span>
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>#</th>
                    <th>Control Domain</th>
                    <th>Frameworks</th>
                    <th>Status</th>
                    <th>Evidence &amp; Remediation</th>
                  </tr>
                </thead>
                <tbody>
                  {checks.map((c) => (
                    <tr key={c.index}>
                      <td className="mono muted">{c.index}</td>
                      <td style={{ fontWeight: 500 }}>{c.domain}</td>
                      <td className="mono muted" style={{ fontSize: 11.5 }}>
                        {c.cis_v8} · {c.iso_27001} · {c.nis2_kvkk}
                      </td>
                      <td>
                        <span className={`pill ${severityClass(c.status)}`}>{c.status}</span>
                      </td>
                      <td>
                        <div>{c.evidence}</div>
                        {c.remediation && (
                          <div style={{ color: 'var(--amber)', fontSize: 11.5 }}>{c.remediation}</div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {subTab === 'export' && (
        <div className="page-scroll" style={{ maxWidth: 860 }}>
          <div className="panel">
            <span className="panel-title">Export Full Network Security Report</span>
            <p className="secondary" style={{ fontSize: 12.5 }}>
              Generate an offline audit-ready report containing executive posture, host risk scores, WARDEN alerts, SONAR CVEs, compliance controls, and recommendations.
            </p>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              {(['pdf', 'html', 'md', 'json', 'csv', 'sarif'] as const).map((fmt) => (
                <button
                  key={fmt}
                  type="button"
                  className={`btn ${fmt === 'pdf' ? 'btn-white' : ''}`}
                  disabled={exporting === `${fmt}-all`}
                  onClick={() => exportReport(fmt)}
                >
                  <Download size={13} />
                  Export {fmt.toUpperCase()}
                </button>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
