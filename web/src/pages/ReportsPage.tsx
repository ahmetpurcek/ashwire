import { replaceParam } from '../lib/route';
import { useCallback, useEffect, useState } from 'react';
import { Download, RefreshCw, X } from 'lucide-react';
import { LongList } from '../components/LongList';
import { api } from '../lib/api';
import { formatBps, formatUnixTime, severityClass } from '../lib/format';
import type { NavKey } from '../App';
import type { DossierCheck, DossierHostItem, DossierSummary } from '../lib/types';
import { RISK_HIGH, RISK_MEDIUM } from '../lib/risk';
import { useToast } from '../components/ToastContext';

interface TrendPoint {
  ts: number;
  grade: string;
  avg_score: number;
  crit_cves: number;
  active_alerts: number;
  host_count: number;
}

function gradePill(grade?: string): string {
  if (!grade || grade === 'N/A') return 'pill-steel';
  if (grade === 'A' || grade === 'B') return 'pill-signal';
  return grade === 'C' ? 'pill-high' : 'pill-critical';
}

export function ReportsPage({
  isAdmin,
  initialTarget = '',
  onNavigate,
  onAskAi,
}: {
  isAdmin: boolean;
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
        if (s.hosts.length > 0) setSelectedIp((ip) => ip || s.hosts[0].ip);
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
  }, []);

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

  const scoreSeverity = !activeHost || activeHost.measured === false
    ? 'none'
    : activeHost.risk_total >= RISK_HIGH
      ? 'high'
      : activeHost.risk_total >= RISK_MEDIUM
        ? 'medium'
        : 'low';

  return (
    <div className="dossier-shell">
      {/* Subnav Ribbon */}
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
        <div className="dossier-subnav-tools">
          <span
            className={`pill mono ${gradePill(summary?.posture_grade)}`}
            title={summary?.posture_basis}
          >
            {summary?.posture_grade === 'N/A' ? 'No grade yet' : `Grade: ${summary?.posture_grade || '—'}`} · Avg Risk{' '}
            {summary?.risk_avg ?? 0}/100
          </span>
          <button type="button" className="btn btn-sm" onClick={loadAll}>
            <RefreshCw size={12} />
            Refresh
          </button>
        </div>
      </div>

      {summary?.posture_basis && (
        <div className="muted dossier-meta-sm dossier-basis">
          {summary.posture_grade === 'N/A' ? 'No grade is given yet. ' : ''}
          {summary.posture_basis}
        </div>
      )}

      {subTab === 'devices' && (
        <div className="console-split">
          {/* LEFT RAIL: Network Devices sorted by Risk/IP/Alerts/Ports */}
          <aside className="console-rail">
            <div className="panel-head-plain">
              <span className="panel-title">Network Devices</span>
              <span className="mono muted dossier-meta-sm">{hosts.length} devices</span>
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

            <div className="dossier-host-list">
              <LongList items={hosts}>
{(h) => {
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
                    className="rail-row dossier-host-row"
                    data-selected={activeHost?.ip === h.ip}
                    onClick={() => {
                      setSelectedIp(h.ip);
                      replaceParam('dossier', h.ip);
                    }}
                  >
                    <div className="dossier-host-left">
                      <div className="dossier-host-title">
                        <span className={`dot ${h.risk_total >= RISK_HIGH ? 'dot-ember' : h.risk_total >= RISK_MEDIUM ? 'dot-amber' : ''}`} />
                        <span className="mono dossier-host-ip">
                          {h.is_gateway ? `Router · ${h.ip}` : h.is_local ? `This PC · ${h.ip}` : h.ip}
                        </span>
                      </div>
                      <div className="muted truncate dossier-host-sub">
                        {h.hostname || h.vendor || '—'}
                      </div>
                    </div>
                    <div className="dossier-host-right">
                      <span className={`pill mono ${h.risk_total >= RISK_HIGH ? 'pill-critical' : h.risk_total >= RISK_MEDIUM ? 'pill-amber' : ''}`}>
                        {h.measured === false ? '—' : h.risk_total}
                      </span>
                      {badgeSub && <div className="dossier-host-badge-sub">{badgeSub}</div>}
                    </div>
                  </button>
                );
              }}
</LongList>
            </div>
          </aside>

          {/* RIGHT WORKSPACE: Per-Host 360° Security Dossier */}
          <section className="console-work">
            {activeHost ? (
              <>
                <div className="panel">
                  <div className="dossier-hero-top">
                    <div className="dossier-hero-info">
                      <div className="dossier-hero-ip-row">
                        <span
                          className={`dot ${activeHost.risk_total >= RISK_HIGH ? 'dot-ember' : activeHost.risk_total >= RISK_MEDIUM ? 'dot-amber' : activeHost.measured === false ? '' : 'dot-signal'}`}
                        />
                        <span className="mono dossier-hero-ip">{activeHost.ip}</span>
                        {activeHost.analyst_tag && (
                          <span className="pill pill-amber mono">{activeHost.analyst_tag}</span>
                        )}
                        {activeHost.is_arp_blocked && <span className="pill pill-critical">BLOCKED</span>}
                      </div>
                      <div className="secondary dossier-hero-desc">
                        {activeHost.device_type || 'Device'} · <span className="mono">{activeHost.mac || '—'}</span> ·{' '}
                        {activeHost.vendor || 'Unknown'} · {activeHost.hostname || '—'}
                      </div>
                      <div className="mono muted dossier-meta-sm">
                        {activeHost.os_guess ? `OS: ${activeHost.os_guess} · ` : ''}
                        First seen: {formatUnixTime(activeHost.discovered_at || 0)} · Last seen:{' '}
                        {formatUnixTime(activeHost.last_seen || 0)} · Down {formatBps(activeHost.bps_in || 0)} · Up{' '}
                        {formatBps(activeHost.bps_out || 0)}
                      </div>
                    </div>

                    <div className="kpi-card dossier-score-card" data-severity={scoreSeverity}>
                      <span className="kpi-value dossier-score-val">{activeHost.measured === false ? '—' : activeHost.risk_total}</span>
                      <span className="mono dossier-score-label">{activeHost.risk_label.toUpperCase()}</span>
                      <span className="kpi-sub">Risk / 100</span>
                    </div>
                  </div>

                  {/* Quick Jump & Per-Host Export */}
                  <div className="dossier-actions-bar">
                    <div className="dossier-actions-group">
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
                        className="btn btn-sm btn-amber"
                        onClick={() =>
                          onAskAi(
                            `Provide a concise risk triage and hardening checklist for host ${activeHost.ip} (${activeHost.hostname}, OS ${activeHost.os_guess || 'unknown'}, risk ${activeHost.measured === false ? 'Not measured' : `${activeHost.risk_total}/100`}, ${activeHost.alert_total} alerts, ${activeHost.vuln_total} CVEs).`,
                          )
                        }
                      >
                        Ask AI
                      </button>
                    </div>

                    <div className="dossier-actions-group">
                      <span className="muted dossier-meta-sm">Export:</span>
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
                  <div className="dossier-section">
                    <div className="panel-head-plain">
                      <span className="panel-title">Security Risk Breakdown (0-100)</span>
                      <span className="muted dossier-meta-sm">
                        {activeHost.risk_reasons || `${activeHost.vuln_total} CVEs · ${activeHost.alert_total} alerts`}
                      </span>
                    </div>
                    <div className="grid-2 dossier-risk-grid">
                      {(
                        [
                          { id: 'warden', label: 'WARDEN · Threat Alerts', val: activeHost.risk_warden ?? 0, max: 65 },
                          { id: 'sonar', label: 'SONAR · Open Ports & Vulnerabilities', val: activeHost.risk_sonar ?? 0, max: 35 },
                        ] as const
                      ).map((bar) => (
                        <div key={bar.id} className="dossier-risk-item">
                          <div className="kv-row dossier-risk-row">
                            <span className="secondary">{bar.label}</span>
                            <span className="mono dossier-risk-val" data-layer={bar.id}>
                              {bar.val} / {bar.max}
                            </span>
                          </div>
                          <div className="risk-bar-track dossier-risk-track">
                            <div
                              className="risk-bar-fill dossier-risk-fill"
                              data-layer={bar.id}
                              style={{ width: `${Math.min(100, (bar.val / bar.max) * 100)}%` }}
                            />
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* Inline Device Label & Notes */}
                  <div className="dossier-section">
                    <div className="panel-head-plain">
                      <span className="panel-title">Device Label &amp; Notes</span>
                      <span className="muted dossier-meta-xs">{isAdmin ? 'saved locally' : 'read-only'}</span>
                    </div>
                    {isAdmin ? (
                      <div className="dossier-note-row">
                        <input
                          className="input mono dossier-tag-input"
                          value={tagDraft}
                          onChange={(e) => setTagDraft(e.target.value)}
                          placeholder="TAG (e.g. ISOLATED IOT)"
                        />
                        <input
                          className="input dossier-note-input"
                          value={noteDraft}
                          onChange={(e) => setNoteDraft(e.target.value)}
                          placeholder="Analyst note for this device..."
                        />
                        <button type="button" className="btn btn-amber" onClick={saveNote}>
                          Save
                        </button>
                        <button
                          type="button"
                          className="btn btn-icon"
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
                    ) : (
                      <div className="secondary dossier-meta-sm">
                        {activeHost.analyst_tag || activeHost.analyst_note
                          ? `${activeHost.analyst_tag ? `[${activeHost.analyst_tag}] ` : ''}${activeHost.analyst_note || ''}`
                          : 'No analyst note recorded for this device.'}
                      </div>
                    )}
                  </div>
                </div>

                {/* Prioritized Hardening Recommendations for this host */}
                {(() => {
                  const hostRecs = (summary?.recommendations || []).filter(
                    (r) => r.host_ip === activeHost.ip || r.host_ip === '*',
                  );
                  if (hostRecs.length === 0) return null;
                  return (
                    <div className="panel dossier-sonar-panel">
                      <div className="panel-head-plain">
                        <span className="panel-title">Hardening Recommendations</span>
                        <span className="mono muted dossier-meta-sm">{hostRecs.length} action(s)</span>
                      </div>
                      <div className="dossier-cve-section">
                        {hostRecs.slice(0, 8).map((r, idx) => (
                          <div key={idx} className="dossier-cve-card">
                            <div className="dossier-cve-head">
                              <span
                                className={`pill ${r.priority >= 4 ? 'pill-critical' : r.priority === 3 ? 'pill-high' : 'pill-amber'}`}
                              >
                                {r.category}
                              </span>
                              <span className="mono dossier-cve-id">{r.title}</span>
                            </div>
                            <div className="dossier-cve-fix">{r.action}</div>
                          </div>
                        ))}
                      </div>
                    </div>
                  );
                })()}

                {/* Open Ports & Known Vulnerabilities (SONAR) */}
                <div className="panel dossier-sonar-panel">
                  <div className="panel-head-plain">
                    <span className="panel-title">Open Ports &amp; Known Vulnerabilities (SONAR)</span>
                    <span className="mono muted dossier-meta-sm">
                      {activeHost.open_ports} open ports · {activeHost.vuln_total} CVEs
                      {activeHost.max_cvss ? ` (max ${activeHost.max_cvss.toFixed(1)})` : ''}
                    </span>
                  </div>

                  {(activeHost.ports || []).length > 0 && (
                    <div className="table-wrap">
                      <table className="data-table data-table-sticky mono dossier-table">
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
                              <td className="dossier-port-num">{p.port}</td>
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
                    <div className="dossier-cve-section">
                      <span className="mono dossier-cve-heading">Matched Vulnerabilities</span>
                      {activeHost.cves!.map((c, idx) => (
                        <div key={idx} className="dossier-cve-card">
                          <div className="dossier-cve-head">
                            <span className="pill pill-critical mono">{c.cvss.toFixed(1)}</span>
                            <span className="mono dossier-cve-id">
                              {c.cve_id} (Port {c.port})
                            </span>
                            <span className="secondary">{c.description}</span>
                          </div>
                          {c.recommendation && (
                            <div className="dossier-cve-fix">Fix: {c.recommendation}</div>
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
              <table className="data-table data-table-sticky">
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
                      <td className="mono muted dossier-meta-sm">
                        {t.time_str || formatUnixTime(t.ts)}
                      </td>
                      <td>
                        <span className="pill pill-amber">{t.source}</span>
                      </td>
                      <td className="mono">{t.host_ip || '—'}</td>
                      <td>
                        <div className="dossier-cell-title">{t.title}</div>
                        <div className="muted dossier-meta-sm">{t.detail}</div>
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
              <table className="data-table data-table-sticky mono">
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
                      <td className="dossier-grade-cell">{pt.grade}</td>
                      <td>{pt.avg_score.toFixed(1)}</td>
                      <td className="dossier-crit-cell">{pt.crit_cves}</td>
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
              <span className="mono muted dossier-meta-sm">
                {(['PASS', 'WARN', 'FAIL', 'NOT MEASURED'] as const)
                  .map((st) => `${checks.filter((c) => c.status === st).length} ${st.toLowerCase()}`)
                  .join(' · ')}
              </span>
            </div>
            <div className="table-wrap">
              <table className="data-table data-table-sticky">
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
                      <td className="dossier-cell-title">{c.domain}</td>
                      <td className="mono muted dossier-meta-sm">
                        {c.cis_v8} · {c.iso_27001} · {c.nis2_kvkk}
                      </td>
                      <td>
                        <span className={`pill ${severityClass(c.status)}`}>{c.status}</span>
                      </td>
                      <td>
                        <div>{c.evidence}</div>
                        {c.remediation && <div className="dossier-remediation">{c.remediation}</div>}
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
        <div className="page-scroll dossier-export-scroll">
          <div className="panel">
            <span className="panel-title">Export Full Network Security Report</span>
            <p className="secondary dossier-export-desc">
              Generate an offline audit-ready report containing executive posture, host risk scores, WARDEN alerts, SONAR CVEs, compliance controls, and recommendations.
            </p>
            <div className="dossier-export-actions">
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
