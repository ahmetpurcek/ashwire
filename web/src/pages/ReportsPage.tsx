import { useCallback, useEffect, useState } from 'react';
import * as Tabs from '@radix-ui/react-tabs';
import { Download, Save } from 'lucide-react';
import { api } from '../lib/api';
import { formatUnixTime, severityClass } from '../lib/format';
import type { DossierCheck, DossierSummary } from '../lib/types';
import { useToast } from '../components/ToastContext';

interface TrendPoint {
  ts: number;
  grade: string;
  avg_score: number;
  crit_cves: number;
  active_alerts: number;
  host_count: number;
}

export function ReportsPage() {
  const { push } = useToast();
  const [tab, setTab] = useState('posture');
  const [summary, setSummary] = useState<DossierSummary | null>(null);
  const [checks, setChecks] = useState<DossierCheck[]>([]);
  const [trend, setTrend] = useState<TrendPoint[]>([]);
  const [exporting, setExporting] = useState('');

  const [editingKey, setEditingKey] = useState('');
  const [editTag, setEditTag] = useState('');
  const [editNote, setEditNote] = useState('');

  const loadAll = useCallback(() => {
    api.get<DossierSummary>('/api/dossier/summary').then(setSummary).catch(() => {});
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

  async function exportFormat(format: string) {
    setExporting(format);
    try {
      await api.downloadPost('/api/dossier/export', { format }, `ashwire-report.${format}`);
      push(`Downloaded ${format.toUpperCase()} security report`);
    } catch (err) {
      push(err instanceof Error ? err.message : 'Export failed', 'error');
    } finally {
      setExporting('');
    }
  }

  async function saveNote() {
    if (!editingKey) return;
    try {
      await api.put(`/api/dossier/notes/${encodeURIComponent(editingKey)}`, {
        tag: editTag.trim(),
        note: editNote.trim(),
      });
      push('Saved analyst tag and note');
      setEditingKey('');
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Save failed', 'error');
    }
  }

  const gradeColor =
    summary?.posture_grade === 'A' || summary?.posture_grade === 'B'
      ? 'var(--signal)'
      : summary?.posture_grade === 'C'
        ? 'var(--amber)'
        : 'var(--ember)';

  return (
    <>
      <div className="page-header">
        <div className="page-header-copy">
          <h1>Reports &amp; compliance (DOSSIER)</h1>
          <p className="page-subtitle">
            Executive posture grading, 16-control CIS v8 / ISO 27001 / NIS2 / KVKK compliance mapping, and instant multi-format exports.
          </p>
        </div>
        <div className="page-actions">
          {(['pdf', 'html', 'md', 'json', 'csv', 'sarif'] as const).map((fmt) => (
            <button
              key={fmt}
              type="button"
              className={`btn ${fmt === 'pdf' ? 'btn-primary' : ''}`}
              disabled={exporting === fmt}
              onClick={() => exportFormat(fmt)}
            >
              <Download size={13} strokeWidth={1.5} />
              {fmt.toUpperCase()}
            </button>
          ))}
        </div>
      </div>

      <div className="grid-4">
        <div className="stat-card">
          <span className="stat-label">Network posture grade</span>
          <span className="stat-value" style={{ color: gradeColor }}>
            {summary?.posture_grade || '—'}
          </span>
          <span className="stat-meta">
            Avg risk {summary?.risk_avg ?? 0}/100 · Max {summary?.risk_max ?? 0}
          </span>
        </div>
        <div className="stat-card">
          <span className="stat-label">Critical / High hosts</span>
          <span className="stat-value">
            {(summary?.cnt_critical ?? 0) + (summary?.cnt_high ?? 0)}
          </span>
          <span className="stat-meta">
            {summary?.cnt_critical ?? 0} critical · {summary?.cnt_high ?? 0} high · {summary?.cnt_clean ?? 0} clean
          </span>
        </div>
        <div className="stat-card">
          <span className="stat-label">Open ports / CVEs</span>
          <span className="stat-value">
            {summary?.total_open_ports ?? 0} / {summary?.total_vulns ?? 0}
          </span>
          <span className="stat-meta">Across {summary?.host_count ?? 0} hosts</span>
        </div>
        <div className="stat-card">
          <span className="stat-label">Compliance checks</span>
          <span className="stat-value">
            {checks.filter((c) => c.status.toUpperCase().includes('PASS')).length} / {checks.length}
          </span>
          <span className="stat-meta">Passing CIS v8 / ISO / NIS2 / KVKK</span>
        </div>
      </div>

      <Tabs.Root value={tab} onValueChange={setTab}>
        <Tabs.List className="tabs-list">
          <Tabs.Trigger className="tabs-trigger" value="posture">
            Host risk breakdown
          </Tabs.Trigger>
          <Tabs.Trigger className="tabs-trigger" value="compliance">
            Compliance controls ({checks.length})
          </Tabs.Trigger>
          <Tabs.Trigger className="tabs-trigger" value="timeline">
            Unified timeline &amp; trend
          </Tabs.Trigger>
        </Tabs.List>

        <Tabs.Content value="posture" style={{ marginTop: 16, display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div className="card card-flush">
            <div className="card-head">
              <h2>Per-host risk &amp; analyst notes</h2>
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Host</th>
                    <th>Risk score</th>
                    <th>Alerts / Ports / CVEs</th>
                    <th>Analyst tag &amp; note</th>
                    <th className="cell-right">Edit</th>
                  </tr>
                </thead>
                <tbody>
                  {(summary?.hosts || []).map((h) => {
                    const key = h.mac || h.ip;
                    const isEditing = editingKey === key;
                    return (
                      <tr key={h.ip}>
                        <td>
                          <div className="mono">{h.ip}</div>
                          <div className="muted" style={{ fontSize: 11.5 }}>
                            {h.hostname || h.vendor || '—'}
                          </div>
                        </td>
                        <td>
                          <span className={`badge mono ${severityClass(h.risk_label)}`}>
                            {h.risk_total} · {h.risk_label}
                          </span>
                        </td>
                        <td className="mono secondary" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
                          {h.alert_total} {h.alert_total === 1 ? 'alert' : 'alerts'} · {h.open_ports}{' '}
                          {h.open_ports === 1 ? 'port' : 'ports'} · {h.vuln_total}{' '}
                          {h.vuln_total === 1 ? 'CVE' : 'CVEs'}
                        </td>
                        <td>
                          {isEditing ? (
                            <div style={{ display: 'flex', gap: 6 }}>
                              <input
                                className="input"
                                style={{ width: 120 }}
                                value={editTag}
                                onChange={(e) => setEditTag(e.target.value)}
                                placeholder="Tag"
                              />
                              <input
                                className="input"
                                value={editNote}
                                onChange={(e) => setEditNote(e.target.value)}
                                placeholder="Analyst note"
                              />
                            </div>
                          ) : (
                            <div>
                              {h.analyst_tag && (
                                <span className="badge" style={{ marginRight: 6 }}>
                                  {h.analyst_tag}
                                </span>
                              )}
                              <span className="secondary">{h.analyst_note || '—'}</span>
                            </div>
                          )}
                        </td>
                        <td className="cell-right">
                          {isEditing ? (
                            <button type="button" className="btn btn-sm btn-primary" onClick={saveNote}>
                              <Save size={13} strokeWidth={1.5} />
                              Save
                            </button>
                          ) : (
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => {
                                setEditingKey(key);
                                setEditTag(h.analyst_tag || '');
                                setEditNote(h.analyst_note || '');
                              }}
                            >
                              Annotate
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {(summary?.recommendations.length ?? 0) > 0 && (
            <div className="card">
              <h2>Prioritized recommendations</h2>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {summary!.recommendations.map((rec, i) => (
                  <div
                    key={i}
                    style={{
                      padding: '10px 12px',
                      borderRadius: 'var(--radius-md)',
                      backgroundColor: 'var(--bg-surface-2)',
                      border: '1px solid var(--border-hairline)',
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <span className="badge">{rec.category}</span>
                      {rec.host_ip && <span className="mono muted">{rec.host_ip}</span>}
                      <span style={{ fontWeight: 500 }}>{rec.title}</span>
                    </div>
                    <p className="secondary" style={{ fontSize: 12.5, marginTop: 4 }}>
                      {rec.action}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </Tabs.Content>

        <Tabs.Content value="compliance" style={{ marginTop: 16 }}>
          <div className="card card-flush">
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>#</th>
                    <th>Control domain</th>
                    <th>CIS v8 / ISO / NIS2</th>
                    <th>Status</th>
                    <th>Evidence &amp; remediation</th>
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
                        <span className={`badge ${severityClass(c.status)}`}>{c.status}</span>
                      </td>
                      <td>
                        <div style={{ fontSize: 12.5 }}>{c.evidence}</div>
                        {c.remediation && (
                          <div className="muted" style={{ fontSize: 12, marginTop: 2 }}>
                            {c.remediation}
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </Tabs.Content>

        <Tabs.Content value="timeline" style={{ marginTop: 16, display: 'flex', flexDirection: 'column', gap: 14 }}>
          {trend.length > 0 && (
            <div className="card">
              <h2>Historical posture snapshots</h2>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Recorded</th>
                      <th>Grade</th>
                      <th>Avg score</th>
                      <th>Crit CVEs</th>
                      <th>Active alerts</th>
                      <th>Hosts</th>
                    </tr>
                  </thead>
                  <tbody>
                    {trend.slice(0, 12).map((pt, i) => (
                      <tr key={i}>
                        <td className="mono muted">{formatUnixTime(pt.ts)}</td>
                        <td className="mono" style={{ fontWeight: 500 }}>
                          {pt.grade}
                        </td>
                        <td className="mono">{pt.avg_score.toFixed(1)}</td>
                        <td className="mono">{pt.crit_cves}</td>
                        <td className="mono">{pt.active_alerts}</td>
                        <td className="mono">{pt.host_count}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          <div className="card card-flush">
            <div className="card-head">
              <h2>Unified incident timeline</h2>
              <span className="badge mono">{summary?.timeline.length ?? 0}</span>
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
                  {(summary?.timeline || []).length === 0 ? (
                    <tr>
                      <td colSpan={4}>
                        <div className="empty-state">
                          <span className="empty-state-title">No timeline events recorded</span>
                        </div>
                      </td>
                    </tr>
                  ) : (
                    (summary?.timeline || []).map((t, i) => (
                      <tr key={i}>
                        <td className="mono muted" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
                          {t.time_str || formatUnixTime(t.ts)}
                        </td>
                        <td>
                          <span className="badge">{t.source}</span>
                        </td>
                        <td className="mono">{t.host_ip || '—'}</td>
                        <td>
                          <div style={{ fontWeight: 500 }}>{t.title}</div>
                          <div className="muted" style={{ fontSize: 12 }}>
                            {t.detail}
                          </div>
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
