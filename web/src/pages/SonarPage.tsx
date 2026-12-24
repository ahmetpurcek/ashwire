import React, { useCallback, useEffect, useState } from 'react';
import * as Tabs from '@radix-ui/react-tabs';
import { Crosshair, Database, Play, Square, Upload } from 'lucide-react';
import { api } from '../lib/api';
import { severityClass } from '../lib/format';
import type { SonarTargetDetail, SonarTargetSummary } from '../lib/types';
import { useToast } from '../components/ToastContext';

const SCAN_MODES = [
  { id: 0, name: 'TCP Connect', desc: 'Standard OS socket handshake — reliable, no raw privileges required' },
  { id: 1, name: 'SYN Stealth', desc: 'Half-open raw SYN scan — fast and quiet on local LANs' },
  { id: 2, name: 'FIN Scan', desc: 'Sends FIN flag to test stateless firewall responses' },
  { id: 3, name: 'NULL Scan', desc: 'Sends TCP packet with zero flags set' },
  { id: 4, name: 'Xmas Scan', desc: 'Sets FIN, PSH, URG flags to probe RFC-793 TCP stacks' },
  { id: 5, name: 'ACK Firewall', desc: 'Maps stateful vs. stateless packet filter rules' },
  { id: 6, name: 'Window Scan', desc: 'Examines TCP window sizes to distinguish open/closed ports' },
  { id: 7, name: 'Maimon Scan', desc: 'FIN/ACK probe useful against BSD-derived network stacks' },
  { id: 8, name: 'UDP Scan', desc: 'Probes UDP services such as DNS (53), SNMP (161), and NTP (123)' },
  { id: 9, name: 'Fast Top 100', desc: 'High-speed sweep of the 100 most commonly exposed services' },
  { id: 10, name: 'Full 1-65535', desc: 'Complete TCP port coverage for deep compliance audits' },
];

export function SonarPage({ isAdmin, initialTarget = '' }: { isAdmin: boolean; initialTarget?: string }) {
  const { push } = useToast();
  const [tab, setTab] = useState('scan');
  const [targets, setTargets] = useState(initialTarget || '192.168.1.1');
  const [ports, setPorts] = useState('top100');
  const [scanType, setScanType] = useState(0);
  const [activeAudit, setActiveAudit] = useState(true);

  const [running, setRunning] = useState(false);
  const [summaries, setSummaries] = useState<SonarTargetSummary[]>([]);
  const [selectedIp, setSelectedIp] = useState('');
  const [detail, setDetail] = useState<SonarTargetDetail | null>(null);

  const [probes, setProbes] = useState<
    Array<{ id: string; name: string; severity: string; protocol: string; path: string; source_file: string }>
  >([]);
  const [probeFile, setProbeFile] = useState('custom-probe.yaml');
  const [probeYaml, setProbeYaml] = useState('');

  useEffect(() => {
    if (initialTarget) setTargets(initialTarget);
  }, [initialTarget]);

  const loadResults = useCallback(() => {
    api
      .get<{ running: boolean; targets: SonarTargetSummary[] }>('/api/sonar/results')
      .then((r) => {
        setRunning(r.running);
        setSummaries(r.targets || []);
        if (!selectedIp && r.targets?.length) {
          setSelectedIp(r.targets[0].target_ip);
        }
      })
      .catch(() => {});
  }, [selectedIp]);

  const loadDetail = useCallback((ip: string) => {
    if (!ip) return;
    api
      .get<SonarTargetDetail>(`/api/sonar/results?ip=${encodeURIComponent(ip)}`)
      .then(setDetail)
      .catch(() => {});
  }, []);

  const loadProbes = useCallback(() => {
    api
      .get<{ probes: typeof probes }>('/api/sonar/probes')
      .then((r) => setProbes(r.probes || []))
      .catch(() => {});
  }, []);

  useEffect(() => {
    loadResults();
    const t = window.setInterval(loadResults, 3500);
    return () => window.clearInterval(t);
  }, [loadResults]);

  useEffect(() => {
    if (selectedIp) loadDetail(selectedIp);
  }, [selectedIp, loadDetail]);

  useEffect(() => {
    if (tab === 'probes') loadProbes();
  }, [tab, loadProbes]);

  async function startScan(e: React.FormEvent) {
    e.preventDefault();
    try {
      await api.post('/api/sonar/scan', {
        targets: targets.trim(),
        ports: ports.trim() || 'top100',
        type: scanType,
        audit: activeAudit,
      });
      push(`SONAR scan started for ${targets.trim()}`);
      loadResults();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Scan failed to start', 'error');
    }
  }

  async function importScanFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const res = await api.postRaw<{ format: string; hosts: number; ports: number; vulns: number }>(
        '/api/sonar/import',
        text,
        'text/plain',
      );
      push(`Imported ${res.format}: ${res.hosts} hosts, ${res.ports} ports, ${res.vulns} CVEs`);
      loadResults();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Import failed', 'error');
    } finally {
      e.target.value = '';
    }
  }

  const chosenMode = SCAN_MODES.find((m) => m.id === scanType) || SCAN_MODES[0];

  return (
    <>
      <div className="page-header">
        <div className="page-header-copy">
          <h1>Sonar port &amp; CVE scanner</h1>
          <p className="page-subtitle">
            Scan local hosts for open services, OS fingerprints, CVEs (with CISA KEV &amp; EPSS scoring), or import Nmap/Masscan/Nessus reports.
          </p>
        </div>
        <div className="page-actions">
          {isAdmin && (
            <>
              <label className="btn" style={{ cursor: 'pointer' }}>
                <Upload size={14} strokeWidth={1.5} />
                Import Nmap / Nessus
                <input type="file" accept=".xml,.json,.nessus,.gnmap" hidden onChange={importScanFile} />
              </label>
              <button
                type="button"
                className="btn"
                onClick={() =>
                  api
                    .post('/api/sonar/cve/update')
                    .then(() => push('CVE database updated and findings rechecked'))
                    .catch((err) => push(err.message, 'error'))
                }
              >
                <Database size={14} strokeWidth={1.5} />
                Update CVE DB
              </button>
            </>
          )}
        </div>
      </div>

      <Tabs.Root value={tab} onValueChange={setTab}>
        <Tabs.List className="tabs-list">
          <Tabs.Trigger className="tabs-trigger" value="scan">
            Scanner &amp; results
          </Tabs.Trigger>
          <Tabs.Trigger className="tabs-trigger" value="probes">
            Custom YAML probes
          </Tabs.Trigger>
        </Tabs.List>

        <Tabs.Content value="scan" style={{ marginTop: 16, display: 'flex', flexDirection: 'column', gap: 14 }}>
          <form className="card" onSubmit={startScan}>
            <div className="form-row">
              <div className="field" style={{ flex: '1.2 1 220px' }}>
                <label className="field-label" htmlFor="sn-target">
                  Target IP, CIDR, or comma-separated list
                </label>
                <input
                  id="sn-target"
                  className="input mono"
                  value={targets}
                  onChange={(e) => setTargets(e.target.value)}
                  placeholder="192.168.1.10, 192.168.1.0/24"
                  disabled={!isAdmin}
                />
              </div>
              <div className="field" style={{ flex: '0.8 1 160px' }}>
                <label className="field-label" htmlFor="sn-ports">
                  Ports
                </label>
                <input
                  id="sn-ports"
                  className="input mono"
                  value={ports}
                  onChange={(e) => setPorts(e.target.value)}
                  placeholder="top100 or 22,80,443,8000-8100"
                  disabled={!isAdmin}
                />
              </div>
              <div className="field" style={{ flex: '1 1 200px' }}>
                <label className="field-label" htmlFor="sn-mode">
                  Scan technique
                </label>
                <select
                  id="sn-mode"
                  className="select"
                  value={scanType}
                  onChange={(e) => setScanType(Number(e.target.value))}
                  disabled={!isAdmin}
                >
                  {SCAN_MODES.map((m) => (
                    <option key={m.id} value={m.id}>
                      {m.name}
                    </option>
                  ))}
                </select>
              </div>
              {isAdmin && (
                <div style={{ display: 'flex', gap: 8 }}>
                  <button type="submit" className="btn btn-primary" disabled={running}>
                    <Play size={14} strokeWidth={1.5} />
                    {running ? 'Scanning...' : 'Start scan'}
                  </button>
                  {running && (
                    <button
                      type="button"
                      className="btn btn-danger-ghost"
                      onClick={() =>
                        api
                          .del('/api/sonar/scan')
                          .then(() => {
                            push('Scan stopped');
                            loadResults();
                          })
                          .catch((err) => push(err.message, 'error'))
                      }
                    >
                      <Square size={13} strokeWidth={1.5} />
                      Stop
                    </button>
                  )}
                </div>
              )}
            </div>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
              <span className="field-hint">
                <strong>{chosenMode.name}:</strong> {chosenMode.desc}.
              </span>
              <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 12.5, color: 'var(--ink-secondary)' }}>
                <input
                  type="checkbox"
                  checked={activeAudit}
                  onChange={(e) => setActiveAudit(e.target.checked)}
                  disabled={!isAdmin}
                />
                Run active service banner &amp; YAML vulnerability probes
              </label>
            </div>
          </form>

          <div className="grid-split">
            <div className="card card-flush">
              <div className="card-head">
                <h2>Scanned hosts</h2>
                <span className="badge mono">{summaries.length}</span>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Target IP</th>
                      <th>Type</th>
                      <th>Open ports</th>
                      <th>CVEs</th>
                      <th>Max CVSS</th>
                    </tr>
                  </thead>
                  <tbody>
                    {summaries.length === 0 ? (
                      <tr>
                        <td colSpan={5}>
                          <div className="empty-state">
                            <Crosshair size={18} strokeWidth={1.5} />
                            <span className="empty-state-title">No scan results yet</span>
                            <span>Start a scan above or import an existing Nmap XML report.</span>
                          </div>
                        </td>
                      </tr>
                    ) : (
                      summaries.map((s) => (
                        <tr
                          key={s.target_ip}
                          data-selected={selectedIp === s.target_ip}
                          style={{ cursor: 'pointer' }}
                          onClick={() => setSelectedIp(s.target_ip)}
                        >
                          <td className="mono">{s.target_ip}</td>
                          <td className="secondary">{s.scan_type}</td>
                          <td className="mono">{s.open_count}</td>
                          <td>
                            <span className={`badge mono ${s.crit_vulns > 0 ? 'badge-critical' : s.total_vulns > 0 ? 'badge-high' : ''}`}>
                              {s.total_vulns} {s.crit_vulns > 0 ? `(${s.crit_vulns} crit)` : ''}
                            </span>
                          </td>
                          <td className="mono">{s.max_cvss > 0 ? s.max_cvss.toFixed(1) : '—'}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="card">
              {detail ? (
                <>
                  <div className="card-head-plain">
                    <div>
                      <h2 className="mono">{detail.target_ip}</h2>
                      <p className="muted" style={{ fontSize: 12.5 }}>
                        OS guess: {detail.os_guess || 'Unknown'} ({detail.os_confidence}% confidence)
                      </p>
                    </div>
                    <span className={`badge mono ${detail.max_cvss >= 7 ? 'badge-critical' : ''}`}>
                      CVSS {detail.max_cvss.toFixed(1)}
                    </span>
                  </div>

                  <div style={{ display: 'flex', flexDirection: 'column', gap: 10, maxHeight: 460, overflowY: 'auto' }}>
                    {detail.ports.map((p) => (
                      <div
                        key={p.port}
                        className="card"
                        style={{ padding: 12, backgroundColor: 'var(--bg-surface-2)', gap: 8 }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                            <span className="ip-chip">:{p.port}</span>
                            <span style={{ fontWeight: 500 }}>{p.service || 'unknown'}</span>
                            {p.is_ssl && <span className="badge badge-signal">TLS</span>}
                          </div>
                          <span className="mono muted" style={{ fontSize: 12 }}>
                            {p.product} {p.version}
                          </span>
                        </div>
                        {p.info && <div className="muted" style={{ fontSize: 12 }}>{p.info}</div>}
                        {p.vulns.length > 0 && (
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginTop: 2 }}>
                            {p.vulns.map((v, vi) => (
                              <div
                                key={vi}
                                style={{
                                  padding: '7px 10px',
                                  borderRadius: 'var(--radius-sm)',
                                  backgroundColor: 'var(--bg-surface)',
                                  border: '1px solid var(--border-hairline)',
                                  fontSize: 12,
                                }}
                              >
                                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                                  <span className="mono" style={{ fontWeight: 500 }}>
                                    {v.cve}
                                  </span>
                                  <span className={`badge ${severityClass(v.severity)}`}>
                                    {v.severity} · {v.cvss.toFixed(1)}
                                  </span>
                                  {v.kev && <span className="badge badge-critical">CISA KEV</span>}
                                  {v.epss > 0 && (
                                    <span className="mono muted">EPSS {(v.epss * 100).toFixed(1)}%</span>
                                  )}
                                </div>
                                {v.summary && <div className="secondary" style={{ marginTop: 4 }}>{v.summary}</div>}
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </>
              ) : (
                <div className="empty-state">
                  <span className="empty-state-title">Select a host to view open ports and CVEs</span>
                </div>
              )}
            </div>
          </div>
        </Tabs.Content>

        <Tabs.Content value="probes" style={{ marginTop: 16 }}>
          <div className="grid-2">
            <div className="card card-flush">
              <div className="card-head">
                <h2>Loaded YAML audit probes</h2>
                <span className="badge mono">{probes.length}</span>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>ID / Name</th>
                      <th>Severity</th>
                      <th>Protocol / Path</th>
                    </tr>
                  </thead>
                  <tbody>
                    {probes.length === 0 ? (
                      <tr>
                        <td colSpan={3}>
                          <div className="empty-state">
                            <span className="empty-state-title">No custom YAML probes loaded</span>
                          </div>
                        </td>
                      </tr>
                    ) : (
                      probes.map((pr) => (
                        <tr key={pr.id}>
                          <td>
                            <div style={{ fontWeight: 500 }}>{pr.name}</div>
                            <div className="mono muted" style={{ fontSize: 11.5 }}>
                              {pr.id}
                            </div>
                          </td>
                          <td>
                            <span className={`badge ${severityClass(pr.severity)}`}>{pr.severity}</span>
                          </td>
                          <td className="mono muted" style={{ fontSize: 12 }}>
                            {pr.protocol} {pr.path}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <form
              className="card"
              onSubmit={async (e) => {
                e.preventDefault();
                if (!probeYaml.trim()) return;
                try {
                  await api.post('/api/sonar/probes', { filename: probeFile.trim(), content: probeYaml });
                  push('Custom YAML probe uploaded');
                  setProbeYaml('');
                  loadProbes();
                } catch (err) {
                  push(err instanceof Error ? err.message : 'Upload failed', 'error');
                }
              }}
            >
              <h2>Add custom YAML probe</h2>
              <p className="muted" style={{ fontSize: 12.5 }}>
                Write Nuclei-style lightweight checks executed during active service audits.
              </p>
              <div className="field">
                <label className="field-label">Filename</label>
                <input
                  className="input mono"
                  value={probeFile}
                  onChange={(e) => setProbeFile(e.target.value)}
                  disabled={!isAdmin}
                />
              </div>
              <div className="field">
                <label className="field-label">YAML template</label>
                <textarea
                  className="textarea mono"
                  value={probeYaml}
                  onChange={(e) => setProbeYaml(e.target.value)}
                  placeholder={'id: exposed-env\nname: Exposed .env file\nseverity: HIGH\nprotocol: http\npath: /.env\nmatch: DB_PASSWORD='}
                  disabled={!isAdmin}
                />
              </div>
              <div>
                <button type="submit" className="btn btn-primary" disabled={!isAdmin || !probeYaml.trim()}>
                  <Upload size={14} strokeWidth={1.5} />
                  Upload probe
                </button>
              </div>
            </form>
          </div>
        </Tabs.Content>
      </Tabs.Root>
    </>
  );
}
