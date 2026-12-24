import React, { useCallback, useEffect, useState } from 'react';
import * as Switch from '@radix-ui/react-switch';
import { ChevronDown, ChevronRight, Upload } from 'lucide-react';
import { api } from '../lib/api';
import { severityClass } from '../lib/format';
import type { DeviceItem, DevicesResponse, SonarTargetDetail, SonarTargetSummary } from '../lib/types';
import { useToast } from '../components/ToastContext';

const SCAN_MODES = [
  { id: 0, label: 'TCP Connect' },
  { id: 1, label: 'TCP SYN Stealth' },
  { id: 2, label: 'TCP FIN' },
  { id: 3, label: 'TCP NULL' },
  { id: 4, label: 'TCP Xmas' },
  { id: 5, label: 'TCP ACK' },
  { id: 6, label: 'TCP Window' },
  { id: 7, label: 'TCP Maimon' },
  { id: 8, label: 'UDP Scan' },
  { id: 9, label: 'IP Protocol' },
];

export function SonarPage({ isAdmin, initialTarget = '' }: { isAdmin: boolean; initialTarget?: string }) {
  const { push } = useToast();
  const [devices, setDevices] = useState<DeviceItem[]>([]);
  const [checkedIps, setCheckedIps] = useState<string[]>(initialTarget ? [initialTarget] : []);
  const [extraTargets, setExtraTargets] = useState('');
  const [portPreset, setPortPreset] = useState<'top100' | 'common' | 'custom' | 'all'>('top100');
  const [customPorts, setCustomPorts] = useState('22,80,443,445,3306,5432,6379,8080');
  const [checkMisconfig, setCheckMisconfig] = useState(true);
  const [advOpen, setAdvOpen] = useState(false);
  const [scanType, setScanType] = useState(1);

  const [running, setRunning] = useState(false);
  const [cveCount, setCveCount] = useState({ rules: 0, user: 0 });
  const [summaries, setSummaries] = useState<SonarTargetSummary[]>([]);
  const [selectedIp, setSelectedIp] = useState(initialTarget || '');
  const [detail, setDetail] = useState<SonarTargetDetail | null>(null);
  const [selectedPort, setSelectedPort] = useState<number>(0);
  const [vulnOnly, setVulnOnly] = useState(false);

  const [probesOpen, setProbesOpen] = useState(false);
  const [probes, setProbes] = useState<Array<{ id: string; name: string; severity: string; protocol: string; path: string }>>([]);

  useEffect(() => {
    api
      .get<DevicesResponse>('/api/devices')
      .then((r) => setDevices(r.devices || []))
      .catch(() => {});
    api
      .get<{ probes: typeof probes }>('/api/sonar/probes')
      .then((r) => setProbes(r.probes || []))
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (initialTarget) {
      setCheckedIps([initialTarget]);
      setSelectedIp(initialTarget);
    }
  }, [initialTarget]);

  const loadResults = useCallback(() => {
    api
      .get<{ running: boolean; cve_rules?: number; cve_user_rules?: number; targets: SonarTargetSummary[] }>(
        '/api/sonar/results',
      )
      .then((r) => {
        setRunning(r.running);
        setCveCount({ rules: r.cve_rules ?? 0, user: r.cve_user_rules ?? 0 });
        setSummaries(r.targets || []);
        if (!selectedIp && r.targets?.length) setSelectedIp(r.targets[0].target_ip);
      })
      .catch(() => {});
  }, [selectedIp]);

  useEffect(() => {
    loadResults();
    const t = window.setInterval(loadResults, 3500);
    return () => window.clearInterval(t);
  }, [loadResults]);

  useEffect(() => {
    if (!selectedIp) return;
    api
      .get<SonarTargetDetail>(`/api/sonar/results?ip=${encodeURIComponent(selectedIp)}`)
      .then((d) => {
        setDetail(d);
        if (d.ports.length > 0) setSelectedPort(d.ports[0].port);
      })
      .catch(() => {});
  }, [selectedIp]);

  async function startScan() {
    const allTargets = [...checkedIps, ...extraTargets.split(',').map((s) => s.trim()).filter(Boolean)].join(',');
    if (!allTargets) {
      push('Select at least one device or enter a target IP', 'error');
      return;
    }
    const ports =
      portPreset === 'top100'
        ? 'top100'
        : portPreset === 'common'
          ? '21,22,23,25,53,80,110,139,143,443,445,554,1883,3000,3306,3389,5432,5900,6379,8080,8443'
          : portPreset === 'all'
            ? '1-65535'
            : customPorts.trim() || 'top100';
    try {
      await api.post('/api/sonar/scan', { targets: allTargets, ports, type: scanType, audit: checkMisconfig });
      push(`SONAR scan started for ${allTargets}`);
      loadResults();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Scan failed', 'error');
    }
  }

  async function importFile(e: React.ChangeEvent<HTMLInputElement>) {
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

  const visiblePorts = (detail?.ports || []).filter((p) => (!vulnOnly ? true : p.vulns.length > 0));
  const activePortObj = visiblePorts.find((p) => p.port === selectedPort) || visiblePorts[0] || null;

  return (
    <div className="console-split">
      {/* LEFT RAIL: Devices to Scan + Ports + Advanced + Start/Stop (exact sonar.png) */}
      <aside className="console-rail">
        <div className="panel-head-plain">
          <div>
            <div className="panel-title">SONAR</div>
            <div className="muted" style={{ fontSize: 11.5 }}>
              Port &amp; Vulnerability Scanner
            </div>
          </div>
          <span className="pill pill-amber">
            <span className="dot dot-amber" />
            {running ? 'Scanning' : 'Ready'}
          </span>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
          <div className="panel-head-plain">
            <span className="field-label">Devices to Scan</span>
            <span className="mono muted" style={{ fontSize: 11 }}>
              {checkedIps.length} selected
            </span>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 3, maxHeight: 220, overflowY: 'auto' }}>
            {devices.map((d) => {
              const checked = checkedIps.includes(d.ip);
              return (
                <label key={d.ip} className="rail-row" style={{ cursor: 'pointer', padding: '5px 8px' }}>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={(e) =>
                        setCheckedIps((prev) =>
                          e.target.checked ? [...prev, d.ip] : prev.filter((x) => x !== d.ip),
                        )
                      }
                    />
                    <span className="mono" style={{ fontSize: 12 }}>
                      {d.ip}
                    </span>
                  </span>
                  <span className="muted truncate" style={{ fontSize: 11, maxWidth: 110 }}>
                    {d.hostname || d.vendor}
                  </span>
                </label>
              );
            })}
          </div>
          <input
            className="input mono"
            value={extraTargets}
            onChange={(e) => setExtraTargets(e.target.value)}
            placeholder="Extra targets: 10.0.0.5, 10.0.0.0/24"
          />
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 7, paddingTop: 6, borderTop: '1px solid var(--border-subtle)' }}>
          <div className="panel-head-plain">
            <span className="field-label">Ports to Check</span>
            <span className="mono muted" style={{ fontSize: 11 }}>
              {portPreset === 'top100' ? 'fast · top 100' : portPreset}
            </span>
          </div>
          <div className="seg-group" style={{ width: '100%' }}>
            {(
              [
                { id: 'top100', label: 'Top 100' },
                { id: 'common', label: 'Common' },
                { id: 'custom', label: 'Custom' },
                { id: 'all', label: 'All' },
              ] as const
            ).map((p) => (
              <button
                key={p.id}
                type="button"
                className="seg-btn"
                style={{ flex: 1 }}
                data-active={portPreset === p.id}
                onClick={() => setPortPreset(p.id)}
              >
                {p.label}
              </button>
            ))}
          </div>
          {portPreset === 'custom' && (
            <input
              className="input mono"
              value={customPorts}
              onChange={(e) => setCustomPorts(e.target.value)}
              placeholder="22,80,443,8000-8100"
            />
          )}

          <div className="kv-row" style={{ paddingTop: 2 }}>
            <span style={{ fontSize: 12, color: 'var(--ink-secondary)' }}>Check misconfigurations (SMB/TLS/Redis)</span>
            <Switch.Root className="switch-root" checked={checkMisconfig} onCheckedChange={setCheckMisconfig}>
              <Switch.Thumb className="switch-thumb" />
            </Switch.Root>
          </div>
        </div>

        <div className="panel" style={{ padding: '7px 10px', gap: 7 }}>
          <button
            type="button"
            className="btn-ghost"
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              width: '100%',
              border: 0,
              padding: 0,
              fontSize: 12,
              fontWeight: 500,
            }}
            onClick={() => setAdvOpen((v) => !v)}
          >
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
              {advOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
              Advanced Scan Options
            </span>
            <span className="mono muted" style={{ fontSize: 11 }}>
              {SCAN_MODES.find((m) => m.id === scanType)?.label}
            </span>
          </button>
          {advOpen && (
            <select
              className="select"
              value={scanType}
              onChange={(e) => setScanType(Number(e.target.value))}
            >
              {SCAN_MODES.map((m) => (
                <option key={m.id} value={m.id}>
                  {m.label}
                </option>
              ))}
            </select>
          )}
        </div>

        {isAdmin && (
          <div style={{ display: 'flex', gap: 8, marginTop: 'auto', paddingTop: 8 }}>
            <button
              type="button"
              className="btn btn-white btn-lg"
              style={{ flex: 1 }}
              disabled={running}
              onClick={startScan}
            >
              {running ? 'Scanning...' : 'Start Scan'}
            </button>
            <button
              type="button"
              className="btn btn-lg"
              disabled={!running}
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
              Stop
            </button>
          </div>
        )}
      </aside>

      {/* RIGHT WORKSPACE: Scan Results + Detailed Port Table + CVE Remediation Drawer */}
      <section className="console-work">
        {/* Scan Results Summary Strip */}
        <div className="panel" style={{ gap: 8 }}>
          <div className="panel-head-plain">
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <span className="panel-title">Scan Results</span>
              <span className="muted mono" style={{ fontSize: 11.5 }}>
                {summaries.length} targets
              </span>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
              <span className="mono muted" style={{ fontSize: 11.5 }}>
                CVE DB: {cveCount.rules} + {cveCount.user} NVD
              </span>
              {isAdmin && (
                <>
                  <label className="btn btn-sm" style={{ cursor: 'pointer' }}>
                    <Upload size={12} />
                    Import
                    <input type="file" accept=".xml,.json,.nessus,.gnmap" hidden onChange={importFile} />
                  </label>
                  <button type="button" className="btn btn-sm" onClick={() => setProbesOpen((v) => !v)}>
                    Custom Checks ({probes.length})
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() =>
                      api
                        .post('/api/sonar/cve/update')
                        .then(() => {
                          push('CVE database updated');
                          loadResults();
                        })
                        .catch((err) => push(err.message, 'error'))
                    }
                  >
                    Update CVEs
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() =>
                      api
                        .post('/api/sonar/cve/reload')
                        .then(() => {
                          push('CVE DB reloaded');
                          loadResults();
                        })
                        .catch((err) => push(err.message, 'error'))
                    }
                  >
                    Reload DB
                  </button>
                </>
              )}
            </div>
          </div>

          {probesOpen && (
            <div className="callout" style={{ flexDirection: 'column', gap: 4 }}>
              <strong>Loaded Custom YAML Probes ({probes.length})</strong>
              <span className="mono muted">
                {probes.map((p) => `${p.id} (${p.severity})`).join(' · ') || 'No custom YAML probes loaded.'}
              </span>
            </div>
          )}

          <div style={{ display: 'flex', flexDirection: 'column', gap: 6, maxHeight: 185, overflowY: 'auto' }}>
            {summaries.map((s) => {
              const pct =
                s.total_target_ports > 0 ? Math.min(100, (s.total_scanned / s.total_target_ports) * 100) : 100;
              return (
                <button
                  key={s.target_ip}
                  type="button"
                  className="rail-row"
                  data-selected={selectedIp === s.target_ip}
                  style={{ flexDirection: 'column', alignItems: 'stretch', gap: 5, textAlign: 'left' }}
                  onClick={() => setSelectedIp(s.target_ip)}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                    <span className="mono" style={{ fontWeight: 600, minWidth: 110 }}>
                      {s.target_ip}
                    </span>
                    <span className="mono" style={{ color: 'var(--amber)', fontSize: 12 }}>
                      {s.open_count} open
                    </span>
                    {s.total_vulns > 0 && (
                      <span className="pill pill-critical mono">
                        {s.total_vulns} CVE · CVSS {s.max_cvss.toFixed(1)}
                      </span>
                    )}
                    {s.crit_vulns > 0 && <span className="pill pill-critical mono">{s.crit_vulns} CRIT</span>}
                    <span className="mono muted" style={{ fontSize: 11, marginLeft: 'auto' }}>
                      {s.is_scanning ? 'scanning...' : 'completed'}
                    </span>
                  </div>
                  <div className="risk-bar-track" style={{ height: 3 }}>
                    <div className="risk-bar-fill" style={{ width: `${pct}%`, background: 'var(--amber)' }} />
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        {/* Selected Target Ports Table */}
        {detail && (
          <div className="panel panel-flush">
            <div className="panel-head">
              <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span className="panel-title mono">{detail.target_ip}</span>
                  {detail.os_guess && (
                    <span className="pill pill-amber">
                      OS: {detail.os_guess} ({detail.os_confidence}%)
                    </span>
                  )}
                  <span className="pill pill-critical mono">
                    {detail.total_vulns} CVE · max {detail.max_cvss.toFixed(1)}
                  </span>
                </div>
                <div className="mono muted" style={{ fontSize: 11 }}>
                  open {detail.open_count} · closed {detail.closed_count ?? 0} · filtered {detail.filtered_count ?? 0} ·
                  scanned {detail.total_scanned ?? 0}/{detail.total_target_ports ?? 0}
                  {detail.scan_time_sec ? ` · ${detail.scan_time_sec.toFixed(1)}s` : ''}
                  {detail.actual_pps ? ` · ${Math.round(detail.actual_pps)} pps` : ''}
                </div>
              </div>

              <div className="seg-group">
                <button type="button" className="seg-btn" data-active={!vulnOnly} onClick={() => setVulnOnly(false)}>
                  All Ports ({detail.ports.length})
                </button>
                <button type="button" className="seg-btn" data-active={vulnOnly} onClick={() => setVulnOnly(true)}>
                  Vulnerable Only ({detail.ports.filter((p) => p.vulns.length > 0).length})
                </button>
              </div>
            </div>

            <div className="table-wrap" style={{ maxHeight: 250, overflowY: 'auto' }}>
              <table className="data-table mono" style={{ fontSize: 12 }}>
                <thead>
                  <tr>
                    <th>PORT</th>
                    <th>SERVICE</th>
                    <th>VERSION</th>
                    <th>CVE / CVSS</th>
                    <th>STATE</th>
                    <th>METHOD</th>
                    <th>RTT</th>
                    <th>TTL</th>
                    <th>BANNER / INFO</th>
                  </tr>
                </thead>
                <tbody>
                  {visiblePorts.map((p) => {
                    const topCve = p.vulns[0];
                    return (
                      <tr
                        key={p.port}
                        data-selected={activePortObj?.port === p.port}
                        style={{ cursor: 'pointer' }}
                        onClick={() => setSelectedPort(p.port)}
                      >
                        <td style={{ fontWeight: 600 }}>{p.port}</td>
                        <td>{p.service}</td>
                        <td style={{ color: 'var(--amber)' }}>
                          {p.product} {p.version}
                        </td>
                        <td>
                          {topCve ? (
                            <span className="pill pill-critical">
                              {topCve.cvss.toFixed(1)} · {topCve.cve}
                              {p.vulns.length > 1 ? ` +${p.vulns.length - 1}` : ''}
                            </span>
                          ) : (
                            <span className="muted">-</span>
                          )}
                        </td>
                        <td style={{ color: p.status === 'open' ? 'var(--amber)' : 'var(--ink-muted)' }}>{p.status}</td>
                        <td className="muted">{p.method || 'raw-ip'}</td>
                        <td className="muted">{p.rtt_ms ? p.rtt_ms.toFixed(1) : '-'}</td>
                        <td className="muted">{p.ttl || '-'}</td>
                        <td className="secondary truncate" style={{ maxWidth: 280 }}>
                          {p.banner || p.info || '—'}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* Bottom Selected Port CVE & Remediation Drawer (exact sonar.png bottom!) */}
        {activePortObj && (
          <div className="panel" style={{ gap: 8 }}>
            <div className="panel-head-plain">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <span className="mono" style={{ fontWeight: 600 }}>
                  {activePortObj.port}/tcp · {activePortObj.service} · {activePortObj.status}
                </span>
                {activePortObj.version_confidence ? (
                  <span className="pill mono">conf {activePortObj.version_confidence}%</span>
                ) : null}
                {activePortObj.vulns.length > 0 && (
                  <span className="pill pill-critical mono">
                    {activePortObj.vulns.length} CVE · max CVSS{' '}
                    {Math.max(...activePortObj.vulns.map((v) => v.cvss)).toFixed(1)}
                  </span>
                )}
              </div>
              <span className="mono muted" style={{ fontSize: 11.5 }}>
                {activePortObj.product} {activePortObj.version} {activePortObj.banner ? `· ${activePortObj.banner}` : ''}
              </span>
            </div>

            {activePortObj.vulns.length === 0 ? (
              <div className="muted" style={{ fontSize: 12 }}>
                No known CVEs matched this service banner.
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {activePortObj.vulns.map((v, idx) => (
                  <div key={idx} style={{ display: 'flex', flexDirection: 'column', gap: 3, fontSize: 12 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                      <span className={`pill ${severityClass(v.severity)}`}>{v.severity}</span>
                      <span className="pill pill-critical mono">CVSS {v.cvss.toFixed(1)}</span>
                      {v.kev && <span className="pill pill-critical">CISA KEV</span>}
                      {v.epss > 0 && <span className="pill pill-amber mono">EPSS {(v.epss * 100).toFixed(0)}%</span>}
                      {v.match_confidence && v.match_confidence < 70 && (
                        <span className="pill pill-amber">BACKPORT?</span>
                      )}
                      <span className="mono" style={{ fontWeight: 600 }}>
                        {v.cve}
                      </span>
                      {v.affected_range && <span className="mono muted">[{v.affected_range}]</span>}
                      <span className="secondary">{v.summary}</span>
                    </div>
                    {v.recommendation && (
                      <div style={{ color: 'var(--amber)', fontSize: 11.5 }}>
                        Fix: {v.recommendation}
                      </div>
                    )}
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
