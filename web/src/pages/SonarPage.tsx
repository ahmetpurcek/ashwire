import React, { useCallback, useEffect, useState } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import * as Switch from '@radix-ui/react-switch';
import { ChevronDown, ChevronRight, FileCode2, Play, Plus, ShieldAlert, Upload, X } from 'lucide-react';
import { api } from '../lib/api';
import { severityClass } from '../lib/format';
import type { DeviceItem, DevicesResponse, SonarAuditFinding, SonarTargetDetail, SonarTargetSummary } from '../lib/types';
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

const TIMING_LABELS = ['T0', 'T1', 'T2', 'T3', 'T4', 'T5'];

const SAMPLE_YAML = `id: custom-admin-panel
name: Exposed Admin Debug Endpoint
severity: HIGH
protocol: http
path: /debug/vars
match:
  status: 200
  contains: cmdline
recommendation: Restrict /debug/vars to localhost or disable expvar in production.
`;

export function SonarPage({ isAdmin, initialTarget = '' }: { isAdmin: boolean; initialTarget?: string }) {
  const { push } = useToast();
  const [devices, setDevices] = useState<DeviceItem[]>([]);
  const [checkedIps, setCheckedIps] = useState<string[]>(initialTarget ? [initialTarget] : []);
  const [extraTargets, setExtraTargets] = useState('');

  // Port selection
  const [portPreset, setPortPreset] = useState<'top100' | 'range' | 'custom' | 'all'>('top100');
  const [rangeStart, setRangeStart] = useState('1');
  const [rangeEnd, setRangeEnd] = useState('1024');
  const [customPorts, setCustomPorts] = useState('22,80,443,445,3306,5432,6379,8080');

  // Core toggles
  const [checkMisconfig, setCheckMisconfig] = useState(true);
  const [serviceDetect, setServiceDetect] = useState(true);

  // Full StealthConfig options
  const [advOpen, setAdvOpen] = useState(false);
  const [scanType, setScanType] = useState(1);
  const [timing, setTiming] = useState(3);
  const [sequential, setSequential] = useState(false);
  const [minRate, setMinRate] = useState('');
  const [maxRate, setMaxRate] = useState('');
  const [jitter, setJitter] = useState('');
  const [retransmits, setRetransmits] = useState('');
  const [ttlMin, setTtlMin] = useState('48');
  const [ttlMax, setTtlMax] = useState('128');
  const [decoys, setDecoys] = useState('0');
  const [macSpoof, setMacSpoof] = useState(false);
  const [fragmentIp, setFragmentIp] = useState(false);
  const [adaptiveTimeout, setAdaptiveTimeout] = useState(true);

  // Live scan results & CVE metadata
  const [running, setRunning] = useState(false);
  const [cveInfo, setCveInfo] = useState({
    rules: 0,
    user: 0,
    nvd: 0,
    kev: 0,
    auditCount: 0,
    updating: false,
    updateMsg: '',
  });
  const [summaries, setSummaries] = useState<SonarTargetSummary[]>([]);
  const [selectedIp, setSelectedIp] = useState(initialTarget || '');
  const [detail, setDetail] = useState<SonarTargetDetail | null>(null);
  const [selectedPort, setSelectedPort] = useState<number>(0);
  const [detailTab, setDetailTab] = useState<'all' | 'vuln' | 'findings'>('all');
  const [findings, setFindings] = useState<SonarAuditFinding[]>([]);

  // Custom YAML Probes Modal
  const [probesOpen, setProbesOpen] = useState(false);
  const [probes, setProbes] = useState<Array<{ id: string; name: string; severity: string; protocol: string; path: string; source_file?: string }>>([]);
  const [probeFile, setProbeFile] = useState('custom_check.yaml');
  const [probeYaml, setProbeYaml] = useState(SAMPLE_YAML);
  const [showProbeEditor, setShowProbeEditor] = useState(false);
  const [runningProbes, setRunningProbes] = useState(false);

  const loadProbes = useCallback(() => {
    api
      .get<{ probes: typeof probes }>('/api/sonar/probes')
      .then((r) => setProbes(r.probes || []))
      .catch(() => {});
  }, []);

  const loadFindings = useCallback(() => {
    api
      .get<{ findings: SonarAuditFinding[] }>('/api/sonar/findings')
      .then((r) => setFindings(r.findings || []))
      .catch(() => {});
  }, []);

  useEffect(() => {
    api
      .get<DevicesResponse>('/api/devices')
      .then((r) => setDevices(r.devices || []))
      .catch(() => {});
    loadProbes();
    loadFindings();
  }, [loadProbes, loadFindings]);

  useEffect(() => {
    if (initialTarget) {
      setCheckedIps([initialTarget]);
      setSelectedIp(initialTarget);
    }
  }, [initialTarget]);

  const loadResults = useCallback(() => {
    api
      .get<{
        running: boolean;
        cve_rules?: number;
        cve_user_rules?: number;
        nvd_rules?: number;
        kev_count?: number;
        audit_findings?: number;
        cve_updating?: boolean;
        cve_update_msg?: string;
        targets: SonarTargetSummary[];
      }>('/api/sonar/results')
      .then((r) => {
        setRunning(r.running);
        setCveInfo({
          rules: r.cve_rules ?? 0,
          user: r.cve_user_rules ?? 0,
          nvd: r.nvd_rules ?? 0,
          kev: r.kev_count ?? 0,
          auditCount: r.audit_findings ?? 0,
          updating: Boolean(r.cve_updating),
          updateMsg: r.cve_update_msg || '',
        });
        setSummaries(r.targets || []);
        if (!selectedIp && r.targets?.length) setSelectedIp(r.targets[0].target_ip);
      })
      .catch(() => {});
  }, [selectedIp]);

  const loadTargetDetail = useCallback(() => {
    if (!selectedIp) return;
    api
      .get<SonarTargetDetail>(`/api/sonar/results?ip=${encodeURIComponent(selectedIp)}`)
      .then((d) => {
        setDetail(d);
        if (d.ports.length > 0 && !d.ports.some((p) => p.port === selectedPort)) {
          setSelectedPort(d.ports[0].port);
        }
      })
      .catch(() => {});
  }, [selectedIp, selectedPort]);

  useEffect(() => {
    loadResults();
    const t = window.setInterval(() => {
      loadResults();
      if (running) {
        loadTargetDetail();
        loadFindings();
      }
    }, running ? 1800 : 3500);
    return () => window.clearInterval(t);
  }, [loadResults, loadTargetDetail, loadFindings, running]);

  useEffect(() => {
    loadTargetDetail();
  }, [selectedIp, loadTargetDetail]);

  async function startScan() {
    const allTargets = [...checkedIps, ...extraTargets.split(',').map((s) => s.trim()).filter(Boolean)].join(',');
    if (!allTargets) {
      push('Select at least one device or enter a target IP', 'error');
      return;
    }
    const ports =
      portPreset === 'top100'
        ? 'top100'
        : portPreset === 'range'
          ? `${Math.max(1, Number(rangeStart) || 1)}-${Math.min(65535, Number(rangeEnd) || 1024)}`
          : portPreset === 'all'
            ? '1-65535'
            : customPorts.trim() || 'top100';

    const payload: Record<string, unknown> = {
      targets: allTargets,
      ports,
      type: scanType,
      audit: checkMisconfig,
      service_detect: serviceDetect,
      timing,
      sequential,
      mac_spoof: macSpoof,
      fragment_ip: fragmentIp,
      adaptive_timeout: adaptiveTimeout,
      ttl_min: Number(ttlMin) || 48,
      ttl_max: Number(ttlMax) || 128,
      decoys: Math.max(0, Math.min(16, Number(decoys) || 0)),
    };
    if (minRate.trim()) payload.min_rate = Number(minRate);
    if (maxRate.trim()) payload.max_rate = Number(maxRate);
    if (jitter.trim()) payload.jitter = Number(jitter);
    if (retransmits.trim()) payload.retransmits = Number(retransmits);

    try {
      await api.post('/api/sonar/scan', payload);
      push(`SONAR scan started (${TIMING_LABELS[timing]} · ${SCAN_MODES.find((m) => m.id === scanType)?.label})`);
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
      loadFindings();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Import failed', 'error');
    } finally {
      e.target.value = '';
    }
  }

  async function runYamlProbesNow() {
    setRunningProbes(true);
    try {
      const res = await api.post<{ ok: boolean; findings: number }>('/api/sonar/probes/run', {});
      push(`YAML probes completed: ${res.findings} finding(s)`);
      loadFindings();
      loadResults();
      if (res.findings > 0) setDetailTab('findings');
    } catch (err) {
      push(err instanceof Error ? err.message : 'YAML probe run failed', 'error');
    } finally {
      setRunningProbes(false);
    }
  }

  async function saveYamlProbe(e: React.FormEvent) {
    e.preventDefault();
    if (!probeFile.trim() || !probeYaml.trim()) return;
    try {
      await api.post('/api/sonar/probes', { filename: probeFile.trim(), content: probeYaml });
      push(`Uploaded YAML probe: ${probeFile.trim()}`);
      setShowProbeEditor(false);
      loadProbes();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Probe upload failed', 'error');
    }
  }

  const targetFindings = selectedIp
    ? findings.filter((f) => f.target_ip === selectedIp)
    : findings;
  const visiblePorts = (detail?.ports || []).filter((p) => (detailTab === 'vuln' ? p.vulns.length > 0 : true));
  const activePortObj = visiblePorts.find((p) => p.port === selectedPort) || visiblePorts[0] || null;

  return (
    <div className="console-split">
      {/* LEFT RAIL: Devices + Ports + Audit/Service + Full StealthConfig + Start/Stop */}
      <aside className="console-rail">
        <div className="panel-head-plain">
          <div>
            <div className="panel-title">SONAR</div>
            <div className="muted" style={{ fontSize: 11.5 }}>
              Port, Audit &amp; CVE Scanner
            </div>
          </div>
          <span className={`pill ${running ? 'pill-amber' : ''}`}>
            <span className={`dot ${running ? 'dot-amber' : ''}`} />
            {running ? 'Scanning' : 'Ready'}
          </span>
        </div>

        {/* Devices to Scan */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
          <div className="panel-head-plain">
            <span className="field-label">Devices to Scan ({checkedIps.length})</span>
            <div style={{ display: 'flex', gap: 4 }}>
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                style={{ height: 20, padding: '0 6px', fontSize: 10.5 }}
                onClick={() => setCheckedIps(devices.map((d) => d.ip))}
              >
                All
              </button>
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                style={{ height: 20, padding: '0 6px', fontSize: 10.5 }}
                onClick={() => setCheckedIps([])}
              >
                Clear
              </button>
            </div>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 3, maxHeight: 165, overflowY: 'auto' }}>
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
                  <span className="muted truncate" style={{ fontSize: 11, maxWidth: 105 }}>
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

        {/* Ports to Check */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 7, paddingTop: 6, borderTop: '1px solid var(--border-subtle)' }}>
          <div className="panel-head-plain">
            <span className="field-label">Ports to Check</span>
            <span className="mono muted" style={{ fontSize: 11 }}>
              {portPreset === 'top100'
                ? 'fast · top 100'
                : portPreset === 'range'
                  ? `${rangeStart}–${rangeEnd}`
                  : portPreset}
            </span>
          </div>
          <div className="seg-group" style={{ width: '100%' }}>
            {(
              [
                { id: 'top100', label: 'Top 100' },
                { id: 'range', label: 'Range' },
                { id: 'custom', label: 'List' },
                { id: 'all', label: 'All' },
              ] as const
            ).map((p) => (
              <button
                key={p.id}
                type="button"
                className="seg-btn"
                style={{ flex: 1, padding: '0 6px', fontSize: 11.5 }}
                data-active={portPreset === p.id}
                onClick={() => setPortPreset(p.id)}
              >
                {p.label}
              </button>
            ))}
          </div>
          {portPreset === 'range' && (
            <div className="grid-2" style={{ gap: 6 }}>
              <input
                className="input mono"
                type="number"
                min={1}
                max={65535}
                value={rangeStart}
                onChange={(e) => setRangeStart(e.target.value)}
                placeholder="Start"
              />
              <input
                className="input mono"
                type="number"
                min={1}
                max={65535}
                value={rangeEnd}
                onChange={(e) => setRangeEnd(e.target.value)}
                placeholder="End"
              />
            </div>
          )}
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
          <div className="kv-row">
            <span style={{ fontSize: 12, color: 'var(--ink-secondary)' }}>Service / version banner detection</span>
            <Switch.Root className="switch-root" checked={serviceDetect} onCheckedChange={setServiceDetect}>
              <Switch.Thumb className="switch-thumb" />
            </Switch.Root>
          </div>
        </div>

        {/* Full StealthConfig Advanced Options */}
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
            <span className="mono muted" style={{ fontSize: 10.5 }}>
              {TIMING_LABELS[timing]} · {SCAN_MODES.find((m) => m.id === scanType)?.label.split(' ')[1] || 'TCP'}
            </span>
          </button>

          {advOpen && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8, paddingTop: 6, borderTop: '1px solid var(--border-subtle)' }}>
              <div className="field">
                <span className="field-label">Scan Technique</span>
                <select className="select" value={scanType} onChange={(e) => setScanType(Number(e.target.value))}>
                  {SCAN_MODES.map((m) => (
                    <option key={m.id} value={m.id}>
                      {m.label}
                    </option>
                  ))}
                </select>
              </div>

              <div className="field">
                <span className="field-label">Timing Template</span>
                <div className="seg-group" style={{ width: '100%' }}>
                  {TIMING_LABELS.map((lbl, idx) => (
                    <button
                      key={lbl}
                      type="button"
                      className="seg-btn mono"
                      style={{ flex: 1, height: 24, padding: 0, fontSize: 11 }}
                      data-active={timing === idx}
                      onClick={() => setTiming(idx)}
                    >
                      {lbl}
                    </button>
                  ))}
                </div>
              </div>

              <div className="seg-group" style={{ width: '100%' }}>
                <button
                  type="button"
                  className="seg-btn"
                  style={{ flex: 1, height: 24, fontSize: 11 }}
                  data-active={!sequential}
                  onClick={() => setSequential(false)}
                >
                  Parallel
                </button>
                <button
                  type="button"
                  className="seg-btn"
                  style={{ flex: 1, height: 24, fontSize: 11 }}
                  data-active={sequential}
                  onClick={() => setSequential(true)}
                >
                  Sequential
                </button>
              </div>

              <div className="grid-2" style={{ gap: 6 }}>
                <div className="field">
                  <span className="field-hint">Min PPS</span>
                  <input className="input mono" value={minRate} onChange={(e) => setMinRate(e.target.value)} placeholder="auto" />
                </div>
                <div className="field">
                  <span className="field-hint">Max PPS</span>
                  <input className="input mono" value={maxRate} onChange={(e) => setMaxRate(e.target.value)} placeholder="auto" />
                </div>
                <div className="field">
                  <span className="field-hint">Jitter %</span>
                  <input className="input mono" value={jitter} onChange={(e) => setJitter(e.target.value)} placeholder="0..100" />
                </div>
                <div className="field">
                  <span className="field-hint">Retransmits</span>
                  <input className="input mono" value={retransmits} onChange={(e) => setRetransmits(e.target.value)} placeholder="auto" />
                </div>
                <div className="field">
                  <span className="field-hint">TTL Min / Max</span>
                  <div style={{ display: 'flex', gap: 4 }}>
                    <input className="input mono" value={ttlMin} onChange={(e) => setTtlMin(e.target.value)} />
                    <input className="input mono" value={ttlMax} onChange={(e) => setTtlMax(e.target.value)} />
                  </div>
                </div>
                <div className="field">
                  <span className="field-hint">Decoys (0–16)</span>
                  <input className="input mono" type="number" min={0} max={16} value={decoys} onChange={(e) => setDecoys(e.target.value)} />
                </div>
              </div>

              <div className="kv-row">
                <span style={{ fontSize: 11.5, color: 'var(--ink-secondary)' }}>MAC Spoof</span>
                <Switch.Root className="switch-root" checked={macSpoof} onCheckedChange={setMacSpoof}>
                  <Switch.Thumb className="switch-thumb" />
                </Switch.Root>
              </div>
              <div className="kv-row">
                <span style={{ fontSize: 11.5, color: 'var(--ink-secondary)' }}>IP Fragmentation</span>
                <Switch.Root className="switch-root" checked={fragmentIp} onCheckedChange={setFragmentIp}>
                  <Switch.Thumb className="switch-thumb" />
                </Switch.Root>
              </div>
              <div className="kv-row">
                <span style={{ fontSize: 11.5, color: 'var(--ink-secondary)' }}>Adaptive Timeout</span>
                <Switch.Root className="switch-root" checked={adaptiveTimeout} onCheckedChange={setAdaptiveTimeout}>
                  <Switch.Thumb className="switch-thumb" />
                </Switch.Root>
              </div>
            </div>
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

      {/* RIGHT WORKSPACE: Scan Results + Ports / Audit Findings Table + CVE Remediation Drawer */}
      <section className="console-work">
        <div className="panel" style={{ gap: 8 }}>
          <div className="panel-head-plain">
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <span className="panel-title">Scan Results</span>
              <span className="muted mono" style={{ fontSize: 11.5 }}>
                {summaries.length} targets · {cveInfo.auditCount || findings.length} audit findings
              </span>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
              <span className="mono muted" style={{ fontSize: 11.5 }}>
                CVE DB: {cveInfo.rules + cveInfo.user} + {cveInfo.nvd} NVD ({cveInfo.kev} KEV)
              </span>
              {isAdmin && (
                <>
                  <label className="btn btn-sm" style={{ cursor: 'pointer' }}>
                    <Upload size={12} />
                    Import
                    <input type="file" accept=".xml,.json,.nessus,.gnmap" hidden onChange={importFile} />
                  </label>
                  <button type="button" className="btn btn-sm" onClick={() => setProbesOpen(true)}>
                    <FileCode2 size={12} />
                    Custom Checks ({probes.length})
                  </button>
                  <button
                    type="button"
                    className={`btn btn-sm ${cveInfo.updating ? 'btn-amber' : ''}`}
                    disabled={cveInfo.updating}
                    onClick={() =>
                      api
                        .post('/api/sonar/cve/update')
                        .then(() => {
                          push('CVE / NVD / KEV background update started');
                          loadResults();
                        })
                        .catch((err) => push(err.message, 'error'))
                    }
                  >
                    {cveInfo.updating ? 'Updating CVEs...' : 'Update CVEs'}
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
                          loadTargetDetail();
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

          {cveInfo.updateMsg && (
            <div className="callout callout-amber" style={{ padding: '6px 10px' }}>
              <span className="mono" style={{ fontSize: 11.5 }}>
                {cveInfo.updateMsg}
              </span>
            </div>
          )}

          <div style={{ display: 'flex', flexDirection: 'column', gap: 6, maxHeight: 168, overflowY: 'auto' }}>
            {summaries.length === 0 ? (
              <div className="muted" style={{ fontSize: 12, padding: '6px 2px' }}>
                No scanned targets yet. Choose devices on the left or import an Nmap / Masscan / Nessus scan.
              </div>
            ) : (
              summaries.map((s) => {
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
                        {s.is_scanning ? `scanning ${Math.round(pct)}%` : s.scan_type}
                      </span>
                    </div>
                    <div className="risk-bar-track" style={{ height: 3 }}>
                      <div className="risk-bar-fill" style={{ width: `${pct}%`, background: 'var(--amber)' }} />
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Selected Target Ports OR Active Audit Findings Table */}
        {detail || detailTab === 'findings' ? (
          <div className="panel panel-flush panel-grow">
            <div className="panel-head">
              <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span className="panel-title mono">{detail?.target_ip || 'All Targets'}</span>
                  {detail?.os_guess && (
                    <span className="pill pill-amber">
                      OS: {detail.os_guess} ({detail.os_confidence}%)
                    </span>
                  )}
                  {detail && (
                    <span className={`pill mono ${detail.total_vulns > 0 ? 'pill-critical' : ''}`}>
                      {detail.total_vulns} CVE · max {detail.max_cvss.toFixed(1)}
                    </span>
                  )}
                </div>
                {detail && (
                  <div className="mono muted" style={{ fontSize: 11 }}>
                    open {detail.open_count} · closed {detail.closed_count ?? 0} · filtered {detail.filtered_count ?? 0} ·
                    scanned {detail.total_scanned ?? 0}/{detail.total_target_ports ?? 0}
                    {detail.scan_time_sec ? ` · ${detail.scan_time_sec.toFixed(1)}s` : ''}
                    {detail.actual_pps ? ` · ${Math.round(detail.actual_pps)} pps` : ''}
                  </div>
                )}
              </div>

              <div className="seg-group">
                <button type="button" className="seg-btn" data-active={detailTab === 'all'} onClick={() => setDetailTab('all')}>
                  All Ports ({detail?.ports.length ?? 0})
                </button>
                <button type="button" className="seg-btn" data-active={detailTab === 'vuln'} onClick={() => setDetailTab('vuln')}>
                  Vulnerable ({detail?.ports.filter((p) => p.vulns.length > 0).length ?? 0})
                </button>
                <button
                  type="button"
                  className="seg-btn"
                  data-active={detailTab === 'findings'}
                  onClick={() => {
                    setDetailTab('findings');
                    loadFindings();
                  }}
                >
                  <ShieldAlert size={12} style={{ marginRight: 4 }} />
                  Findings ({targetFindings.length})
                </button>
              </div>
            </div>

            {detailTab === 'findings' ? (
              <div className="table-wrap panel-scroll-body">
                <table className="data-table" style={{ fontSize: 12 }}>
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Target : Port</th>
                      <th>Check / Title</th>
                      <th>Evidence</th>
                      <th>Remediation</th>
                    </tr>
                  </thead>
                  <tbody>
                    {targetFindings.length === 0 ? (
                      <tr>
                        <td colSpan={5}>
                          <div className="empty-state">
                            <span className="empty-state-title">No misconfiguration findings yet</span>
                            <span>
                              Enable &quot;Check misconfigurations&quot; before scanning, or run Custom YAML Probes from the Custom Checks button.
                            </span>
                          </div>
                        </td>
                      </tr>
                    ) : (
                      targetFindings.map((f, idx) => (
                        <tr key={`${f.target_ip}-${f.port}-${f.id}-${idx}`}>
                          <td>
                            <span className={`pill ${severityClass(f.severity)}`}>{f.severity}</span>
                          </td>
                          <td className="mono">
                            {f.target_ip}:{f.port}
                          </td>
                          <td>
                            <div style={{ fontWeight: 600 }}>{f.title}</div>
                            <div className="mono muted" style={{ fontSize: 10.5 }}>
                              {f.id}
                            </div>
                          </td>
                          <td className="mono secondary">{f.evidence || '—'}</td>
                          <td style={{ color: 'var(--amber)', fontSize: 11.5 }}>{f.recommendation || '—'}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="table-wrap panel-scroll-body">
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
                    {visiblePorts.length === 0 ? (
                      <tr>
                        <td colSpan={9}>
                          <div className="empty-state">No ports match this filter.</div>
                        </td>
                      </tr>
                    ) : (
                      visiblePorts.map((p) => {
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
                      })
                    )}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        ) : (
          <div className="panel panel-grow">
            <div className="empty-state" style={{ margin: 'auto' }}>
              <span className="empty-state-title">No target scanned yet</span>
              <span>Select one or more LAN devices on the left and click Start Scan to inspect open ports, OS fingerprints, misconfigurations, and matched CVEs.</span>
            </div>
          </div>
        )}

        {/* Bottom Selected Port CVE & Remediation Drawer */}
        {detailTab !== 'findings' && activePortObj && (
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

      {/* Custom YAML Checks Modal (List + Run Now + Upload New Probe Editor) */}
      <Dialog.Root open={probesOpen} onOpenChange={setProbesOpen}>
        <Dialog.Portal>
          <Dialog.Overlay className="dialog-overlay" />
          <Dialog.Content className="dialog-content" style={{ width: 'min(680px, calc(100vw - 32px))' }}>
            <div className="panel-head-plain">
              <Dialog.Title className="panel-title">
                <FileCode2 size={15} /> Custom YAML Checks ({probes.length})
              </Dialog.Title>
              <Dialog.Close asChild>
                <button type="button" className="btn btn-ghost btn-icon">
                  <X size={14} />
                </button>
              </Dialog.Close>
            </div>

            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <button
                type="button"
                className="btn btn-amber"
                disabled={runningProbes}
                onClick={runYamlProbesNow}
              >
                <Play size={12} />
                {runningProbes ? 'Running YAML Probes...' : 'Run YAML Probes Now'}
              </button>
              <button
                type="button"
                className="btn"
                onClick={() => setShowProbeEditor((v) => !v)}
              >
                <Plus size={12} />
                {showProbeEditor ? 'Hide YAML Editor' : 'Upload New YAML Probe'}
              </button>
            </div>

            {showProbeEditor && (
              <form onSubmit={saveYamlProbe} className="panel" style={{ gap: 8 }}>
                <div className="field">
                  <span className="field-label">Filename (.yaml)</span>
                  <input
                    className="input mono"
                    value={probeFile}
                    onChange={(e) => setProbeFile(e.target.value)}
                    placeholder="my_probe.yaml"
                    required
                  />
                </div>
                <div className="field">
                  <span className="field-label">YAML Probe Definition</span>
                  <textarea
                    className="textarea mono"
                    style={{ minHeight: 150, fontSize: 11.5 }}
                    value={probeYaml}
                    onChange={(e) => setProbeYaml(e.target.value)}
                    required
                  />
                </div>
                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 6 }}>
                  <button type="button" className="btn btn-sm" onClick={() => setShowProbeEditor(false)}>
                    Cancel
                  </button>
                  <button type="submit" className="btn btn-sm btn-white">
                    Save &amp; Reload Probe
                  </button>
                </div>
              </form>
            )}

            <div className="table-wrap" style={{ maxHeight: 280, overflowY: 'auto' }}>
              <table className="data-table" style={{ fontSize: 12 }}>
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Name</th>
                    <th>Severity</th>
                    <th>Proto / Path</th>
                  </tr>
                </thead>
                <tbody>
                  {probes.length === 0 ? (
                    <tr>
                      <td colSpan={4}>
                        <div className="empty-state">No YAML probes loaded yet.</div>
                      </td>
                    </tr>
                  ) : (
                    probes.map((p) => (
                      <tr key={p.id}>
                        <td className="mono">{p.id}</td>
                        <td>{p.name}</td>
                        <td>
                          <span className={`pill ${severityClass(p.severity)}`}>{p.severity}</span>
                        </td>
                        <td className="mono muted">
                          {p.protocol} {p.path}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </div>
  );
}
