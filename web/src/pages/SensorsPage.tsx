import React, { useCallback, useEffect, useState } from 'react';
import * as Switch from '@radix-ui/react-switch';
import { Copy, Download, Plus, RefreshCw, Shield, Trash2 } from 'lucide-react';
import { LongList } from '../components/LongList';
import { api } from '../lib/api';
import { copyToClipboard, formatBytes, formatNum, formatUnixTime } from '../lib/format';
import type { BootstrapTokenResp } from '../lib/types';
import { useToast } from '../components/ToastContext';

interface AgentServerInfo {
  running: boolean;
  port: number;
  mtls_required?: boolean;
  connected_agents: number;
  mtls_agents?: number;
  total_agents: number;
  events_rx: number;
  alerts_raised: number;
  token: string;
  cert_fp: string;
  ca_fp?: string;
  status: string;
}

interface AgentHost {
  agent_id: string;
  reported_ip?: string;
  connected: boolean;
  hostname: string;
  os: string;
  ip: string;
  mac: string;
  mtls_verified?: boolean;
  cert_serial?: string;
  cert_cn?: string;
  telemetry_mode?: string;
  active_conns: number;
  listen_ports: number;
  events_rx: number;
  alerts_raised: number;
  tx_bytes?: number;
  rx_bytes?: number;
  last_seen: number;
}

interface AgentExecItem {
  ts: number;
  hostname: string;
  agent_ip: string;
  pid: number;
  ppid: number;
  proc: string;
  pproc: string;
  user: string;
  exe: string;
  cmdline: string;
  sha256: string;
  suspicious: boolean;
}

interface SensorPkiResp {
  ca: {
    ready: boolean;
    mtls_required: boolean;
    issued_count: number;
    active_count: number;
    revoked_count: number;
    pending_tokens: number;
    ca_fp: string;
    server_fp: string;
  };
  certs: Array<{
    serial: string;
    cn: string;
    issued_at: number;
    expires_at: number;
    revoked: boolean;
    revoked_at: number;
    reason: string;
  }>;
}

interface FlowStats {
  running: boolean;
  netflow_port: number;
  sflow_port: number;
  flows_v5: number;
  flows_v9: number;
  flows_ipfix: number;
  flows_sflow: number;
  flows_ipv6?: number;
  dropped_unauthorized?: number;
  observed_hosts: number;
  allowlist_count?: number;
  allowlist?: string[];
  last_exporter: string;
  status: string;
}

interface ProbeItem {
  id: number;
  name: string;
  endpoint: string;
  connected: boolean;
  use_tcp: boolean;
  use_tls: boolean;
  cert_fp?: string;
  events_rx?: number;
  remote_packets: number;
  remote_alerts: number;
  remote_flows?: number;
  remote_hosts?: number;
  status: string;
}

export function SensorsPage({ isAdmin }: { isAdmin: boolean }) {
  const { push } = useToast();
  const [subTab, setSubTab] = useState<'agents' | 'flows' | 'probes'>('agents');
  const [osTab, setOsTab] = useState<'linux' | 'windows' | 'macos'>('linux');
  const [cmdMode, setCmdMode] = useState<'manual' | 'oneclick'>('manual');
  const [lanIp, setLanIp] = useState('');
  const [keyPin, setKeyPin] = useState('');

  const [agentSrv, setAgentSrv] = useState<AgentServerInfo | null>(null);
  const [agents, setAgents] = useState<AgentHost[]>([]);
  const [execEvents, setExecEvents] = useState<AgentExecItem[]>([]);
  const [pki, setPki] = useState<SensorPkiResp | null>(null);
  const [certCnInput, setCertCnInput] = useState('');
  const [issuedBundle, setIssuedBundle] = useState<{
    cn: string;
    serial: string;
    cert_pem: string;
    key_pem?: string;
    ca_pem: string;
  } | null>(null);
  const [enrollToken, setEnrollToken] = useState('');
  const [agentPort, setAgentPort] = useState('9444');
  const [agentSecret, setAgentSecret] = useState('');
  const [bootToken, setBootToken] = useState<BootstrapTokenResp | null>(null);

  const [flows, setFlows] = useState<FlowStats | null>(null);
  const [nfPort, setNfPort] = useState('2055');
  const [sfPort, setSfPort] = useState('6343');
  const [allowInput, setAllowInput] = useState('');
  const [snippets, setSnippets] = useState<Array<{ vendor: string; config: string }>>([]);

  const [probes, setProbes] = useState<ProbeItem[]>([]);
  const [pName, setPName] = useState('');
  const [pEndpoint, setPEndpoint] = useState('');
  const [pToken, setPToken] = useState('');
  const [pCertPin, setPCertPin] = useState('');
  const [pcapTargetIp, setPcapTargetIp] = useState('');
  const [pcapWindow, setPcapWindow] = useState('30');
  const [pulledPcap, setPulledPcap] = useState<{
    probe: string;
    filename: string;
    packets: number;
    bytes: number;
    download_url: string;
  } | null>(null);

  const loadAll = useCallback(() => {
    api
      .get<{ lan_ip?: string; key_pin?: string }>('/api/system/status')
      .then((s) => {
        if (s.lan_ip) setLanIp(s.lan_ip);
        if (s.key_pin) setKeyPin(s.key_pin);
      })
      .catch(() => {});
    api.get<AgentServerInfo>('/api/sensors/agent-server').then(setAgentSrv).catch(() => {});
    api
      .get<{ agents: AgentHost[] }>('/api/sensors/agents')
      .then((r) => setAgents(r.agents || []))
      .catch(() => {});
    api
      .get<{ events: AgentExecItem[] }>('/api/sensors/agents/events')
      .then((r) => setExecEvents(r.events || []))
      .catch(() => {});
    api.get<SensorPkiResp>('/api/sensors/pki').then(setPki).catch(() => {});
    api.get<FlowStats>('/api/sensors/flows').then(setFlows).catch(() => {});
    api
      .get<{ snippets: typeof snippets }>('/api/sensors/router-snippets')
      .then((r) => setSnippets(r.snippets || []))
      .catch(() => {});
    api
      .get<{ probes: ProbeItem[] }>('/api/sensors/probes')
      .then((r) => setProbes(r.probes || []))
      .catch(() => {});
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  async function mintBootstrap() {
    try {
      const res = await api.post<BootstrapTokenResp>('/api/bootstrap/token', { max_uses: 10 });
      setBootToken(res);
      setCmdMode('oneclick');
      push('Generated 15-minute 1-click install token');
    } catch (err) {
      push(err instanceof Error ? err.message : 'Failed to generate token', 'error');
    }
  }

  const serverHost = lanIp || window.location.hostname;
  const serverAddr = `${serverHost}:${agentSrv?.port || 9444}`;
  const mtlsFlags = pki?.ca.mtls_required ? ' --cert client.pem --key client.key --ca ashwire-sensor-ca.crt' : '';
  const manualCmd =
    osTab === 'windows'
      ? `ashwire-agent.exe --server ${serverAddr} --token ${agentSrv?.token || '<token>'}${mtlsFlags}`
      : osTab === 'macos'
        ? `open -a AshwireAgent --args --server ${serverAddr} --token ${agentSrv?.token || '<token>'}${mtlsFlags}`
        : `./ashwire-agent --server ${serverAddr} --token ${agentSrv?.token || '<token>'}${mtlsFlags}`;

  const oneClickCmd = bootToken
    ? osTab === 'windows'
      ? bootToken.windows_cmd
      : osTab === 'macos'
        ? bootToken.macos_cmd || bootToken.linux_cmd
        : bootToken.linux_cmd
    : '';

  const quickCmd = cmdMode === 'oneclick' && oneClickCmd ? oneClickCmd : manualCmd;

  return (
    <div className="sensors-shell">
      {/* Subnav Ribbon */}
      <div className="subnav-bar">
        <div className="subnav-tabs">
          <button type="button" className="subnav-tab" data-active={subTab === 'agents'} onClick={() => setSubTab('agents')}>
            Device Agents
          </button>
          <button type="button" className="subnav-tab" data-active={subTab === 'flows'} onClick={() => setSubTab('flows')}>
            Router Flows
          </button>
          <button type="button" className="subnav-tab" data-active={subTab === 'probes'} onClick={() => setSubTab('probes')}>
            Remote Probes
          </button>
        </div>
      </div>

      {subTab === 'agents' && (
        <div className="console-split console-split-wide-left">
          <aside className="console-rail">
            <div className="panel-head-plain">
              <div>
                <div className="panel-title">Device Agents</div>
                <div className="muted sensors-sub-desc">
                  Install a lightweight agent on PCs for direct monitoring.
                </div>
              </div>
              <span className={`pill ${agentSrv?.running ? 'pill-signal' : ''}`}>
                {agentSrv?.running ? 'Running' : 'Stopped'}
              </span>
            </div>

            <div className="sensors-field-row">
              <div className="field sensors-port-field">
                <label className="field-label">Port</label>
                <input className="input mono" value={agentPort} onChange={(e) => setAgentPort(e.target.value)} />
              </div>
              <div className="field sensors-secret-field">
                <label className="field-label">Secret</label>
                <input
                  className="input mono"
                  value={agentSecret}
                  onChange={(e) => setAgentSecret(e.target.value)}
                  placeholder="auto-generated"
                />
              </div>
            </div>

            {isAdmin && (
              <div className="sensors-btn-row">
                <button
                  type="button"
                  className={`btn ${agentSrv?.running ? 'btn-ember' : 'btn-white'}`}
                  onClick={() =>
                    api
                      .post('/api/sensors/agent-server', {
                        start: !agentSrv?.running,
                        port: Number(agentPort) || 9444,
                        token: agentSecret.trim() || undefined,
                      })
                      .then(() => {
                        push(agentSrv?.running ? 'Listener stopped' : 'Listener started');
                        loadAll();
                      })
                      .catch((err) => push(err.message, 'error'))
                  }
                >
                  {agentSrv?.running ? 'Stop Listener' : 'Start Listener'}
                </button>
                <button type="button" className="btn btn-amber" onClick={mintBootstrap}>
                  1-Click Installer Link
                </button>
              </div>
            )}

            <div className="sensors-section">
              {agentSrv?.token && (
                <div className="settings-info-box">
                  <div className="kv-row">
                    <span className="kv-label">Agent Server</span>
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm mono"
                      title="Copy server address for Agent GUI"
                      onClick={async () => {
                        await copyToClipboard(serverAddr);
                        push(`Copied ${serverAddr}`);
                      }}
                    >
                      {serverAddr} <Copy size={11} />
                    </button>
                  </div>
                  <div className="kv-row">
                    <span className="kv-label">Secret Token</span>
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm mono"
                      title="Copy secret token for Agent GUI"
                      onClick={async () => {
                        await copyToClipboard(agentSrv.token);
                        push('Secret token copied');
                      }}
                    >
                      {agentSrv.token} <Copy size={11} />
                    </button>
                  </div>
                </div>
              )}

              <div className="panel-head-plain">
                <span className="field-label">Quick Install Command</span>
                <div className="seg-group">
                  <button
                    type="button"
                    className="seg-btn"
                    data-active={cmdMode === 'manual'}
                    onClick={() => setCmdMode('manual')}
                  >
                    Manual CLI
                  </button>
                  <button
                    type="button"
                    className="seg-btn"
                    data-active={cmdMode === 'oneclick'}
                    disabled={!bootToken}
                    title={bootToken ? 'Show 1-click installer command' : 'Click 1-Click Installer Link above first'}
                    onClick={() => setCmdMode('oneclick')}
                  >
                    1-Click
                  </button>
                </div>
              </div>
              <div className="seg-group">
                {(['linux', 'windows', 'macos'] as const).map((os) => (
                  <button
                    key={os}
                    type="button"
                    className="seg-btn"
                    data-active={osTab === os}
                    onClick={() => setOsTab(os)}
                  >
                    {os === 'linux' ? 'Linux' : os === 'windows' ? 'Windows' : 'macOS'}
                  </button>
                ))}
              </div>
              <div className="code-block">
                <pre>{quickCmd}</pre>
              </div>
              {pki?.ca.mtls_required && osTab === 'windows' && (
                <div className="callout callout-amber" style={{ fontSize: 12 }}>
                  Windows agent uses Schannel and does not support client-certificate mTLS yet. Disable{' '}
                  <strong>Enforce mTLS</strong> to connect Windows endpoints (Linux/macOS agents support full mTLS).
                </div>
              )}
              <button
                type="button"
                className="btn sensors-copy-btn"
                onClick={async () => {
                  await copyToClipboard(quickCmd);
                  push('Install command copied');
                }}
              >
                <Copy size={13} />
                Copy Command
              </button>

              {bootToken && (
                <div className="sensors-dl-section">
                  <span className="field-label">Direct Binary Downloads (SHA-256 verified)</span>
                  <div className="sensors-dl-row">
                    {[
                      { id: 'windows-setup', label: 'Windows Agent (.exe)' },
                      { id: 'linux', label: 'Linux Agent' },
                      { id: 'probe', label: 'Linux Probe' },
                    ].map((dl) => (
                      <a
                        key={dl.id}
                        className="btn btn-sm"
                        href={`/bootstrap/download/${dl.id}?token=${encodeURIComponent(bootToken.token)}`}
                      >
                        <Download size={11} />
                        {dl.label}
                      </a>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </aside>

          <section className="console-work" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div className="panel panel-flush">
              <div className="panel-head">
                <span className="panel-title">Connected Devices</span>
                <span className="mono muted sensors-meta-sm">
                  {agentSrv?.connected_agents ?? 0} online · {agentSrv?.mtls_agents ?? 0} mTLS
                </span>
              </div>
              <div className="table-wrap" style={{ maxHeight: 260 }}>
                <table className="data-table data-table-sticky">
                  <thead>
                    <tr>
                      <th>Device &amp; OS</th>
                      <th>Auth &amp; Mode</th>
                      <th>IP / MAC</th>
                      <th>Activity &amp; TX/RX</th>
                      <th className="cell-right">Alerts</th>
                    </tr>
                  </thead>
                  <tbody>
                    {agents.length === 0 ? (
                      <tr>
                        <td colSpan={5}>
                          <div className="empty-state sensors-empty-left">
                            <span className="empty-state-title">No device agents connected yet</span>
                            <span>
                              1. Click Start Listener on the left. 2. Generate a 1-Click Installer Link or issue an mTLS client certificate below.
                            </span>
                          </div>
                        </td>
                      </tr>
                    ) : (
                      agents.map((a, i) => (
                        <tr key={a.agent_id || i}>
                          <td title={`Agent ID: ${a.agent_id}`}>
                            <span className="sensors-host-cell">
                              <span className={`dot ${a.connected ? 'dot-signal' : ''}`} />
                              <strong>{a.hostname}</strong>
                              <span className="muted sensors-meta-sm">({a.os})</span>
                            </span>
                          </td>
                          <td>
                            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                              <span
                                className={`pill ${a.mtls_verified ? 'pill-signal' : ''}`}
                                title={a.cert_serial ? `Serial: ${a.cert_serial}` : 'HMAC-SHA256'}
                              >
                                {a.mtls_verified ? 'mTLS' : 'HMAC'}
                              </span>
                              <span className="mono muted" style={{ fontSize: 12 }}>
                                {a.telemetry_mode || 'proc'}
                              </span>
                            </span>
                          </td>
                          <td className="mono">
                            {a.ip}
                            {a.mac ? <span className="muted"> · {a.mac}</span> : null}
                            {a.reported_ip && a.reported_ip !== a.ip ? (
                              <div className="muted sensors-meta-sm" title="Alerts use the address the agent connects from">
                                reports {a.reported_ip}
                              </div>
                            ) : null}
                          </td>
                          <td className="mono muted sensors-meta-sm">
                            {a.active_conns} conns · {formatNum(a.events_rx)} ev
                            {(a.tx_bytes || a.rx_bytes)
                              ? ` · ↑${formatBytes(a.tx_bytes || 0)} ↓${formatBytes(a.rx_bytes || 0)}`
                              : ''}{' '}
                            · {formatUnixTime(a.last_seen)}
                          </td>
                          <td className="cell-right mono">
                            {a.alerts_raised}
                            {isAdmin && !a.connected && (
                              <button
                                type="button"
                                className="btn btn-sm"
                                style={{ marginLeft: 8 }}
                                title="Remove the record of a device that is gone"
                                onClick={async () => {
                                  try {
                                    await api.post('/api/sensors/agents/forget', { agent_id: a.agent_id });
                                    setAgents((cur) => cur.filter((x) => x.agent_id !== a.agent_id));
                                  } catch (e) {
                                    push(e instanceof Error ? e.message : 'Could not remove the record', 'error');
                                  }
                                }}
                              >
                                Remove
                              </button>
                            )}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Faz 3: Persistent Local CA & Per-Agent mTLS Certificate Management */}
            <div className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div className="panel-head-plain" style={{ flexWrap: 'wrap', gap: 8 }}>
                <div>
                  <div className="panel-title" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                    <Shield size={14} strokeWidth={1.6} aria-hidden="true" />
                    Persistent Local CA &amp; mTLS Certificates
                  </div>
                  <div className="mono muted" style={{ fontSize: 12 }}>
                    CA: {pki?.ca.ca_fp ? `${pki.ca.ca_fp.slice(0, 20)}…` : 'initializing'} · Active: {pki?.ca.active_count ?? 0} · Revoked: {pki?.ca.revoked_count ?? 0}
                  </div>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <a className="btn btn-sm" href="/api/sensors/pki/ca.crt" download="ashwire-sensor-ca.crt">
                    <Download size={12} /> Sensor CA (.crt)
                  </a>
                  {isAdmin && (
                    <>
                      <span style={{ fontSize: 12 }}>Enforce mTLS</span>
                      <Switch.Root
                        className="switch-root"
                        checked={Boolean(pki?.ca.mtls_required)}
                      onCheckedChange={(checked) =>
                        api
                          .post('/api/sensors/pki/config', { mtls_required: checked })
                          .then(() => {
                            push(checked ? 'mTLS enforcement enabled' : 'mTLS set to optional');
                            loadAll();
                          })
                          .catch((err) => push(err.message, 'error'))
                      }
                    >
                      <Switch.Thumb className="switch-thumb" />
                    </Switch.Root>
                    </>
                  )}
                </div>
              </div>

              {isAdmin && (
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
                  <input
                    className="input mono"
                    style={{ width: 220 }}
                    value={certCnInput}
                    onChange={(e) => setCertCnInput(e.target.value)}
                    placeholder="Agent hostname / CN (e.g. prod-01)"
                    aria-label="Agent certificate CN"
                  />
                  <button
                    type="button"
                    className="btn btn-sm btn-white"
                    onClick={async () => {
                      try {
                        const res = await api.post<{
                          cn: string;
                          serial: string;
                          cert_pem: string;
                          key_pem?: string;
                          ca_pem: string;
                        }>('/api/sensors/pki/enroll', { cn: certCnInput.trim() || 'agent-node' });
                        setIssuedBundle(res);
                        setCertCnInput('');
                        push(`Issued mTLS cert for ${res.cn} (${res.serial.slice(0, 12)}…)`);
                        loadAll();
                      } catch (err) {
                        push(err instanceof Error ? err.message : 'Cert issuance failed', 'error');
                      }
                    }}
                  >
                    Issue Client Cert
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={async () => {
                      try {
                        const res = await api.post<{ token: string; label: string }>('/api/sensors/pki/token', {
                          label: certCnInput.trim() || 'agent-node',
                          ttl_sec: 900,
                        });
                        setEnrollToken(res.token);
                        push(`Minted 15-min one-time enrollment token for ${res.label}`);
                        loadAll();
                      } catch (err) {
                        push(err instanceof Error ? err.message : 'Token mint failed', 'error');
                      }
                    }}
                  >
                    Mint 1-Time CSR Token
                  </button>
                </div>
              )}

              {enrollToken && (
                <div className="settings-info-box" style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <div className="kv-row">
                    <span className="kv-label">1-Time Enrollment Token</span>
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm mono"
                      onClick={async () => {
                        await copyToClipboard(enrollToken);
                        push('Enrollment token copied');
                      }}
                    >
                      {enrollToken} <Copy size={11} />
                    </button>
                  </div>
                  <div className="kv-row" style={{ gap: 8 }}>
                    <span className="kv-label">Self-Enroll CLI</span>
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm mono"
                      onClick={async () => {
                        const cmd = `curl -kfsS${keyPin ? ` --pinnedpubkey '${keyPin}'` : ''} -X POST ${window.location.origin}/api/sensors/pki/enroll -H 'Content-Type: application/json' -d '{"enroll_token":"${enrollToken}"}'`;
                        await copyToClipboard(cmd);
                        push('Self-enroll curl command copied');
                      }}
                    >
                      Copy curl enroll cmd <Copy size={11} />
                    </button>
                  </div>
                </div>
              )}

              {issuedBundle && (
                <div className="settings-info-box" style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <div className="kv-row">
                    <span className="kv-label">Issued Bundle ({issuedBundle.cn} · {issuedBundle.serial})</span>
                    <div style={{ display: 'flex', gap: 6 }}>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={async () => {
                          await copyToClipboard(issuedBundle.cert_pem);
                          push('Client cert PEM copied');
                        }}
                      >
                        <Copy size={11} /> cert.pem
                      </button>
                      {issuedBundle.key_pem && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={async () => {
                            await copyToClipboard(issuedBundle.key_pem!);
                            push('Client private key PEM copied');
                          }}
                        >
                          <Copy size={11} /> key.pem
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={async () => {
                          await copyToClipboard(issuedBundle.ca_pem);
                          push('Local CA PEM copied');
                        }}
                      >
                        <Copy size={11} /> ca.pem
                      </button>
                    </div>
                  </div>
                </div>
              )}

              {(pki?.certs || []).length > 0 && (
                <div className="table-wrap" style={{ maxHeight: 190 }}>
                  <table className="data-table data-table-sticky">
                    <thead>
                      <tr>
                        <th>Agent CN</th>
                        <th>Serial</th>
                        <th>Issued</th>
                        <th>Status</th>
                        {isAdmin && <th className="cell-right">Action</th>}
                      </tr>
                    </thead>
                    <tbody>
                      <LongList items={pki?.certs || []} colSpan={isAdmin ? 5 : 4}>
{(c) => (
                        <tr key={c.serial}>
                          <td className="mono">{c.cn}</td>
                          <td className="mono muted">{c.serial.slice(0, 16)}…</td>
                          <td className="mono muted">{formatUnixTime(c.issued_at)}</td>
                          <td>
                            <span className={`pill ${c.revoked ? 'pill-critical' : 'pill-signal'}`}>
                              {c.revoked ? 'Revoked' : 'Active'}
                            </span>
                          </td>
                          {isAdmin && (
                            <td className="cell-right">
                              {!c.revoked && (
                                <button
                                  type="button"
                                  className="btn btn-sm btn-ember"
                                  onClick={() =>
                                    api
                                      .post('/api/sensors/pki/revoke', { target: c.serial, reason: 'Revoked from console' })
                                      .then(() => {
                                        push(`Revoked certificate for ${c.cn}`);
                                        loadAll();
                                      })
                                      .catch((err) => push(err.message, 'error'))
                                  }
                                >
                                  Revoke
                                </button>
                              )}
                            </td>
                          )}
                        </tr>
                      )}
</LongList>
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            {/* Faz 3: Live Kernel / Process Exec Telemetry */}
            <div className="panel panel-flush">
              <div className="panel-head">
                <span className="panel-title">Endpoint Process Execution Telemetry ({execEvents.length})</span>
                <button type="button" className="btn btn-sm btn-ghost" onClick={loadAll}>
                  <RefreshCw size={12} /> Refresh
                </button>
              </div>
              <div className="table-wrap" style={{ maxHeight: 220 }}>
                <table className="data-table data-table-sticky">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Host</th>
                      <th>Process Tree</th>
                      <th>Command Line</th>
                      <th>Binary SHA-256</th>
                    </tr>
                  </thead>
                  <tbody>
                    {execEvents.length === 0 ? (
                      <tr>
                        <td colSpan={5}>
                          <div className="empty-state">No kernel process execution events received yet</div>
                        </td>
                      </tr>
                    ) : (
                      execEvents.map((ev, idx) => (
                        <tr key={idx}>
                          <td className="mono muted">{formatUnixTime(ev.ts)}</td>
                          <td className="mono">{ev.hostname || ev.agent_ip}</td>
                          <td className="mono">
                            {ev.pproc ? `${ev.pproc}(${ev.ppid}) → ` : ''}
                            <strong>{ev.proc}</strong>({ev.pid})
                            {ev.suspicious && (
                              <span className="pill pill-critical" style={{ marginLeft: 6, fontSize: 12 }}>
                                SUSPICIOUS
                              </span>
                            )}
                          </td>
                          <td className="mono muted" style={{ maxWidth: 280, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                            {ev.cmdline || ev.exe || '—'}
                          </td>
                          <td className="mono muted">{ev.sha256 ? `${ev.sha256.slice(0, 16)}…` : '—'}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </section>
        </div>
      )}

      {subTab === 'flows' && (
        <div className="console-split">
          <aside className="console-rail">
            <div className="panel-head-plain">
              <span className="panel-title">NetFlow / sFlow</span>
              <span className={`pill ${flows?.running ? 'pill-signal' : ''}`}>
                {flows?.running ? 'Running' : 'Stopped'}
              </span>
            </div>
            <p className="muted sensors-desc">
              Passive whole-LAN visibility via router flow export (NetFlow v5/v9, IPFIX, sFlow).
            </p>
            <div className="grid-2">
              <div className="field">
                <label className="field-label">NetFlow UDP</label>
                <input className="input mono" value={nfPort} onChange={(e) => setNfPort(e.target.value)} />
              </div>
              <div className="field">
                <label className="field-label">sFlow UDP</label>
                <input className="input mono" value={sfPort} onChange={(e) => setSfPort(e.target.value)} />
              </div>
            </div>
            {isAdmin && (
              <button
                type="button"
                className={`btn ${flows?.running ? 'btn-ember' : 'btn-white'}`}
                onClick={() =>
                  api
                    .post('/api/sensors/flows', {
                      start: !flows?.running,
                      netflow_port: Number(nfPort) || 2055,
                      sflow_port: Number(sfPort) || 6343,
                    })
                    .then(() => {
                      push(flows?.running ? 'Flow collector stopped' : 'Flow collector started');
                      loadAll();
                    })
                    .catch((err) => push(err.message, 'error'))
                }
              >
                {flows?.running ? 'Stop Collector' : 'Start Collector'}
              </button>
            )}
            <div className="sensors-stats-box">
              <div className="kv-row">
                <span className="kv-label">Flows v5 / v9 / IPFIX / sFlow</span>
                <span className="kv-val mono">
                  {flows?.flows_v5 ?? 0} / {flows?.flows_v9 ?? 0} / {flows?.flows_ipfix ?? 0} / {flows?.flows_sflow ?? 0}
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-label">IPv6 Flows · Dropped Unauth</span>
                <span className="kv-val mono">
                  {flows?.flows_ipv6 ?? 0} · {flows?.dropped_unauthorized ?? 0}
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-label">Observed Hosts</span>
                <span className="kv-val mono">{flows?.observed_hosts ?? 0}</span>
              </div>
            </div>

            {/* Faz 3: Authorized Exporter IP/CIDR Allowlist */}
            <div className="sensors-section" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <div className="panel-head-plain">
                <span className="field-label">Authorized Exporter Allowlist</span>
                <span className="mono muted" style={{ fontSize: 12 }}>
                  {(flows?.allowlist?.length ?? 0) === 0 ? 'Any router' : `${flows?.allowlist?.length} allowed`}
                </span>
              </div>
              {isAdmin && (
                <form
                  style={{ display: 'flex', gap: 6 }}
                  onSubmit={async (e) => {
                    e.preventDefault();
                    if (!allowInput.trim()) return;
                    try {
                      await api.post('/api/sensors/flows/allowlist', { entry: allowInput.trim() });
                      push(`Authorized exporter ${allowInput.trim()}`);
                      setAllowInput('');
                      loadAll();
                    } catch (err) {
                      push(err instanceof Error ? err.message : 'Invalid IP or CIDR', 'error');
                    }
                  }}
                >
                  <input
                    className="input mono"
                    value={allowInput}
                    onChange={(e) => setAllowInput(e.target.value)}
                    placeholder="192.168.1.1 or fd00::/64"
                    aria-label="Authorized flow exporter IP or CIDR"
                  />
                  <button type="submit" className="btn btn-sm">Allow</button>
                </form>
              )}
              {(flows?.allowlist || []).length > 0 && (
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                  {(flows?.allowlist || []).map((entry) => (
                    <span key={entry} className="chip mono" style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                      {entry}
                      {isAdmin && (
                        <button
                          type="button"
                          aria-label={`Remove exporter ${entry}`}
                          style={{ background: 'none', border: 'none', color: 'inherit', cursor: 'pointer', padding: 0 }}
                          onClick={() =>
                            api
                              .del(`/api/sensors/flows/allowlist?entry=${encodeURIComponent(entry)}`)
                              .then(() => {
                                push(`Removed ${entry}`);
                                loadAll();
                              })
                              .catch((err) => push(err.message, 'error'))
                          }
                        >
                          ×
                        </button>
                      )}
                    </span>
                  ))}
                </div>
              )}
            </div>
          </aside>

          <section className="console-work">
            <div className="grid-2">
              {snippets.map((s) => (
                <div key={s.vendor} className="panel">
                  <div className="panel-head-plain">
                    <span className="panel-title">{s.vendor}</span>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={async () => {
                        await copyToClipboard(s.config);
                        push(`Copied ${s.vendor} snippet`);
                      }}
                    >
                      <Copy size={12} /> Copy
                    </button>
                  </div>
                  <div className="code-block">
                    <pre>{s.config}</pre>
                  </div>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}

      {subTab === 'probes' && (
        <div className="console-split">
          <aside className="console-rail">
            <span className="panel-title">Add Remote 24/7 Probe</span>
            <p className="muted sensors-desc">
              Connect standalone Linux `ashwire-probe` sensors over TLS + HMAC.
            </p>
            <form
              className="sensors-probe-form"
              onSubmit={async (e) => {
                e.preventDefault();
                if (!pEndpoint.trim()) return;
                try {
                  await api.post('/api/sensors/probes', {
                    name: pName.trim() || 'remote-probe',
                    endpoint: pEndpoint.trim(),
                    token: pToken.trim(),
                    cert_pin: pCertPin.trim() || undefined,
                    use_tcp: true,
                    use_tls: true,
                  });
                  setPName('');
                  setPEndpoint('');
                  setPToken('');
                  setPCertPin('');
                  push('Remote probe added');
                  loadAll();
                } catch (err) {
                  push(err instanceof Error ? err.message : 'Failed to add probe', 'error');
                }
              }}
            >
              <input className="input" value={pName} onChange={(e) => setPName(e.target.value)} placeholder="Sensor name" />
              <input className="input mono" value={pEndpoint} onChange={(e) => setPEndpoint(e.target.value)} placeholder="10.0.2.5:9443" />
              <input className="input mono" value={pToken} onChange={(e) => setPToken(e.target.value)} placeholder="Auth token" />
              <input className="input mono" value={pCertPin} onChange={(e) => setPCertPin(e.target.value)} placeholder="TLS SHA-256 cert pin (optional)" />
              <button type="submit" className="btn btn-white" disabled={!isAdmin || !pEndpoint.trim()}>
                <Plus size={13} /> Add Probe
              </button>
            </form>
            {isAdmin && (
              <div className="sensors-section" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <div className="panel-head-plain">
                  <span className="field-label">1-Click Probe Install</span>
                  <button type="button" className="btn btn-sm btn-amber" onClick={mintBootstrap}>
                    {bootToken ? 'Regenerate Token' : 'Generate Link'}
                  </button>
                </div>
                {bootToken && (
                  <>
                    <div className="code-block">
                      <pre>{bootToken.probe_cmd}</pre>
                    </div>
                    <button
                      type="button"
                      className="btn btn-sm sensors-copy-btn"
                      onClick={async () => {
                        await copyToClipboard(bootToken.probe_cmd);
                        push('Probe install command copied');
                      }}
                    >
                      <Copy size={12} /> Copy Probe Command
                    </button>
                  </>
                )}
              </div>
            )}
          </aside>

          <section className="console-work">
            <div className="panel panel-flush panel-grow">
              <div className="panel-head" style={{ flexWrap: 'wrap', gap: 8 }}>
                <span className="panel-title">Remote Probes ({probes.length})</span>
                {isAdmin && (
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                    <input
                      className="input mono"
                      style={{ width: 150 }}
                      value={pcapTargetIp}
                      onChange={(e) => setPcapTargetIp(e.target.value)}
                      placeholder="PCAP IP (optional)"
                      aria-label="Remote Flight Recorder target IP"
                    />
                    <input
                      className="input mono"
                      style={{ width: 64 }}
                      value={pcapWindow}
                      onChange={(e) => setPcapWindow(e.target.value)}
                      placeholder="30s"
                      aria-label="Remote Flight Recorder window seconds"
                    />
                  </div>
                )}
              </div>
              {pulledPcap && (
                <div style={{ padding: '10px 14px', borderBottom: '1px solid rgba(255,255,255,0.08)', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                  <span className="mono" style={{ fontSize: 12 }}>
                    Flight Recorder PCAP from <strong>{pulledPcap.probe}</strong>: {pulledPcap.filename} ({pulledPcap.packets} pkts · {formatBytes(pulledPcap.bytes)})
                  </span>
                  <a className="btn btn-sm btn-white" href={pulledPcap.download_url}>
                    <Download size={12} /> Download PCAP
                  </a>
                </div>
              )}
              <div className="table-wrap panel-scroll-body">
                <table className="data-table data-table-sticky">
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Endpoint</th>
                      <th>Status</th>
                      <th className="cell-right">Packets</th>
                      <th className="cell-right">Flows</th>
                      <th className="cell-right">Alerts</th>
                      {isAdmin && <th className="cell-right">Actions</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {probes.length === 0 ? (
                      <tr>
                        <td colSpan={isAdmin ? 7 : 6}>
                          <div className="empty-state sensors-empty-left">
                            <span className="empty-state-title">No remote probes configured</span>
                            <span>Add a remote `ashwire-probe` endpoint on the left to stream packets and alerts over TLS.</span>
                          </div>
                        </td>
                      </tr>
                    ) : (
                      probes.map((p) => (
                        <tr key={p.id}>
                          <td className="sensors-probe-name">
                            {p.name}
                            {p.cert_fp && (
                              <div className="mono muted" style={{ fontSize: 12 }} title={`SHA-256 TLS FP: ${p.cert_fp}`}>
                                FP {p.cert_fp.slice(0, 12)}…
                              </div>
                            )}
                          </td>
                          <td className="mono">{p.endpoint}</td>
                          <td>
                            <span className={`pill ${p.connected ? 'pill-signal' : ''}`}>
                              {p.connected ? 'Connected' : p.status || 'Offline'}
                            </span>
                          </td>
                          <td className="cell-right mono">{formatNum(p.remote_packets)}</td>
                          <td className="cell-right mono">{formatNum(p.remote_flows ?? 0)}</td>
                          <td className="cell-right mono">{formatNum(p.remote_alerts)}</td>
                          {isAdmin && (
                            <td className="cell-right" style={{ whiteSpace: 'nowrap' }}>
                              <button
                                type="button"
                                className="btn btn-sm"
                                disabled={!p.connected}
                                style={{ marginRight: 6 }}
                                title="Pull live Flight Recorder PCAP from this remote probe"
                                onClick={async () => {
                                  try {
                                    const res = await api.post<{
                                      filename: string;
                                      packets: number;
                                      bytes: number;
                                      download_url: string;
                                    }>(`/api/sensors/probes/${p.id}/pcap`, {
                                      ip: pcapTargetIp.trim() || undefined,
                                      window_sec: Number(pcapWindow) || 30,
                                    });
                                    setPulledPcap({ probe: p.name, ...res });
                                    push(`Pulled ${res.packets} packets from ${p.name}`);
                                  } catch (err) {
                                    push(err instanceof Error ? err.message : 'Remote PCAP pull failed', 'error');
                                  }
                                }}
                              >
                                <Download size={12} /> Pull PCAP
                              </button>
                              <button
                                type="button"
                                className="btn btn-sm btn-ember"
                                onClick={() =>
                                  api
                                    .del(`/api/sensors/probes/${p.id}`)
                                    .then(() => {
                                      push('Probe removed');
                                      loadAll();
                                    })
                                    .catch((err) => push(err.message, 'error'))
                                }
                              >
                                <Trash2 size={12} />
                              </button>
                            </td>
                          )}
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
