import React, { useCallback, useEffect, useState } from 'react';
import * as Tabs from '@radix-ui/react-tabs';
import { Copy, Download, KeyRound, Play, Plus, Server, Square, Trash2 } from 'lucide-react';
import { api } from '../lib/api';
import { copyToClipboard, formatNum, formatUnixTime } from '../lib/format';
import type { BootstrapTokenResp } from '../lib/types';
import { useToast } from '../components/ToastContext';

interface AgentServerInfo {
  running: boolean;
  port: number;
  connected_agents: number;
  total_agents: number;
  events_rx: number;
  alerts_raised: number;
  token: string;
  cert_fp: string;
  status: string;
}

interface AgentHost {
  connected: boolean;
  hostname: string;
  os: string;
  ip: string;
  mac: string;
  active_conns: number;
  listen_ports: number;
  events_rx: number;
  alerts_raised: number;
  last_seen: number;
}

interface FlowStats {
  running: boolean;
  netflow_port: number;
  sflow_port: number;
  flows_v5: number;
  flows_v9: number;
  flows_ipfix: number;
  flows_sflow: number;
  observed_hosts: number;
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
  remote_packets: number;
  remote_alerts: number;
  status: string;
}

export function SensorsPage({ isAdmin }: { isAdmin: boolean }) {
  const { push } = useToast();
  const [tab, setTab] = useState('bootstrap');

  const [agentSrv, setAgentSrv] = useState<AgentServerInfo | null>(null);
  const [agents, setAgents] = useState<AgentHost[]>([]);
  const [agentPort, setAgentPort] = useState('9444');
  const [bootToken, setBootToken] = useState<BootstrapTokenResp | null>(null);

  const [flows, setFlows] = useState<FlowStats | null>(null);
  const [nfPort, setNfPort] = useState('2055');
  const [sfPort, setSfPort] = useState('6343');
  const [snippets, setSnippets] = useState<Array<{ vendor: string; config: string }>>([]);

  const [probes, setProbes] = useState<ProbeItem[]>([]);
  const [pName, setPName] = useState('');
  const [pEndpoint, setPEndpoint] = useState('');
  const [pToken, setPToken] = useState('');

  const loadAll = useCallback(() => {
    api.get<AgentServerInfo>('/api/sensors/agent-server').then(setAgentSrv).catch(() => {});
    api
      .get<{ agents: AgentHost[] }>('/api/sensors/agents')
      .then((r) => setAgents(r.agents || []))
      .catch(() => {});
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

  async function mintBootstrapToken() {
    try {
      const res = await api.post<BootstrapTokenResp>('/api/bootstrap/token', { max_uses: 10 });
      setBootToken(res);
      push('Generated 15-minute enrollment token and 1-click install commands');
    } catch (err) {
      push(err instanceof Error ? err.message : 'Failed to generate token', 'error');
    }
  }

  async function addProbe(e: React.FormEvent) {
    e.preventDefault();
    if (!pEndpoint.trim()) return;
    try {
      await api.post('/api/sensors/probes', {
        name: pName.trim() || 'remote-probe',
        endpoint: pEndpoint.trim(),
        token: pToken.trim(),
        use_tcp: true,
        use_tls: true,
      });
      push('Remote probe added');
      setPName('');
      setPEndpoint('');
      setPToken('');
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Failed to add probe', 'error');
    }
  }

  return (
    <>
      <div className="page-header">
        <div className="page-header-copy">
          <h1>Sensors &amp; 1-click deployment</h1>
          <p className="page-subtitle">
            Deploy standalone Windows/macOS/Linux endpoint agents without compilers, collect router NetFlow/sFlow telemetry, and connect 24/7 remote probes.
          </p>
        </div>
        <div className="page-actions">
          {isAdmin && !bootToken && (
            <button type="button" className="btn btn-primary" onClick={mintBootstrapToken}>
              <KeyRound size={14} strokeWidth={1.5} />
              Generate 1-click install link
            </button>
          )}
        </div>
      </div>

      <Tabs.Root value={tab} onValueChange={setTab}>
        <Tabs.List className="tabs-list">
          <Tabs.Trigger className="tabs-trigger" value="bootstrap">
            1-click installer &amp; agents ({agents.length})
          </Tabs.Trigger>
          <Tabs.Trigger className="tabs-trigger" value="flows">
            Router NetFlow / sFlow
          </Tabs.Trigger>
          <Tabs.Trigger className="tabs-trigger" value="probes">
            Remote 24/7 probes ({probes.length})
          </Tabs.Trigger>
        </Tabs.List>

        <Tabs.Content value="bootstrap" style={{ marginTop: 16, display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div className="grid-2">
            <div className="card">
              <div className="card-head-plain">
                <div>
                  <h2>Endpoint Agent listener (TLS 1.3 + HMAC)</h2>
                  <p className="muted" style={{ fontSize: 12.5 }}>
                    Receives process-level sockets, DNS, and alerts from Windows, macOS, and Linux agents.
                  </p>
                </div>
                <span className={`badge ${agentSrv?.running ? 'badge-signal' : ''}`}>
                  <span className={`dot ${agentSrv?.running ? 'dot-signal' : ''}`} />
                  {agentSrv?.running ? `Listening :${agentSrv.port}` : 'Stopped'}
                </span>
              </div>

              <div className="kv-row">
                <span className="kv-label">Connected / total agents</span>
                <span className="kv-val mono">
                  {agentSrv?.connected_agents ?? 0} / {agentSrv?.total_agents ?? 0}
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-label">Events received</span>
                <span className="kv-val mono">{formatNum(agentSrv?.events_rx ?? 0)}</span>
              </div>
              {agentSrv?.cert_fp && (
                <div className="kv-row">
                  <span className="kv-label">TLS certificate pin</span>
                  <span className="kv-val mono truncate" style={{ maxWidth: 260 }}>
                    {agentSrv.cert_fp}
                  </span>
                </div>
              )}

              {isAdmin && (
                <div className="form-row" style={{ marginTop: 4 }}>
                  <div className="field" style={{ width: 120 }}>
                    <label className="field-label">TCP Port</label>
                    <input
                      className="input mono"
                      value={agentPort}
                      onChange={(e) => setAgentPort(e.target.value)}
                    />
                  </div>
                  <button
                    type="button"
                    className={`btn ${agentSrv?.running ? '' : 'btn-primary'}`}
                    onClick={() =>
                      api
                        .post('/api/sensors/agent-server', {
                          start: !agentSrv?.running,
                          port: Number(agentPort) || 9444,
                        })
                        .then(() => {
                          push(agentSrv?.running ? 'Agent listener stopped' : 'Agent listener started');
                          loadAll();
                        })
                        .catch((err) => push(err.message, 'error'))
                    }
                  >
                    {agentSrv?.running ? <Square size={13} strokeWidth={1.5} /> : <Play size={14} strokeWidth={1.5} />}
                    {agentSrv?.running ? 'Stop listener' : 'Start listener'}
                  </button>
                </div>
              )}
            </div>

            <div className="card">
              <div className="card-head-plain">
                <h2>1-click self-hosted deployment</h2>
                {isAdmin && bootToken && (
                  <button type="button" className="btn btn-sm" onClick={mintBootstrapToken}>
                    Rotate 15-min token
                  </button>
                )}
              </div>
              <p className="muted" style={{ fontSize: 12.5 }}>
                Run one command on any target computer. Ashwire automatically downloads the prebuilt binary, verifies its SHA-256 hash, writes the server pin, and starts reporting.
              </p>

              {bootToken ? (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                  <div>
                    <span className="field-label">Windows PowerShell (no compiler needed)</span>
                    <div className="code-block" style={{ marginTop: 4 }}>
                      <pre>{bootToken.windows_cmd}</pre>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={async () => {
                          await copyToClipboard(bootToken.windows_cmd);
                          push('Copied Windows PowerShell command');
                        }}
                      >
                        <Copy size={13} strokeWidth={1.5} />
                      </button>
                    </div>
                  </div>
                  <div>
                    <span className="field-label">Linux / macOS Agent</span>
                    <div className="code-block" style={{ marginTop: 4 }}>
                      <pre>{bootToken.linux_cmd}</pre>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={async () => {
                          await copyToClipboard(bootToken.linux_cmd);
                          push('Copied Linux/macOS agent command');
                        }}
                      >
                        <Copy size={13} strokeWidth={1.5} />
                      </button>
                    </div>
                  </div>
                  <div>
                    <span className="field-label">Linux 24/7 Remote Probe</span>
                    <div className="code-block" style={{ marginTop: 4 }}>
                      <pre>{bootToken.probe_cmd}</pre>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={async () => {
                          await copyToClipboard(bootToken.probe_cmd);
                          push('Copied probe install command');
                        }}
                      >
                        <Copy size={13} strokeWidth={1.5} />
                      </button>
                    </div>
                  </div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, paddingTop: 4 }}>
                    {[
                      { id: 'windows-setup', label: 'Windows Setup .exe' },
                      { id: 'windows', label: 'Windows Portable .exe' },
                      { id: 'linux', label: 'Linux Agent' },
                      { id: 'linux-headless', label: 'Linux Headless' },
                      { id: 'probe', label: 'Linux Probe' },
                    ].map((dl) => (
                      <a
                        key={dl.id}
                        className="btn btn-sm"
                        href={`/bootstrap/download/${dl.id}?token=${encodeURIComponent(bootToken.token)}`}
                      >
                        <Download size={12} strokeWidth={1.5} />
                        {dl.label}
                      </a>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="callout">
                  <span>
                    Click <strong>Generate 1-click install link</strong> to mint a temporary 15-minute enrollment token and copyable install commands.
                  </span>
                </div>
              )}
            </div>
          </div>

          <div className="card card-flush">
            <div className="card-head">
              <h2>Connected endpoint agents</h2>
              <span className="badge mono">{agents.length}</span>
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Host</th>
                    <th>OS</th>
                    <th>IP / MAC</th>
                    <th>Sockets / Listening</th>
                    <th>Events</th>
                    <th>Last seen</th>
                  </tr>
                </thead>
                <tbody>
                  {agents.length === 0 ? (
                    <tr>
                      <td colSpan={6}>
                        <div className="empty-state">
                          <Server size={18} strokeWidth={1.5} />
                          <span className="empty-state-title">No endpoint agents connected yet</span>
                        </div>
                      </td>
                    </tr>
                  ) : (
                    agents.map((a, i) => (
                      <tr key={i}>
                        <td>
                          <span className={`dot ${a.connected ? 'dot-signal' : ''}`} style={{ marginRight: 8 }} />
                          <span style={{ fontWeight: 500 }}>{a.hostname}</span>
                        </td>
                        <td className="secondary">{a.os}</td>
                        <td className="mono" style={{ fontSize: 12 }}>
                          {a.ip}
                        </td>
                        <td className="mono">
                          {a.active_conns} / {a.listen_ports}
                        </td>
                        <td className="mono">{formatNum(a.events_rx)}</td>
                        <td className="mono muted" style={{ fontSize: 12 }}>
                          {formatUnixTime(a.last_seen)}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </Tabs.Content>

        <Tabs.Content value="flows" style={{ marginTop: 16, display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div className="card">
            <div className="card-head-plain">
              <div>
                <h2>UDP NetFlow v5/v9, IPFIX &amp; sFlow collector</h2>
                <p className="muted" style={{ fontSize: 12.5 }}>
                  Passive whole-LAN visibility without ARP spoofing or endpoint installs — point your router here.
                </p>
              </div>
              <span className={`badge ${flows?.running ? 'badge-signal' : ''}`}>
                <span className={`dot ${flows?.running ? 'dot-signal' : ''}`} />
                {flows?.running ? 'Collecting' : 'Stopped'}
              </span>
            </div>

            {isAdmin && (
              <div className="form-row">
                <div className="field" style={{ width: 150 }}>
                  <label className="field-label">NetFlow / IPFIX UDP</label>
                  <input className="input mono" value={nfPort} onChange={(e) => setNfPort(e.target.value)} />
                </div>
                <div className="field" style={{ width: 150 }}>
                  <label className="field-label">sFlow UDP</label>
                  <input className="input mono" value={sfPort} onChange={(e) => setSfPort(e.target.value)} />
                </div>
                <button
                  type="button"
                  className={`btn ${flows?.running ? '' : 'btn-primary'}`}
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
                  {flows?.running ? 'Stop collector' : 'Start collector'}
                </button>
              </div>
            )}

            <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap', fontSize: 12.5 }} className="mono secondary">
              <span>v5: {flows?.flows_v5 ?? 0}</span>
              <span>v9: {flows?.flows_v9 ?? 0}</span>
              <span>IPFIX: {flows?.flows_ipfix ?? 0}</span>
              <span>sFlow: {flows?.flows_sflow ?? 0}</span>
              <span>Observed hosts: {flows?.observed_hosts ?? 0}</span>
            </div>
          </div>

          <div className="grid-2">
            {snippets.map((s) => (
              <div key={s.vendor} className="card">
                <div className="card-head-plain">
                  <h3>{s.vendor}</h3>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={async () => {
                      await copyToClipboard(s.config);
                      push(`Copied ${s.vendor} snippet`);
                    }}
                  >
                    <Copy size={13} strokeWidth={1.5} />
                    Copy
                  </button>
                </div>
                <div className="code-block">
                  <pre>{s.config}</pre>
                </div>
              </div>
            ))}
          </div>
        </Tabs.Content>

        <Tabs.Content value="probes" style={{ marginTop: 16, display: 'flex', flexDirection: 'column', gap: 14 }}>
          {isAdmin && (
            <form className="card" onSubmit={addProbe}>
              <h2>Connect remote ashwire-probe sensor</h2>
              <div className="form-row">
                <div className="field" style={{ width: 180 }}>
                  <label className="field-label">Sensor name</label>
                  <input
                    className="input"
                    value={pName}
                    onChange={(e) => setPName(e.target.value)}
                    placeholder="branch-office-span"
                  />
                </div>
                <div className="field" style={{ flex: '1 1 220px' }}>
                  <label className="field-label">Endpoint (host:port)</label>
                  <input
                    className="input mono"
                    value={pEndpoint}
                    onChange={(e) => setPEndpoint(e.target.value)}
                    placeholder="10.0.2.5:9443"
                  />
                </div>
                <div className="field" style={{ flex: '1 1 180px' }}>
                  <label className="field-label">Auth token</label>
                  <input
                    className="input mono"
                    value={pToken}
                    onChange={(e) => setPToken(e.target.value)}
                    placeholder="shared secret"
                  />
                </div>
                <button type="submit" className="btn btn-primary" disabled={!pEndpoint.trim()}>
                  <Plus size={14} strokeWidth={1.5} />
                  Add probe
                </button>
              </div>
            </form>
          )}

          <div className="card card-flush">
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Endpoint</th>
                    <th>Status</th>
                    <th className="cell-right">Remote packets</th>
                    <th className="cell-right">Remote alerts</th>
                    {isAdmin && <th className="cell-right">Remove</th>}
                  </tr>
                </thead>
                <tbody>
                  {probes.length === 0 ? (
                    <tr>
                      <td colSpan={isAdmin ? 6 : 5}>
                        <div className="empty-state">
                          <span className="empty-state-title">No remote probes configured</span>
                        </div>
                      </td>
                    </tr>
                  ) : (
                    probes.map((p) => (
                      <tr key={p.id}>
                        <td style={{ fontWeight: 500 }}>{p.name}</td>
                        <td className="mono">{p.endpoint}</td>
                        <td>
                          <span className={`badge ${p.connected ? 'badge-signal' : ''}`}>
                            {p.connected ? 'Connected' : p.status || 'Offline'}
                          </span>
                        </td>
                        <td className="cell-right mono">{formatNum(p.remote_packets)}</td>
                        <td className="cell-right mono">{formatNum(p.remote_alerts)}</td>
                        {isAdmin && (
                          <td className="cell-right">
                            <button
                              type="button"
                              className="btn btn-sm btn-danger-ghost"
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
                              <Trash2 size={13} strokeWidth={1.5} />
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
        </Tabs.Content>
      </Tabs.Root>
    </>
  );
}
