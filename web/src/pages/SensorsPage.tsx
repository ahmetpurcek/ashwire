import React, { useCallback, useEffect, useState } from 'react';
import { Copy, Download, Plus, Trash2 } from 'lucide-react';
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
  const [subTab, setSubTab] = useState<'agents' | 'flows' | 'probes'>('agents');
  const [osTab, setOsTab] = useState<'linux' | 'windows' | 'macos'>('linux');
  const [cmdMode, setCmdMode] = useState<'manual' | 'oneclick'>('manual');
  const [lanIp, setLanIp] = useState('');

  const [agentSrv, setAgentSrv] = useState<AgentServerInfo | null>(null);
  const [agents, setAgents] = useState<AgentHost[]>([]);
  const [agentPort, setAgentPort] = useState('9444');
  const [agentSecret, setAgentSecret] = useState('');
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
    api
      .get<{ lan_ip?: string }>('/api/system/status')
      .then((s) => {
        if (s.lan_ip) setLanIp(s.lan_ip);
      })
      .catch(() => {});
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
  const manualCmd =
    osTab === 'windows'
      ? `ashwire-agent.exe --server ${serverAddr} --token ${agentSrv?.token || '<token>'}`
      : osTab === 'macos'
        ? `open -a AshwireAgent --args --server ${serverAddr} --token ${agentSrv?.token || '<token>'}`
        : `./ashwire-agent --server ${serverAddr} --token ${agentSrv?.token || '<token>'}`;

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
                      { id: 'macos', label: 'macOS Agent (.dmg)' },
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

          <section className="console-work">
            <div className="panel panel-flush panel-grow">
              <div className="panel-head">
                <span className="panel-title">Connected Devices</span>
                <span className="mono muted sensors-meta-sm">
                  {agentSrv?.connected_agents ?? 0} online
                </span>
              </div>
              <div className="table-wrap panel-scroll-body">
                <table className="data-table data-table-sticky">
                  <thead>
                    <tr>
                      <th>Device &amp; OS</th>
                      <th>IP Address</th>
                      <th>MAC Address</th>
                      <th>Activity</th>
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
                              1. Click Start Listener on the left. 2. Generate a 1-Click Installer Link or copy the command and run it on any PC you want to monitor.
                            </span>
                          </div>
                        </td>
                      </tr>
                    ) : (
                      agents.map((a, i) => (
                        <tr key={i}>
                          <td>
                            <span className="sensors-host-cell">
                              <span className={`dot ${a.connected ? 'dot-signal' : ''}`} />
                              <strong>{a.hostname}</strong>
                              <span className="muted sensors-meta-sm">({a.os})</span>
                            </span>
                          </td>
                          <td className="mono">{a.ip}</td>
                          <td className="mono muted">{a.mac || '—'}</td>
                          <td className="mono muted sensors-meta-sm">
                            {a.active_conns} conns · {formatNum(a.events_rx)} ev · {formatUnixTime(a.last_seen)}
                          </td>
                          <td className="cell-right mono">{a.alerts_raised}</td>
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
                <span className="kv-label">Observed Hosts</span>
                <span className="kv-val mono">{flows?.observed_hosts ?? 0}</span>
              </div>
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
                    use_tcp: true,
                    use_tls: true,
                  });
                  setPName('');
                  setPEndpoint('');
                  setPToken('');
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
              <button type="submit" className="btn btn-white" disabled={!isAdmin || !pEndpoint.trim()}>
                <Plus size={13} /> Add Probe
              </button>
            </form>
            {bootToken && (
              <div className="sensors-section">
                <span className="field-label">1-Click Probe Install</span>
                <div className="code-block">
                  <pre>{bootToken.probe_cmd}</pre>
                </div>
              </div>
            )}
          </aside>

          <section className="console-work">
            <div className="panel panel-flush panel-grow">
              <div className="panel-head">
                <span className="panel-title">Remote Probes ({probes.length})</span>
              </div>
              <div className="table-wrap panel-scroll-body">
                <table className="data-table data-table-sticky">
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Endpoint</th>
                      <th>Status</th>
                      <th className="cell-right">Packets</th>
                      <th className="cell-right">Alerts</th>
                      {isAdmin && <th className="cell-right">Remove</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {probes.length === 0 ? (
                      <tr>
                        <td colSpan={isAdmin ? 6 : 5}>
                          <div className="empty-state sensors-empty-left">
                            <span className="empty-state-title">No remote probes configured</span>
                            <span>Add a remote `ashwire-probe` endpoint on the left to stream packets and alerts over TLS.</span>
                          </div>
                        </td>
                      </tr>
                    ) : (
                      probes.map((p) => (
                        <tr key={p.id}>
                          <td className="sensors-probe-name">{p.name}</td>
                          <td className="mono">{p.endpoint}</td>
                          <td>
                            <span className={`pill ${p.connected ? 'pill-signal' : ''}`}>
                              {p.connected ? 'Connected' : p.status || 'Offline'}
                            </span>
                          </td>
                          <td className="cell-right mono">{formatNum(p.remote_packets)}</td>
                          <td className="cell-right mono">{formatNum(p.remote_alerts)}</td>
                          {isAdmin && (
                            <td className="cell-right">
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
