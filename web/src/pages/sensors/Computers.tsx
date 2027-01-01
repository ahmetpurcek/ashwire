import { ChevronDown, Plus, Search } from 'lucide-react';
import { useState } from 'react';
import { useConfirm } from '../../components/ConfirmContext';
import { Value } from '../../components/Copyable';
import { LongList } from '../../components/LongList';
import { Pop } from '../../components/Pop';
import { Who } from '../../components/Who';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import { formatBytes, formatNum, formatSince } from '../../lib/format';
import { useDevices } from '../../lib/live';
import type { Listener } from '../../lib/sensors';
import type { AgentHost } from '../../lib/types';
import type { NavKey } from '../../App';
import { AddComputer } from './AddComputer';

const SYSTEM: Record<string, string> = { linux: 'Linux', windows: 'Windows', macos: 'macOS' };

/** Computers with the agent on them: they report their connections and programs themselves. */
export function Computers({ listener: l, agents, host, isAdmin, onGo }: { listener: Listener; agents: AgentHost[]; host: string; isAdmin: boolean; onGo: (page: NavKey, param?: string) => void }) {
  const devices = useDevices(), act = useDeviceActions(), confirm = useConfirm(), [q, setQ] = useState(''), [show, setShow] = useState(''), [add, setAdd] = useState(false), [port, setPort] = useState(String(l.port || 9444)), [secret, setSecret] = useState('');
  const t = q.trim().toLowerCase(), found = agents.filter((a) => !t || [a.hostname, a.ip, a.mac, a.os, a.reported_ip ?? ''].some((s) => s.toLowerCase().includes(t)));
  const list = found.filter((a) => !show || (show === 'on') === a.connected).sort((a, b) => Number(b.connected) - Number(a.connected) || a.hostname.localeCompare(b.hostname, 'en', { numeric: true }));

  async function toggle(close: () => void) {
    if (l.running && !(await confirm({ title: 'Stop listening for computers?', effects: [`${l.connected_agents} connected computer${l.connected_agents === 1 ? '' : 's'} cannot report any more.`, 'They try again by themselves, and come back when you start it.'], confirmLabel: 'Stop listening', danger: l.connected_agents > 0 }))) return;
    close();
    await act.run(() => api.post('/api/sensors/agent-server', { start: !l.running, port: Number(port) || 9444, token: secret.trim() || undefined }), l.running ? 'Ashwire no longer listens for computers' : 'Ashwire listens for computers');
    setSecret('');
  }

  return (
    <section className="panel" aria-label="Computers">
      <header className="tab-head">
        <label className="dash-search">
          <Search size={15} aria-hidden="true" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Name, IP or system" aria-label="Search the computers" spellCheck={false} />
        </label>
        <div className="dash-chips" role="group" aria-label="Show">
          {([['', 'All'], ['on', 'Connected'], ['off', 'Gone']] as const).map(([k, name]) => (
            <button key={k} type="button" className="fchip" aria-pressed={show === k} onClick={() => setShow(k)}>
              {name} <span>{found.filter((a) => !k || (k === 'on') === a.connected).length}</span>
            </button>
          ))}
        </div>
        {isAdmin && (
          <div className="tools-row tab-end">
            <Pop title="The listener" className="btn" wide={360} label={<>{l.running ? `Listening on port ${l.port}` : 'Not listening'} <ChevronDown size={14} aria-hidden="true" /></>}>
              {(close) => (
                <div className="pop-body">
                  <section>
                    <p>Computers with the agent connect here.</p>
                    {l.running ? (
                      <p>
                        Address <Value text={`${host}:${l.port}`} what="The address" />
                        <br />
                        Secret <Value text={l.token} what="The secret" show={`${l.token.slice(0, 12)}…`} />
                      </p>
                    ) : (
                      <>
                        <label className="policy-field">
                          Port
                          <input className="input" type="number" min={1} max={65535} value={port} onChange={(e) => setPort(e.target.value)} />
                        </label>
                        <label className="policy-field">
                          Secret
                          <input className="input" value={secret} onChange={(e) => setSecret(e.target.value)} placeholder="Left empty, the one from before" spellCheck={false} autoComplete="off" />
                        </label>
                      </>
                    )}
                    <button type="button" className={`btn ${l.running ? '' : 'btn-white'}`} onClick={() => void toggle(close)}>
                      {l.running ? 'Stop listening' : 'Start listening'}
                    </button>
                  </section>
                </div>
              )}
            </Pop>
            <button type="button" className="btn btn-white" onClick={() => setAdd(true)}>
              <Plus size={15} aria-hidden="true" />
              Add a computer
            </button>
          </div>
        )}
      </header>
      {(l.refused ?? 0) > 0 && (
        <p className="ward-lost" role="alert">
          {formatNum(l.refused!)} connection{l.refused === 1 ? ' was' : 's were'} turned away: there is room for {formatNum(l.max_agents ?? 0)} computers.
        </p>
      )}
      <div className="bench-table">
        <table className="tbl roomy">
          <thead>
            <tr>
              <th>Computer</th>
              <th>State</th>
              <th>System</th>
              <th>Reports by</th>
              <th>Connections</th>
              <th>Traffic</th>
              <th>Alerts</th>
              <th aria-label="Remove" />
            </tr>
          </thead>
          <tbody>
            <LongList items={list} colSpan={8} step={100}>
              {(a) => (
                <tr key={a.agent_id}>
                  <td>
                    <Who ip={a.ip} sub={(devices.byIp.get(a.ip)?.hostname ?? '').toLowerCase() === a.hostname.toLowerCase() ? a.ip : `${a.hostname}, ${a.ip}`} />
                    {a.reported_ip && a.reported_ip !== a.ip && <small title="Alerts use the address it connects from">says it is {a.reported_ip}</small>}
                  </td>
                  <td>
                    <span className="state" data-s={a.connected ? 'running' : 'past'}>
                      {a.connected ? 'Connected' : 'Gone'}
                    </span>
                    <small>{a.connected ? `${formatNum(a.events_rx)} reports` : `since ${formatSince(a.last_seen)}`}</small>
                  </td>
                  <td>{SYSTEM[a.os.toLowerCase()] ?? a.os}</td>
                  <td>
                    {a.mtls_verified ? 'Certificate' : 'Secret'}
                    <small title={a.cert_serial ? `Serial ${a.cert_serial}` : undefined}>{a.mtls_verified ? a.cert_cn || a.cert_serial : ''}</small>
                    <small>{/^kernel/.test(a.telemetry_mode ?? '') ? 'every program, from the kernel' : 'programs, every few seconds'}</small>
                  </td>
                  <td>
                    {formatNum(a.active_conns)} open
                    <small>{a.listen_ports} ports listen</small>
                  </td>
                  <td>
                    {formatBytes(a.rx_bytes ?? 0)} in
                    <small>{formatBytes(a.tx_bytes ?? 0)} out</small>
                  </td>
                  <td>
                    {a.alerts_raised > 0 ? (
                      <button type="button" className="link" onClick={() => onGo('warden', a.ip)}>
                        {formatNum(a.alerts_raised)}
                      </button>
                    ) : (
                      0
                    )}
                  </td>
                  <td>
                    {isAdmin && !a.connected && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={async () => {
                          if (await confirm({ title: `Remove ${a.hostname} from the list?`, effects: ['Only its entry here goes. Its alerts stay.', 'If the agent still runs there, it comes back when it connects.'], confirmLabel: 'Remove it' }))
                            await act.run(() => api.post('/api/sensors/agents/forget', { agent_id: a.agent_id }), `${a.hostname} is off the list`);
                        }}
                      >
                        Remove
                      </button>
                    )}
                  </td>
                </tr>
              )}
            </LongList>
          </tbody>
        </table>
        {!list.length && (
          <p className="dv-note bench-none">
            {agents.length ? 'No computer matches.' : 'No computer reports in yet. A small program on it tells Ashwire which program opens which connection, also where the traffic itself does not pass here.'}
          </p>
        )}
      </div>
      {add && <AddComputer listener={l} host={host} agents={agents} onClose={() => setAdd(false)} />}
    </section>
  );
}
