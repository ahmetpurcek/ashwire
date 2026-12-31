import { Download, Plus } from 'lucide-react';
import { useState } from 'react';
import type { NavKey } from '../../App';
import { ActionMenu } from '../../components/ActionMenu';
import { useConfirm } from '../../components/ConfirmContext';
import { Code, Value } from '../../components/Copyable';
import { Sheet } from '../../components/Sheet';
import { useDeviceActions } from '../../lib/actions';
import { api, serverNow } from '../../lib/api';
import { formatBytes, formatNum } from '../../lib/format';
import type { Probe } from '../../lib/sensors';
import type { BootstrapTokenResp } from '../../lib/types';
import { Left } from '../../shell/Interventions';

const LINKS = [['tls', 'Encrypted', 'For every probe on another machine'], ['tcp', 'Not encrypted', 'Only inside a tunnel you trust'], ['unix', 'On this computer', 'Through a local socket']] as const;
type Link = (typeof LINKS)[number][0];

function AddProbe({ onClose }: { onClose: () => void }) {
  const act = useDeviceActions(), [line, setLine] = useState<BootstrapTokenResp | null>(null), [f, setF] = useState({ name: '', endpoint: '', token: '', pin: '' }), [link, setLink] = useState<Link>('tls');
  const field = (k: keyof typeof f, label: string, hint: string, note = '') => (
    <label className="policy-field">
      {label}
      <input className="input" value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })} placeholder={hint} spellCheck={false} autoComplete="off" />
      {note && <small>{note}</small>}
    </label>
  );
  const fresh = line && line.expires_at > serverNow();
  return (
    <Sheet title="Add a probe" onClose={onClose} wide>
      <form
        className="steps"
        onSubmit={async (e) => {
          e.preventDefault();
          if (await act.run(() => api.post('/api/sensors/probes', { name: f.name.trim() || 'remote-probe', endpoint: f.endpoint.trim(), token: f.token.trim(), cert_pin: f.pin.trim() || undefined, use_tcp: link !== 'unix', use_tls: link === 'tls' }), 'The probe is added')) onClose();
        }}
      >
        <section>
          <h3>Install it</h3>
          <p className="secondary">On a Linux machine at the other place, best at a mirror port of the switch. Skip this if it runs already.</p>
          <div className="step-row">
            <button type="button" className={`btn ${fresh ? '' : 'btn-white'}`} onClick={() => void act.run(async () => setLine(await api.post<BootstrapTokenResp>('/api/bootstrap/token', { max_uses: 1 })), 'The line is ready')}>
              {line ? 'Make a new line' : 'Make the line to run there'}
            </button>
            {fresh && (
              <p className="secondary">
                Works once, for <Left until={line.expires_at} />
              </p>
            )}
          </div>
          {fresh && <Code text={line.probe_cmd} what="The line" />}
          {fresh && <p className="secondary">At its end it shows the port and the secret for the next step.</p>}
        </section>
        <section>
          <h3>Connect to it</h3>
          <div className="seg" role="group" aria-label="Connection">
            {LINKS.map(([k, t, what]) => (
              <button key={k} type="button" aria-pressed={link === k} title={what} onClick={() => setLink(k)}>
                {t}
              </button>
            ))}
          </div>
          <p className="secondary">{LINKS.find(([k]) => k === link)![2]}.</p>
          <div className="names">
            {field('name', 'Name', 'Branch office')}
            {link === 'unix' ? field('endpoint', 'Socket', '/run/ashwire-probe.sock') : field('endpoint', 'Address and port', '10.0.2.5:9443')}
            {field('token', 'Secret', 'The secret of the probe')}
            {link === 'tls' && field('pin', 'Fingerprint', 'SHA-256 of its certificate', 'Without it, Ashwire trusts whoever answers there. After the first connection it stands in the list.')}
          </div>
        </section>
        <div className="dialog-footer">
          <button type="submit" className="btn btn-white" disabled={!f.endpoint.trim()}>
            Connect
          </button>
        </div>
      </form>
    </Sheet>
  );
}

function Fetch({ probe, onClose, onGo }: { probe: Probe; onClose: () => void; onGo: (page: NavKey, param?: string) => void }) {
  const act = useDeviceActions(), [ip, setIp] = useState(''), [sec, setSec] = useState('30'), [got, setGot] = useState<{ filename: string; packets: number; bytes: number; download_url: string } | null>(null), [busy, setBusy] = useState(false);
  return (
    <Sheet title={`Packets from ${probe.name}`} onClose={onClose}>
      {got ? (
        <div className="steps">
          <p>
            <b>{formatNum(got.packets)} packets</b>, {formatBytes(got.bytes)}. They are kept with the evidence as {got.filename}.
          </p>
          <div className="dialog-footer">
            <a className="btn btn-white" href={got.download_url} download>
              <Download size={14} aria-hidden="true" />
              Download
            </a>
            <button type="button" className="btn" onClick={() => onGo('siphon', 'evidence')}>
              Open in SIPHON
            </button>
          </div>
        </div>
      ) : (
        <form
          className="steps"
          onSubmit={async (e) => {
            e.preventDefault();
            setBusy(true);
            await act.run(async () => setGot(await api.post(`/api/sensors/probes/${probe.id}/pcap`, { ip: ip.trim() || undefined, window_sec: Number(sec) || 30 })), `Packets fetched from ${probe.name}`);
            setBusy(false);
          }}
        >
          <p className="secondary">The probe keeps the last packets it saw. Fetch them to look at what just happened there.</p>
          <div className="names">
            <label className="policy-field">
              Of one device
              <input className="input" autoFocus value={ip} onChange={(e) => setIp(e.target.value)} placeholder="All devices" spellCheck={false} />
            </label>
            <label className="policy-field">
              The last seconds
              <input className="input" type="number" min={1} max={3600} value={sec} onChange={(e) => setSec(e.target.value)} />
            </label>
          </div>
          <div className="dialog-footer">
            <button type="submit" className="btn btn-white" disabled={busy}>
              {busy ? 'Fetching' : 'Fetch the packets'}
            </button>
          </div>
        </form>
      )}
    </Sheet>
  );
}

/** Ashwire's eyes in other places: they look at the traffic there and send what they find. */
export function Probes({ probes, isAdmin, onGo }: { probes: Probe[]; isAdmin: boolean; onGo: (page: NavKey, param?: string) => void }) {
  const act = useDeviceActions(), confirm = useConfirm(), [add, setAdd] = useState(false), [from, setFrom] = useState<Probe | null>(null);
  return (
    <section className="panel" aria-label="Probes">
      <header className="tab-head">
        <p className="secondary">A probe watches a place this computer cannot see, such as another building, and sends its findings here.</p>
        {isAdmin && (
          <button type="button" className="btn btn-white" disabled={probes.length >= 16} title={probes.length >= 16 ? '16 probes is the most' : undefined} onClick={() => setAdd(true)}>
            <Plus size={15} aria-hidden="true" />
            Add a probe
          </button>
        )}
      </header>
      <div className="bench-table">
        <table className="tbl roomy">
          <thead>
            <tr>
              <th>Probe</th>
              <th>State</th>
              <th>Connection</th>
              <th>Packets seen</th>
              <th>Connections</th>
              <th>Devices</th>
              <th>Alerts</th>
              <th aria-label="Actions" />
            </tr>
          </thead>
          <tbody>
            {probes.map((p) => (
              <tr key={p.id}>
                <td>
                  <b>{p.name}</b>
                  <small>{p.endpoint}</small>
                </td>
                <td>
                  <span className="state" data-s={p.connected ? 'running' : 'failed'}>
                    {p.connected ? 'Connected' : 'Not connected'}
                  </span>
                  <small>{p.connected ? `${formatNum(p.events_rx ?? 0)} reports` : p.status}</small>
                </td>
                <td>
                  {!p.use_tcp ? 'On this computer' : p.use_tls ? 'Encrypted' : 'Not encrypted'}
                  {p.cert_fp && (
                    <small>
                      <Value text={p.cert_fp} what="The fingerprint" show={`${p.cert_fp.slice(0, 14)}…`} />
                    </small>
                  )}
                </td>
                <td>{formatNum(p.remote_packets)}</td>
                <td>{formatNum(p.remote_flows ?? 0)}</td>
                <td>{formatNum(p.remote_hosts ?? 0)}</td>
                <td>{formatNum(p.remote_alerts)}</td>
                <td>
                  {isAdmin && (
                    <div className="tools-row row-end">
                      <button type="button" className="btn btn-sm" disabled={!p.connected} onClick={() => setFrom(p)}>
                        Fetch packets
                      </button>
                      <ActionMenu
                        label={`More for ${p.name}`}
                        items={[
                          {
                            label: 'Remove',
                            danger: true,
                            onClick: async () => {
                              if (await confirm({ title: `Remove ${p.name}?`, effects: ['Ashwire no longer sees what happens there. Its alerts stay.', 'The program goes on running at the other place until you stop it there.', 'To add it again you need its secret.'], confirmLabel: 'Remove the probe', danger: true }))
                                await act.run(() => api.del(`/api/sensors/probes/${p.id}`), `${p.name} is removed`);
                            },
                          },
                        ]}
                      />
                    </div>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!probes.length && <p className="dv-note bench-none">No probe yet.</p>}
      </div>
      {add && <AddProbe onClose={() => setAdd(false)} />}
      {from && <Fetch probe={from} onClose={() => setFrom(null)} onGo={onGo} />}
    </section>
  );
}
