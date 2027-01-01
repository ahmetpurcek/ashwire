import { Plus } from 'lucide-react';
import { useState } from 'react';
import { ActionMenu } from '../../components/ActionMenu';
import { useConfirm } from '../../components/ConfirmContext';
import { Sheet } from '../../components/Sheet';
import { useToast } from '../../components/ToastContext';
import { Who } from '../../components/Who';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import { formatUnixTime } from '../../lib/format';
import { SWITCH_KINDS, type ClosedPort, type NetSwitch, type SwitchKind } from '../../lib/sensors';

const EMPTY = { id: 0, kind: 'snmp3' as SwitchKind, name: '', host: '', port: 0, user: '', site: '', sha256: false, automatic: false, pin: '', secret: '', secret2: '' };

function AddSwitch({ had, onClose, reload }: { had?: NetSwitch; onClose: () => void; reload: () => void }) {
  const act = useDeviceActions(), confirm = useConfirm(), { push } = useToast(), [s, setS] = useState({ ...EMPTY, ...had, secret: '', secret2: '' }), [busy, setBusy] = useState(false), k = SWITCH_KINDS[s.kind], snmp = s.kind === 'snmp2' || s.kind === 'snmp3';
  const set = (v: Partial<typeof s>) => setS((was) => ({ ...was, ...v }));
  async function save(body: typeof s): Promise<void> {
    setBusy(true);
    let r: { id: number; ready: boolean; status: string } | undefined;
    await act.run(async () => void (r = await api.post('/api/sensors/switches', body)), `${body.name || body.host} is saved`);
    setBusy(false);
    if (!r) return;
    reload();
    const pin = /sha256\/\/\S{44}/.exec(r.status)?.[0];
    if (!r.ready && pin && !body.pin) {
      setS({ ...body, id: r.id });
      if (await confirm({ title: 'Trust the key of this switch?', effects: [`It shows a certificate of its own. Its key is ${pin}.`, 'Compare it with the one that the switch itself displays, if you can.', 'From then on Ashwire talks only to the owner of this key.'], confirmLabel: 'Trust this key' })) return save({ ...body, id: r.id, pin });
      return;
    }
    if (r.ready) onClose();
    else {
      setS({ ...body, id: r.id });
      push(r.status, 'error');
    }
  }
  return (
    <Sheet title={had ? `Change ${had.name}` : 'Add a switch'} onClose={onClose}>
      <form
        className="steps"
        onSubmit={(e) => {
          e.preventDefault();
          void save({ ...s, name: s.name.trim(), host: s.host.trim(), user: s.user.trim() });
        }}
      >
        <div className="seg" role="group" aria-label="How to talk to it">
          {(Object.keys(SWITCH_KINDS) as SwitchKind[]).map((x) => (
            <button key={x} type="button" aria-pressed={s.kind === x} onClick={() => set({ kind: x, pin: '' })}>
              {SWITCH_KINDS[x].name}
            </button>
          ))}
        </div>
        <p className="secondary">{k.what}</p>
        <div className="names">
          <label className="policy-field">
            {s.kind === 'unifi' ? 'Address of the UniFi console' : 'Address of the switch'}
            <input className="input" value={s.host} onChange={(e) => set({ host: e.target.value })} placeholder="192.168.10.2" maxLength={63} spellCheck={false} required />
          </label>
          <label className="policy-field">
            Name
            <input className="input" value={s.name} onChange={(e) => set({ name: e.target.value })} placeholder="Second floor" maxLength={31} />
          </label>
          {s.kind !== 'snmp2' && (
            <label className="policy-field">
              User
              <input className="input" value={s.user} onChange={(e) => set({ user: e.target.value })} maxLength={47} autoComplete="off" spellCheck={false} required />
            </label>
          )}
          <label className="policy-field">
            {s.kind === 'snmp2' ? 'Community that may write' : 'Password'}
            <input className="input" type="password" value={s.secret} onChange={(e) => set({ secret: e.target.value })} placeholder={had ? 'as before' : ''} maxLength={63} autoComplete="new-password" required={!had} />
          </label>
          {s.kind === 'snmp3' && (
            <label className="policy-field">
              Password of the encryption
              <input className="input" type="password" value={s.secret2} onChange={(e) => set({ secret2: e.target.value })} placeholder={had ? 'as before' : 'AES-128'} maxLength={63} autoComplete="new-password" />
            </label>
          )}
          {s.kind === 'unifi' && (
            <label className="policy-field">
              Site
              <input className="input" value={s.site} onChange={(e) => set({ site: e.target.value })} placeholder="default" maxLength={31} spellCheck={false} />
            </label>
          )}
          <label className="policy-field">
            Port
            <input className="input" type="number" min={0} max={65535} value={s.port || ''} onChange={(e) => set({ port: Number(e.target.value) })} placeholder={snmp ? '161' : '443'} />
          </label>
        </div>
        <div className="rule-acts">
          {s.kind === 'snmp3' && (
            <label className="rail-check">
              <input type="checkbox" checked={s.sha256} onChange={(e) => set({ sha256: e.target.checked })} />
              <span>
                <b>SHA-256</b>
                <small>If the user was made with it. Otherwise SHA-1.</small>
              </span>
            </label>
          )}
          <label className="rail-check">
            <input type="checkbox" checked={s.automatic} onChange={(e) => set({ automatic: e.target.checked })} />
            <span>
              <b>AEGIS may close ports here</b>
              <small>When a rule cuts a device off, its port is closed too. Only if nothing else is behind it and every switch answers.</small>
            </span>
          </label>
        </div>
        <div className="dialog-footer">
          <button type="submit" className="btn btn-white" disabled={busy || !s.host.trim()}>
            {busy ? 'Asking the switch' : had ? 'Save' : 'Add it'}
          </button>
        </div>
      </form>
    </Sheet>
  );
}

/** The switches where a device can be cut off for good, and the ports that are closed now. */
export function Switches({ switches, closed, isAdmin, reload }: { switches: NetSwitch[]; closed: ClosedPort[]; isAdmin: boolean; reload: () => void }) {
  const act = useDeviceActions(), confirm = useConfirm(), [add, setAdd] = useState(false), [change, setChange] = useState<NetSwitch | null>(null);
  return (
    <section className="panel" aria-label="Switches">
      <header className="tab-head">
        <p className="secondary">A blocked device still reaches its neighbours. At the switch it is really off: Ashwire finds the port it is plugged into and closes it, never one that leads to another switch, the router or a server.</p>
        {isAdmin && (
          <button type="button" className="btn btn-white" disabled={switches.length >= 32} title={switches.length >= 32 ? '32 switches is the most' : undefined} onClick={() => setAdd(true)}>
            <Plus size={15} aria-hidden="true" />
            Add a switch
          </button>
        )}
      </header>
      <div className="bench-table">
        {closed.length > 0 && (
          <table className="tbl roomy">
            <thead>
              <tr>
                <th>Cut off at the switch</th>
                <th>Port</th>
                <th>Since</th>
                <th>By</th>
                <th aria-label="Actions" />
              </tr>
            </thead>
            <tbody>
              {closed.map((c) => (
                <tr key={c.ip}>
                  <td>
                    <Who ip={c.ip} />
                  </td>
                  <td>
                    <b>{c.port}</b>
                    <small>{c.switch}</small>
                  </td>
                  <td>{formatUnixTime(c.at)}</td>
                  <td>{c.by_aegis ? 'AEGIS' : 'an administrator'}</td>
                  <td className="num">
                    {isAdmin && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={async () => {
                          await act.openPort(c.ip, c.ip);
                          reload();
                        }}
                      >
                        Open the port
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <table className="tbl roomy">
          <thead>
            <tr>
              <th>Switch</th>
              <th>State</th>
              <th>Model</th>
              <th>AEGIS</th>
              <th aria-label="Actions" />
            </tr>
          </thead>
          <tbody>
            {switches.map((s) => (
              <tr key={s.id}>
                <td>
                  <b>{s.name}</b>
                  <small>
                    {s.host}, {SWITCH_KINDS[s.kind].name}
                  </small>
                </td>
                <td>
                  <span className="state" data-s={!s.looked ? 'waiting' : s.ok ? 'running' : 'failed'}>
                    {!s.looked ? 'Not asked yet' : s.ok ? 'Ready' : 'Not ready'}
                  </span>
                  {s.looked > 0 && <small>{s.status.replace(/^Ready: /, '')}</small>}
                </td>
                <td>{s.model || 'not known'}</td>
                <td>{s.automatic ? 'may close ports' : 'may not close ports'}</td>
                <td className="num">
                  {isAdmin && (
                    <ActionMenu
                      label={`Actions for ${s.name}`}
                      items={[
                        {
                          label: 'Ask it again',
                          onClick: async () => {
                            await act.run(async () => {
                              const r = await api.post<{ ready: boolean; status: string }>('/api/sensors/switches', { id: s.id, look: true });
                              if (!r.ready) throw new Error(r.status);
                            }, `${s.name} answers`);
                            reload();
                          },
                        },
                        { label: 'Change', onClick: () => setChange(s) },
                        {
                          label: 'Take it off the list',
                          danger: true,
                          onClick: async () => {
                            if (await confirm({ title: `Take ${s.name} off the list?`, effects: ['Ashwire forgets its password and no longer talks to it.', 'The switch itself goes on as it is.'], confirmLabel: 'Take it off' })) {
                              await act.run(() => api.del(`/api/sensors/switches?id=${s.id}`), `${s.name} is off the list`);
                              reload();
                            }
                          },
                        },
                      ]}
                    />
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!switches.length && <p className="dv-note bench-none">No switch yet. Most managed switches work: Cisco, HPE and Aruba, H3C, Huawei, Extreme, Dell, MikroTik, UniFi, D-Link, TP-Link, Zyxel and others that let SNMP close ports. Juniper does not.</p>}
      </div>
      {(add || change) && <AddSwitch had={change ?? undefined} onClose={() => { setAdd(false); setChange(null); }} reload={reload} />}
    </section>
  );
}
