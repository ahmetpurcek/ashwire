import * as Dialog from '@radix-ui/react-dialog';
import { Plus, X } from 'lucide-react';
import { useState } from 'react';
import { devicesText, useConfirm } from '../../components/ConfirmContext';
import { DevicePicker } from '../../components/DevicePicker';
import { Who } from '../../components/Who';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import { isFixed, nameOf } from '../../lib/device';
import { useDevices } from '../../lib/live';
import type { DeviceItem } from '../../lib/types';

export interface Safe {
  index: number;
  value: string;
  note: string;
}

/** A server that WARDEN saw others depend on */
export interface Server {
  ip: string;
  role: string;
}

/** Devices AEGIS never cuts off, limits or blocks sites for. */
export function SafeList({ list = [], servers = [], error, isAdmin }: { list?: Safe[]; servers?: Server[]; error?: string; isAdmin: boolean }) {
  const devices = useDevices(), act = useDeviceActions(), confirm = useConfirm();
  const [open, setOpen] = useState(false), [picked, setPicked] = useState<Map<string, DeviceItem>>(new Map()), [free, setFree] = useState(''), [note, setNote] = useState('');
  const find = (v: string) => devices.list.find((d) => d.ip === v || d.mac.toLowerCase() === v.toLowerCase());
  const safe = new Set(list.map((s) => find(s.value)?.ip).filter((x): x is string => Boolean(x))), fixed = devices.list.filter((d) => isFixed(d) && !safe.has(d.ip));
  const todo = [...[...picked.values()].map((d) => ({ value: d.mac || d.ip, note: note.trim() || nameOf(d) })), ...free.split(/[\s,;]+/).filter(Boolean).map((value) => ({ value, note: note.trim() }))];

  return (
    <section className="panel" aria-label="Safe devices">
      <header className="tab-head">
        <p className="secondary">AEGIS never acts against these, in any mode. It still reports them, and your own blocks work as usual.</p>
        {isAdmin && (
          <button type="button" className="btn btn-white" onClick={() => setOpen(true)}>
            <Plus size={14} aria-hidden="true" />
            Protect devices
          </button>
        )}
      </header>
      {error && <p className="dv-note bench-none" role="alert">{error}</p>}
      <div className="bench-table">
        <table className="tbl roomy">
          <thead>
            <tr>
              <th>Device</th>
              <th>Kept by</th>
              <th>Note</th>
              <th aria-label="Remove" />
            </tr>
          </thead>
          <tbody>
            {fixed.map((d) => (
              <tr key={d.ip}>
                <td>
                  <Who ip={d.ip} />
                </td>
                <td>Always</td>
                <td>{d.is_gateway ? 'The router' : 'This computer'}</td>
                <td />
              </tr>
            ))}
            {[...new Set(servers.map((s) => s.ip))].filter((ip) => !safe.has(ip) && !fixed.some((d) => d.ip === ip)).map((ip) => (
              <tr key={`server-${ip}`}>
                <td>
                  <Who ip={ip} />
                </td>
                <td>
                  By itself
                  <small>In Ask me, you can still say yes</small>
                </td>
                <td>Others need it: {servers.filter((s) => s.ip === ip).map((s) => s.role).join(', ')}</td>
                <td />
              </tr>
            ))}
            {list.map((s) => {
              const d = find(s.value);
              return (
                <tr key={s.value}>
                  <td>
                    <Who ip={d?.ip ?? s.value} />
                  </td>
                  <td>
                    {s.value}
                    {!s.value.includes(':') && d && !isFixed(d) && <small title="Its address may change. Protect it again from the list, then it is kept by its MAC address">by its IP</small>}
                  </td>
                  <td>{s.note}</td>
                  <td>
                    {isAdmin && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={async () => {
                          const n = d ? nameOf(d) : s.value;
                          if (await confirm({ title: `Stop protecting ${n}?`, effects: d && isFixed(d) ? ['It stays spared, as the router and this computer always are.'] : ['AEGIS may cut it off, limit it or block sites for it when a rule says so.'], confirmLabel: 'Stop protecting' }))
                            await act.run(() => api.del(`/api/aegis/safelist?value=${encodeURIComponent(s.value)}`), `${n} is no longer protected`, () => void act.run(() => api.put('/api/aegis/safelist', { value: s.value, note: s.note }), `${n} is protected again`));
                        }}
                      >
                        Remove
                      </button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <Dialog.Root
        open={open}
        onOpenChange={(o) => {
          setOpen(o);
          setPicked(new Map());
          setFree('');
          setNote('');
        }}
      >
        <Dialog.Portal>
          <Dialog.Overlay className="dialog-overlay" />
          <Dialog.Content className="dialog-content" aria-describedby={undefined}>
            <form
              className="policy-form"
              onSubmit={async (e) => {
                e.preventDefault();
                const ok = await act.run(async () => {
                  for (const x of todo) await api.put('/api/aegis/safelist', x);
                }, `${devicesText(todo.length)} protected`);
                if (ok) setOpen(false);
              }}
            >
              <div className="dialog-header">
                <Dialog.Title asChild>
                  <h2>Protect devices from AEGIS</h2>
                </Dialog.Title>
                <Dialog.Close asChild>
                  <button type="button" className="btn btn-ghost btn-icon" aria-label="Close">
                    <X size={15} aria-hidden="true" />
                  </button>
                </Dialog.Close>
              </div>
              <div className="picker-box">
                <DevicePicker
                  many
                  chosen={new Set(picked.keys())}
                  note={(d) => (safe.has(d.ip) || isFixed(d) ? <small className="picker-note">protected</small> : null)}
                  onChoose={(d) => {
                    setPicked((p) => {
                      const next = new Map(p);
                      if (!next.delete(d.ip)) next.set(d.ip, d);
                      return next;
                    });
                  }}
                />
              </div>
              <label className="policy-field">
                Or an IP or MAC address
                <input className="input" value={free} onChange={(e) => setFree(e.target.value)} placeholder="10.0.0.12, 00:11:32:aa:bb:cc" spellCheck={false} />
                <small>Devices from the list are kept by their MAC address, so they stay safe when their IP changes.</small>
              </label>
              <label className="policy-field">
                Why
                <input className="input" maxLength={63} value={note} onChange={(e) => setNote(e.target.value)} placeholder="Backup server, never cut it off" />
              </label>
              <div className="dialog-footer">
                <button type="submit" className="btn btn-white" disabled={!todo.length}>
                  {todo.length ? `Protect ${devicesText(todo.length)}` : 'Protect'}
                </button>
                <Dialog.Close asChild>
                  <button type="button" className="btn">
                    Cancel
                  </button>
                </Dialog.Close>
              </div>
            </form>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </section>
  );
}
