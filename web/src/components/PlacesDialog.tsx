import * as Dialog from '@radix-ui/react-dialog';
import { Plus, Trash2, X } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useDeviceActions } from '../lib/actions';
import { api } from '../lib/api';
import { floorName, placeOf, useDevices, useZones } from '../lib/live';
import type { Zone } from '../lib/types';
import { devicesText, useConfirm } from './ConfirmContext';

interface Draft {
  id: number;
  name: string;
  building: string;
  level: string;
  ranges: string;
}

const EMPTY: Draft = { id: 0, name: '', building: '', level: '0', ranges: '' };
const splitRanges = (t: string) => t.split(/[\s,;]+/).filter(Boolean);
const bodyOf = (d: Draft) => ({ name: d.name.trim(), building: d.building.trim(), level: Math.round(Number(d.level)) || 0, ranges: splitRanges(d.ranges) });

/** "3; Finance; 10.0.3.0/24, 10.0.4.0/25; North wing", one room per line */
export function parsePlaces(text: string): { rooms: ReturnType<typeof bodyOf>[]; bad: number[] } {
  const rooms: ReturnType<typeof bodyOf>[] = [], bad: number[] = [];
  text.split('\n').forEach((line, i) => {
    if (!line.trim()) return;
    const [level = '', name = '', ranges = '', building = ''] = line.split(/[;\t]/).map((s) => s.trim());
    if (!/^-?\d{1,3}$/.test(level) || !name) bad.push(i + 1);
    else rooms.push(bodyOf({ id: 0, level, name, ranges, building }));
  });
  return { rooms, bad };
}

/** Which floor and room has which addresses. Nothing else needs to be known to draw the building. */
export function PlacesDialog({ onClose }: { onClose: () => void }) {
  const zones = useZones(), devices = useDevices().list;
  const act = useDeviceActions(), confirm = useConfirm();
  const [form, setForm] = useState<Draft | null>(null);
  const [paste, setPaste] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const none = devices.filter((d) => !d.zone_id);

  /* Most networks have a range per floor or department already. */
  const found = useMemo(() => {
    const nets = new Map<string, number>();
    for (const d of none) {
      const m = /^(\d+\.\d+\.\d+)\.\d+$/.exec(d.ip);
      if (m) nets.set(`${m[1]}.0/24`, (nets.get(`${m[1]}.0/24`) ?? 0) + 1);
    }
    return [...nets].sort((a, b) => a[0].localeCompare(b[0], 'en', { numeric: true }));
  }, [none]);

  async function save(d: Draft) {
    setBusy(true);
    const ok = await act.run(() => (d.id ? api.put(`/api/zones/${d.id}`, bodyOf(d)) : api.post('/api/zones', bodyOf(d))), `${d.name.trim()} saved`);
    setBusy(false);
    if (ok) setForm(null);
  }

  async function remove(z: Zone) {
    if (!(await confirm({ title: `Remove ${z.name}?`, effects: [`${devicesText(z.devices)} there have no place any more.`, 'Nothing else changes: blocks, limits and watching stay.'], confirmLabel: `Remove ${z.name}` }))) return;
    if (await act.run(() => api.del(`/api/zones/${z.id}`), `${z.name} removed`)) setForm(null);
  }

  const list = paste === null ? null : parsePlaces(paste);
  async function saveList() {
    if (!list?.rooms.length) return;
    setBusy(true);
    let done = 0, why = '';
    for (const r of list.rooms)
      try {
        await api.post('/api/zones', r);
        done++;
      } catch (e) {
        why ||= `${r.name}: ${e instanceof Error ? e.message : 'not saved'}`;
      }
    setBusy(false);
    await act.run(async () => {
      if (why) throw new Error(`${done} of ${list.rooms.length} saved. ${why}`);
    }, `${done} room${done === 1 ? '' : 's'} saved`);
    if (!why) setPaste(null);
  }

  const field = (key: keyof Draft, label: string, hint: string, more: React.InputHTMLAttributes<HTMLInputElement> = {}) => (
    <label className="policy-field">
      {label}
      <input className="input" value={form![key]} onChange={(e) => setForm({ ...form!, [key]: e.target.value })} spellCheck={false} {...more} />
      {hint && <small>{hint}</small>}
    </label>
  );

  return (
    <Dialog.Root open onOpenChange={(o) => !o && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="dialog-overlay" />
        <Dialog.Content className="dialog-content places" aria-describedby={undefined} onInteractOutside={(e) => (form || paste !== null) && e.preventDefault()}>
          <div className="dialog-header">
            <Dialog.Title asChild>
              <h2>Floors and rooms</h2>
            </Dialog.Title>
            <Dialog.Close asChild>
              <button type="button" className="btn btn-ghost btn-icon" aria-label="Close">
                <X size={15} aria-hidden="true" />
              </button>
            </Dialog.Close>
          </div>

          {form ? (
            <form
              className="policy-form"
              onSubmit={(e) => {
                e.preventDefault();
                if (form.name.trim()) void save(form);
              }}
            >
              <div className="policy-pair">
                {field('name', 'Name', '', { autoFocus: true, placeholder: 'Finance', maxLength: 60 })}
                {field('level', 'Floor', floorName(Math.round(Number(form.level)) || 0), { type: 'number', min: -20, max: 200 })}
              </div>
              {field('ranges', 'Address ranges', 'Devices with these addresses are in this room. Leave it empty to place them one by one in the device list.', { placeholder: '10.0.3.0/24, 10.0.4.0/25' })}
              {field('building', 'Building', 'Only if there is more than one.', { maxLength: 60 })}
              <div className="dialog-footer">
                <button type="submit" className="btn btn-white" disabled={busy || !form.name.trim()}>
                  Save {form.name.trim() || 'the room'}
                </button>
                <button type="button" className="btn" onClick={() => setForm(null)}>
                  Back
                </button>
                {form.id > 0 && (
                  <button type="button" className="btn places-remove" onClick={() => void remove(zones.find((z) => z.id === form.id)!)}>
                    <Trash2 size={14} aria-hidden="true" />
                    Remove
                  </button>
                )}
              </div>
            </form>
          ) : list ? (
            <form
              className="policy-form"
              onSubmit={(e) => {
                e.preventDefault();
                void saveList();
              }}
            >
              <label className="policy-field">
                One room per line: floor; name; address ranges; building
                <textarea className="textarea places-paste" rows={8} autoFocus value={paste!} onChange={(e) => setPaste(e.target.value)} placeholder={'0; Lobby; 10.0.0.0/24\n1; Finance; 10.0.1.0/25, 10.0.1.128/26\n-1; Server room; 10.0.9.0/24'} spellCheck={false} />
                <small role="status">{list.bad.length ? `Line ${list.bad.join(', ')} needs a floor number and a name.` : 'Columns copied from a spreadsheet work as well. The building can be left out.'}</small>
              </label>
              <div className="dialog-footer">
                <button type="submit" className="btn btn-white" disabled={busy || !list.rooms.length || list.bad.length > 0}>
                  {busy ? 'Saving' : `Save ${list.rooms.length} room${list.rooms.length === 1 ? '' : 's'}`}
                </button>
                <button type="button" className="btn" onClick={() => setPaste(null)}>
                  Back
                </button>
              </div>
            </form>
          ) : (
            <>
              {zones.length === 0 && <p className="dialog-desc">Tell Ashwire which addresses belong to which floor. ATLAS then draws the building, and lists can be grouped by floor. It changes nothing on the network.</p>}
              {zones.length > 0 && (
                <ul className="places-list">
                  {[...zones].sort((a, b) => a.building.localeCompare(b.building) || b.level - a.level).map((z) => (
                    <li key={z.id}>
                      <button type="button" onClick={() => setForm({ id: z.id, name: z.name, building: z.building, level: String(z.level), ranges: z.ranges.join(', ') })}>
                        <span>
                          <b>{placeOf(z)}</b>
                          <small>{z.ranges.length ? z.ranges.join(', ') : 'Placed one by one'}</small>
                        </span>
                        <span>{devicesText(z.devices)}</span>
                      </button>
                    </li>
                  ))}
                </ul>
              )}
              {found.length > 0 && (
                <section>
                  <h3>{zones.length ? `${devicesText(none.length)} without a place` : 'Address ranges in use'}</h3>
                  <ul className="places-list">
                    {found.slice(0, 40).map(([net, n]) => (
                      <li key={net}>
                        <button type="button" onClick={() => setForm({ ...EMPTY, ranges: net, level: String(zones.length ? Math.max(...zones.map((z) => z.level)) + 1 : 0) })}>
                          <span>
                            <b>{net}</b>
                            <small>{devicesText(n)}</small>
                          </span>
                          <span>Name this room</span>
                        </button>
                      </li>
                    ))}
                  </ul>
                </section>
              )}
              <div className="dialog-footer">
                <button type="button" className="btn btn-white" onClick={() => setForm(EMPTY)}>
                  <Plus size={14} aria-hidden="true" />
                  Add a room
                </button>
                <button type="button" className="btn" onClick={() => setPaste('')}>
                  Paste a list
                </button>
              </div>
            </>
          )}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
