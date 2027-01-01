import { useState } from 'react';
import { REDIRECT_RISK, devicesText, useConfirm } from '../../components/ConfirmContext';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import type { Card, Settings } from '../../lib/settings';
import type { SystemStatus } from '../../lib/types';
import { Pick, Toggle } from './parts';

const MODES = [
  ['passive', 'Listen quietly', 'Sees what reaches this computer and changes nothing on the network. Agents, routers and probes add the rest.'],
  ['mirror', 'Mirror port', 'For a cable from the mirror port of the switch. Sees the traffic of all devices, and never redirects.'],
  ['redirect', 'Redirect watched devices', 'Leads the traffic of watched devices through this computer (ARP). Works without a special switch, but touches the network.'],
] as const;

const names = (list: string) => list.split(/[\s,;]+/).filter(Boolean);

/** A site with VLANs or several switches: more cards, and the ranges that are its own. */
function More({ settings: s, cards, status, isAdmin, save }: { settings: Settings; cards: Card[]; status: SystemStatus | null; isAdmin: boolean; save: (body: Partial<Settings>, done: string) => Promise<unknown> }) {
  const extra = names(s.extra_ifaces ?? ''), was = s.own_networks ?? '', [own, setOwn] = useState(was), now = own.trim();
  const others = [...cards.filter((c) => c.name !== s.capture_iface && c.kind !== 'loopback'), ...extra.filter((n) => !cards.some((c) => c.name === n)).map((name) => ({ name, cidr: '', ip: '', is_up: false }))];
  return (
    <>
      <h3>Listen on more cards</h3>
      <p className="secondary">For a second switch or a VLAN with a card of its own. A packet that comes in twice counts once. Cards with an address are searched for devices too.</p>
      <div className="set-list">
        {others.map((c) => {
          const on = extra.includes(c.name), live = status?.capture?.more?.find((m) => m.iface === c.name);
          return (
            <Toggle key={c.name} title={c.name} on={on} disabled={!isAdmin || (!on && extra.length >= 7)} onChange={(v) => void save({ extra_ifaces: (v ? [...extra, c.name] : extra.filter((n) => n !== c.name)).join(', ') }, v ? `Ashwire listens on ${c.name} too` : `Ashwire no longer listens on ${c.name}`)}>
              {on && live?.state === 'lost' ? `Not listening: ${live.error}` : [c.cidr || c.ip || 'no address', c.is_up ? 'connected' : 'not connected'].join(', ')}
            </Toggle>
          );
        })}
        {!others.length && <p className="secondary">This computer has no other network card.</p>}
      </div>
      <h3>Networks of this site</h3>
      <p className="secondary">Ranges that belong to you though no card of this computer is in them, such as the VLANs on a mirror port. Their devices count as yours, not as the internet.</p>
      <form
        className="set-line"
        onSubmit={(e) => {
          e.preventDefault();
          void save({ own_networks: now }, now ? 'These networks count as yours' : 'Only the networks of the cards count as yours');
        }}
      >
        <label className="policy-field">
          Ranges, with commas
          <input className="input" value={own} maxLength={250} disabled={!isAdmin} onChange={(e) => setOwn(e.target.value)} placeholder="10.20.0.0/24, 10.30.0.0/24" spellCheck={false} />
        </label>
        <button type="submit" className="btn" disabled={!isAdmin || now === was}>
          Save
        </button>
      </form>
      <p className="secondary">Two networks with the same addresses cannot be told apart.</p>
    </>
  );
}

/** Which network card, how the traffic gets here, and what comes back after a restart. */
export function Network({ settings: s, cards, status, isAdmin }: { settings: Settings; cards: Card[]; status: SystemStatus | null; isAdmin: boolean }) {
  const act = useDeviceActions(), confirm = useConfirm(), save = (body: Partial<Settings>, done: string, undo?: () => void) => act.run(() => api.put('/api/settings', body), done, undo);

  async function card(c: Card) {
    if (
      await confirm({
        title: `Listen on ${c.name}?`,
        effects: [
          'Ashwire stops for a moment and then listens there.',
          'Devices that were redirected on the old network are let go.',
          ...(c.is_up ? [] : [`${c.name} is not connected now. Until it is, nothing is recorded.`]),
        ],
        confirmLabel: `Listen on ${c.name}`,
        danger: !c.is_up,
      })
    )
      await act.run(() => api.put('/api/system/iface', { iface: c.name }), `Ashwire listens on ${c.name}`);
  }

  async function mode(m: Settings['capture_mode']) {
    const before = s.capture_mode;
    if (m === 'redirect' && !(await confirm({ title: 'Redirect the traffic of all watched devices?', description: `Applies while monitoring is on, now to ${devicesText(status?.redirect_candidates ?? 0)}, and to every device you watch later. ${REDIRECT_RISK}`, confirmLabel: 'Allow redirection', danger: true }))) return;
    await save({ capture_mode: m }, MODES.find(([k]) => k === m)![1], before === 'redirect' ? undefined : () => void save({ capture_mode: before }, 'As before'));
  }

  const known = cards.some((c) => c.name === s.capture_iface);
  return (
    <div className="set">
      <section className="panel set-panel" aria-label="Network card">
        <h3>Network card</h3>
        <p className="secondary">The one that leads to the network you want to watch.</p>
        <div className="set-list">
          {!known && s.capture_iface && (
            <Pick name="card" title={s.capture_iface} on disabled onPick={() => {}}>
              in use, but not on this computer now
            </Pick>
          )}
          {cards.map((c) => (
            <Pick key={c.name} name="card" title={c.name} side={<>{c.cidr || c.ip || 'no address'}<small>{c.mac}</small></>} on={c.name === s.capture_iface} disabled={!isAdmin} onPick={() => void card(c)}>
              {[c.kind, c.is_up ? (c.is_default ? 'leads to the internet' : 'connected') : `not connected${c.operstate ? ` (${c.operstate})` : ''}`].filter(Boolean).join(', ')}
            </Pick>
          ))}
        </div>
        <More settings={s} cards={cards} status={status} isAdmin={isAdmin} save={save} />
      </section>
      <section className="panel set-panel" aria-label="Traffic">
        <h3>How the traffic gets here</h3>
        <div className="set-list">
          {MODES.map(([k, t, what]) => (
            <Pick key={k} name="mode" title={t} on={s.capture_mode === k} disabled={!isAdmin} onPick={() => void mode(k)}>
              {what}
            </Pick>
          ))}
        </div>
        <h3>After a restart</h3>
        <Toggle title="Put blocks, speed limits and quarantines back" on={s.restore_blocks_on_start} disabled={!isAdmin} onChange={(v) => void save({ restore_blocks_on_start: v }, v ? 'They come back after a restart' : 'After a restart everything is open')}>
          Off: whoever was blocked is free again as soon as Ashwire restarts.
        </Toggle>
        <Toggle title="Go on redirecting" on={s.restore_redirect_on_start} disabled={!isAdmin} onChange={(v) => void save({ restore_redirect_on_start: v }, v ? 'Redirection goes on after a restart' : 'Redirection stays off after a restart')}>
          Only on the same network, and only for devices that were redirected before.
        </Toggle>
      </section>
    </div>
  );
}
