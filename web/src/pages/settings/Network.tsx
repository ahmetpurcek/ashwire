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
