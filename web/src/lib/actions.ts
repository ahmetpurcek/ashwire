import { useCallback } from 'react';
import { devicesText, useConfirm } from '../components/ConfirmContext';
import { useToast } from '../components/ToastContext';
import { api } from './api';
import type { Intervention } from './live';
import { isFixed, nameOf } from './device';
import type { AegisEvent, DeviceItem, SystemStatus } from './types';

export interface PolicyReply {
  message?: string;
  needs_redirect?: boolean;
  over_limit?: boolean;
  unreachable?: boolean;
  local_only?: boolean;
}

/** Runs the work for every item, four at a time. Returns the reasons of those that failed. */
async function each<T>(items: T[], work: (t: T) => Promise<unknown>): Promise<string[]> {
  const failed: string[] = [], left = [...items];
  await Promise.all(
    Array.from({ length: 4 }, async () => {
      for (let t = left.shift(); t !== undefined; t = left.shift())
        await work(t).catch((e) => failed.push(e instanceof Error ? e.message : 'no answer'));
    }),
  );
  return failed;
}

/* The block works at the router (arp_block.c): neighbours in the same segment still reach the device. */
const CUT_EFFECTS = (one: boolean) => [
  `${one ? 'It loses' : 'They lose'} the internet and everything behind the router.`,
  `Devices in the same network segment can still reach ${one ? 'it' : 'them'}. Only the switch can stop that.`,
];

const REDIRECT_EFFECTS = [
  'Its traffic passes through this computer (ARP redirection).',
  'If this computer is slow or stops suddenly, the device can lose its connection for a while.',
  'Only for networks you are allowed to manage. Some switches block it.',
];

/** Blocking and its way back, with the same words wherever they are used. */
export function useDeviceActions() {
  const confirm = useConfirm();
  const { push } = useToast();

  const run = useCallback(
    async (work: () => Promise<unknown>, done: string, undo?: () => void) => {
      try {
        await work();
        push(done, 'ok', undo && { label: 'Undo', run: undo });
        return true;
      } catch (err) {
        push(err instanceof Error ? err.message : 'That did not work', 'error');
        return false;
      }
    },
    [push],
  );

  const setBlock = useCallback((ip: string, mac: string, block: boolean) => api.post(`/api/devices/${encodeURIComponent(ip)}/arp-block`, { block, mac }), []);

  const unblock = useCallback(
    (ip: string, mac: string, name: string) => run(() => setBlock(ip, mac, false), `${name} is back on the network`),
    [run, setBlock],
  );

  const block = useCallback(
    async (d: DeviceItem) => {
      const name = d.hostname || d.ip;
      if (
        !(await confirm({
          title: `Block ${name}?`,
          effects: [...CUT_EFFECTS(true), 'It stays blocked until somebody ends it.', 'Undo stays at the bottom of every screen.'],
          confirmLabel: `Block ${name}`,
        }))
      )
        return false;
      return run(() => setBlock(d.ip, d.mac, true), `${name} is blocked`, () => void unblock(d.ip, d.mac, name));
    },
    [confirm, run, setBlock, unblock],
  );

  const openPort = useCallback((ip: string, name: string) => run(() => api.post(`/api/devices/${encodeURIComponent(ip)}/switch`, { do: 'open' }), `The port of ${name} is open again`), [run]);

  /** Looks for the port first: the question names it, and what else is behind it. */
  const closePort = useCallback(
    async (d: DeviceItem) => {
      const name = nameOf(d), at = `/api/devices/${encodeURIComponent(d.ip)}/switch`;
      let p: { switch: string; port: string; note: string; devices: number; refuse: string };
      try {
        p = await api.post(at, { do: 'find', mac: d.mac });
      } catch (err) {
        push(err instanceof Error ? err.message : 'That did not work', 'error');
        return false;
      }
      if (p.refuse) {
        push(`Not possible: ${p.refuse}`, 'error');
        return false;
      }
      const others = p.devices - 1;
      if (
        !(await confirm({
          title: `Close ${p.port} on ${p.switch}?`,
          effects: [
            `${name} is plugged in there${p.note ? ` (${p.note})` : ''}. It loses every connection, to its neighbours too.`,
            ...(others > 0 ? [`${others === 1 ? 'Another device is' : `${others} other devices are`} behind the same port and lose${others === 1 ? 's' : ''} the network as well.`] : []),
            'The port stays closed until somebody opens it, also if Ashwire is switched off.',
          ],
          confirmLabel: `Close ${p.port}`,
          danger: true,
        }))
      )
        return false;
      return run(() => api.post(at, { do: 'close', mac: d.mac, shared: others > 0 }), `${name} is off the network`, () => void openPort(d.ip, name));
    },
    [confirm, openPort, push, run],
  );

  /** Seen and watched, but out of reach for every tool, until somebody takes it off again. */
  const handsOff = useCallback(
    async (d: DeviceItem, on: boolean) => {
      const name = nameOf(d), value = d.mac || d.ip, set = (v: boolean) => (v ? api.put('/api/aegis/safelist', { value, note: name, hands_off: true }) : api.del(`/api/aegis/safelist?value=${encodeURIComponent(value)}`));
      if (
        on &&
        !(await confirm({
          title: `Never touch ${name}?`,
          effects: [
            'No tool can block it, redirect it, limit it, block sites for it or scan its ports: no person, no rule of AEGIS, no AI.',
            'What is in force against it now ends.',
            'Ashwire still sees it on the network, and WARDEN still reports what it does.',
          ],
          confirmLabel: 'Never touch it',
        }))
      )
        return false;
      return run(() => set(on), on ? `${name} is never touched from now on` : `${name} is an ordinary device again`, on ? () => void run(() => set(false), `${name} is an ordinary device again`) : undefined);
    },
    [confirm, run],
  );

  const undo = useCallback(
    async (i: Intervention) => {
      const label = i.cut ? 'Put it back' : i.what === 'speed limited' ? 'Remove the limit' : 'Allow the site';
      if (
        !(await confirm({
          title: i.cut ? `Put ${i.name} back on the network?` : i.what === 'speed limited' ? `Remove the speed limit from ${i.name}?` : `Let ${i.name} reach the site again?`,
          effects: [
            ...(i.why ? [i.eventId ? `AEGIS acted because of ${i.why}.` : `${i.why}.`] : []),
            i.cut ? 'It can reach the internet and everything behind the router again at once.' : 'This ends now instead of at the planned time.',
          ],
          confirmLabel: label,
        }))
      )
        return false;
      return i.eventId ? run(() => api.post(`/api/aegis/events/${i.eventId}/revert`), `Undone for ${i.name}`) : unblock(i.ip, i.mac, i.name);
    },
    [confirm, run, unblock],
  );

  const keepBlocked = useCallback(
    (i: Intervention) => run(() => setBlock(i.ip, i.mac, true), `${i.name} stays blocked until you end it`),
    [run, setBlock],
  );

  /** "12 of 14 done" and why the others were not */
  const report = useCallback(
    (total: number, failed: string[], done: string) => {
      if (!failed.length) push(done);
      else push(`${total - failed.length} of ${total} done. ${failed[0]}`, 'error');
    },
    [push],
  );

  const blockMany = useCallback(
    async (all: DeviceItem[]) => {
      const list = all.filter((d) => !isFixed(d) && !d.arp_blocked), left = all.length - list.length;
      if (!list.length) {
        push('None of these can be blocked: they already are, or they are the router or this computer', 'error');
        return false;
      }
      if (list.length === 1 && !left) return block(list[0]);
      const names = list.slice(0, 4).map(nameOf).join(', ');
      if (
        !(await confirm({
          title: `Block ${devicesText(list.length)}?`,
          effects: [
            `${names}${list.length > 4 ? ` and ${list.length - 4} more` : ''}.`,
            ...CUT_EFFECTS(false),
            'They stay blocked until somebody ends it.',
            ...(left ? [`${devicesText(left)} of your selection stay as they are: already blocked, the router or this computer.`] : []),
          ],
          confirmLabel: `Block ${devicesText(list.length)}`,
        }))
      )
        return false;
      report(list.length, await each(list, (d) => setBlock(d.ip, d.mac, true)), `${devicesText(list.length)} blocked`);
      return true;
    },
    [block, confirm, push, report, setBlock],
  );

  const watch = useCallback(
    async (list: DeviceItem[], on: boolean, status: SystemStatus | null, everyone = false) => {
      const todo = list.filter((d) => d.watched !== on);
      if (!todo.length) return;
      if (
        on && status?.capture_policy === 'redirect' && !status.demo_mode &&
        !(await confirm({
          title: `Watch and redirect ${devicesText(todo.length)}?`,
          effects: ['Settings redirect every watched device without an agent.', 'Their traffic passes through this computer (ARP redirection).', REDIRECT_EFFECTS[1].replace('the device', 'they'), REDIRECT_EFFECTS[2]],
          confirmLabel: 'Watch and redirect',
          danger: true,
        }))
      )
        return;
      if (
        !on && todo.length > 1 &&
        !(await confirm({
          title: `Stop watching ${devicesText(todo.length)}?`,
          effects: ['WARDEN raises no alerts for them any more.', 'Blocks and limits stay.'],
          confirmLabel: 'Stop watching',
        }))
      )
        return;
      const failed = everyone
        ? await each(['all'], () => (on ? api.post('/api/scope/watchlist', { all: true }) : api.del('/api/scope/watchlist/all')))
        : await each(todo, (d) => (on ? api.post('/api/scope/watchlist', { ip: d.ip }) : api.del(`/api/scope/watchlist/${encodeURIComponent(d.ip)}`)));
      report(todo.length, failed, todo.length === 1 ? `${nameOf(todo[0])} is ${on ? 'watched' : 'no longer watched'}` : `${devicesText(todo.length)} ${on ? 'watched' : 'no longer watched'}`);
    },
    [confirm, report],
  );

  const redirect = useCallback(
    async (d: DeviceItem, on: boolean) => {
      const name = nameOf(d);
      if (
        !(await confirm(
          on
            ? { title: `Redirect the traffic of ${name}?`, effects: ['Ashwire can then see its packets, and site blocks and limits take effect.', ...REDIRECT_EFFECTS], confirmLabel: 'Redirect its traffic', danger: true }
            : {
                title: `Stop redirecting ${name}?`,
                effects: ['It gets its direct route to the router back.', 'Site blocks and limits for it have no effect until it is redirected again.', 'If Settings redirect all watched devices, it is no longer watched.'],
                confirmLabel: 'Stop redirecting',
              },
        ))
      )
        return;
      await run(() => api.post(`/api/devices/${encodeURIComponent(d.ip)}/mitm`, { enable: on }), on ? `Traffic of ${name} passes through Ashwire` : `${name} has its direct route back`);
    },
    [confirm, run],
  );

  /** A rule or limit for these devices. When their traffic does not pass here, says so and offers it. */
  const policy = useCallback(
    async (list: DeviceItem[], send: (d: DeviceItem) => Promise<PolicyReply>, done: string) => {
      const waiting: DeviceItem[] = [];
      let over = 0, far = 0;
      const failed = await each(list, async (d) => {
        const r = await send(d);
        if (r.needs_redirect) waiting.push(d);
        if (r.over_limit) over++;
        if (r.unreachable) far++;
      });
      if (failed.length) report(list.length, failed, done);
      else if (over) push(`Saved, but without effect for ${devicesText(over)}: the largest number of devices is already redirected`, 'error');
      else if (far) push(`Saved, but without effect for ${devicesText(far)}: outside of this network segment, or the traffic only arrives as a copy`, 'error');
      else if (!waiting.length) push(done);
      if (!waiting.length) return;
      if (
        await confirm({
          title: `Redirect ${waiting.length === 1 ? nameOf(waiting[0]) : devicesText(waiting.length)} to enforce it?`,
          effects: ['The rule is saved, but has no effect yet: the traffic does not pass through Ashwire.', ...REDIRECT_EFFECTS],
          confirmLabel: 'Redirect and enforce',
          cancelLabel: 'Leave it saved',
          danger: true,
        })
      )
        report(waiting.length, await each(waiting, (d) => api.post(`/api/devices/${encodeURIComponent(d.ip)}/mitm`, { enable: true })), 'Redirected, the rule is in force');
    },
    [confirm, push, report],
  );

  const decide = useCallback(
    async (id: number, yes: boolean, cut: boolean, name: string) => {
      if (
        yes && cut &&
        !(await confirm({
          title: `Cut ${name} off from the internet?`,
          effects: [...CUT_EFFECTS(true), 'The rule sets when it ends. Undo stays at the bottom of every screen.'],
          confirmLabel: `Cut ${name} off`,
        }))
      )
        return;
      try {
        await api.post(`/api/aegis/events/${id}/${yes ? 'approve' : 'reject'}`);
        /* A yes can still change nothing, for example when the site is blocked already. */
        const now = yes && (await api.get<{ events: AegisEvent[] }>('/api/aegis/events')).events.find((e) => e.id === id);
        push(now ? `${name}: ${now.outcome}` : `Rejected. Nothing was changed for ${name}`, now && now.status === 7 ? 'error' : 'ok');
      } catch (err) {
        push(err instanceof Error ? err.message : 'That did not work', 'error');
      }
    },
    [confirm, push],
  );

  const assign = useCallback(
    (list: DeviceItem[], zone: number, where: string) =>
      run(() => api.post(`/api/zones/${zone}/devices`, { macs: list.map((d) => d.mac).filter(Boolean) }), zone ? `${list.length === 1 ? nameOf(list[0]) : devicesText(list.length)}: ${where}` : 'Back to the address ranges'),
    [run],
  );

  const undoAll = useCallback(
    async (n: number) => {
      if (
        !(await confirm({
          title: 'Undo everything AEGIS is doing?',
          effects: [`${n} action${n === 1 ? ' ends' : 's end'} now, for every device.`, 'Devices that AEGIS cut off can reach the network again at once.', 'Blocks set by hand stay.'],
          confirmLabel: 'Undo everything by AEGIS',
        }))
      )
        return;
      await run(() => api.post('/api/aegis/emergency-undo'), 'All AEGIS actions were undone');
    },
    [confirm, run],
  );

  return { run, block, blockMany, unblock, closePort, openPort, handsOff, undo, keepBlocked, undoAll, watch, redirect, policy, decide, assign };
}
