import { useCallback } from 'react';
import { useConfirm } from '../components/ConfirmContext';
import { useToast } from '../components/ToastContext';
import { api } from './api';
import type { Intervention } from './live';
import type { DeviceItem } from './types';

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
          effects: ['It loses the local network and the internet.', 'It stays blocked until somebody ends it.', 'Undo stays at the bottom of every screen.'],
          confirmLabel: `Block ${name}`,
        }))
      )
        return false;
      return run(() => setBlock(d.ip, d.mac, true), `${name} is blocked`, () => void unblock(d.ip, d.mac, name));
    },
    [confirm, run, setBlock, unblock],
  );

  const undo = useCallback(
    async (i: Intervention) => {
      const label = i.cut ? 'Put it back' : i.what === 'speed limited' ? 'Remove the limit' : 'Allow the site';
      if (
        !(await confirm({
          title: i.cut ? `Put ${i.name} back on the network?` : i.what === 'speed limited' ? `Remove the speed limit from ${i.name}?` : `Let ${i.name} reach the site again?`,
          effects: [
            ...(i.why ? [i.eventId ? `AEGIS acted because of ${i.why}.` : `${i.why}.`] : []),
            i.cut ? 'It can reach the local network and the internet again at once.' : 'This ends now instead of at the planned time.',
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

  return { block, unblock, undo, keepBlocked, undoAll };
}
