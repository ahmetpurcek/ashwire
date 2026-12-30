import { useEffect, useMemo, useSyncExternalStore } from 'react';
import { api, onChanged } from './api';
import { ashWs } from './ws';
import type { AegisEvent, BlockedDeviceEntry, DeviceItem, DevicesResponse } from './types';

/** One copy of a list the shell and several pages need, loaded once and kept fresh. */
function store<T>(load: () => Promise<T>, empty: T) {
  let value = empty, timer = 0, users = 0;
  const listeners = new Set<() => void>();
  const refresh = () => {
    window.clearTimeout(timer);
    timer = window.setTimeout(() => {
      load()
        .then((v) => {
          value = v;
          listeners.forEach((fn) => fn());
        })
        .catch(() => {});
    }, 120);
  };
  return {
    refresh,
    get: () => value,
    clear: () => {
      value = empty;
    },
    subscribe(fn: () => void) {
      listeners.add(fn);
      if (users++ === 0) refresh();
      return () => {
        listeners.delete(fn);
        users--;
      };
    },
  };
}

interface Devices {
  list: DeviceItem[];
  blocked: BlockedDeviceEntry[];
  byIp: Map<string, DeviceItem>;
}

const devices = store<Devices>(
  () =>
    api.get<DevicesResponse>('/api/devices').then((r) => ({
      list: r.devices ?? [],
      blocked: r.blocked_devices ?? [],
      byIp: new Map((r.devices ?? []).map((d) => [d.ip, d])),
    })),
  { list: [], blocked: [], byIp: new Map() },
);
const events = store<AegisEvent[]>(() => api.get<{ events: AegisEvent[] }>('/api/aegis/events').then((r) => r.events ?? []), []);

export const useDevices = () => useSyncExternalStore(devices.subscribe, devices.get);

/** Keeps the shared lists fresh while somebody is signed in. */
export function useLive() {
  useEffect(() => {
    const all = () => {
      if (document.hidden) return;
      devices.refresh();
      events.refresh();
    };
    const t = window.setInterval(all, 30000);
    const offWs = ashWs.subscribe((ev) => {
      if (ev.type === 'devices_updated') devices.refresh();
      if (ev.type === 'aegis_events') all();
    });
    const offChange = onChanged((path) => {
      if (/^\/api\/(devices|aegis|scope|arbiter|zones)/.test(path)) all();
    });
    document.addEventListener('visibilitychange', all);
    return () => {
      window.clearInterval(t);
      offWs();
      offChange();
      document.removeEventListener('visibilitychange', all);
      devices.clear();
      events.clear();
    };
  }, []);
}

const ACT = { block: 1 << 2, limit: 1 << 3, site: 1 << 4 };

/** Something Ashwire is doing to a device right now, and that can be taken back. */
export interface Intervention {
  key: string;
  ip: string;
  mac: string;
  name: string;
  what: string;
  why: string;
  cut: boolean;
  /** unix time; 0 = until somebody ends it */
  until: number;
  eventId?: number;
}

export function useInterventions(): Intervention[] {
  const dev = useDevices();
  const evs = useSyncExternalStore(events.subscribe, events.get);
  return useMemo(() => {
    const name = (ip: string) => dev.byIp.get(ip)?.hostname || ip;
    const out: Intervention[] = evs
      .filter((e) => e.status === 2 && e.actions & (ACT.block | ACT.limit | ACT.site))
      .map((e) => ({
        key: `aegis-${e.id}`,
        ip: e.target_ip,
        mac: e.target_mac,
        name: name(e.target_ip),
        what: e.actions & ACT.block ? 'cut off the network' : e.actions & ACT.site && e.domain ? `may not reach ${e.domain}` : 'speed limited',
        why: `${e.rule_name}: ${e.detail}`,
        cut: Boolean(e.actions & ACT.block),
        until: e.expires_ts,
        eventId: e.id,
      }));
    const byAegis = new Set(out.filter((i) => i.cut).map((i) => i.ip));
    for (const b of dev.blocked) {
      if (byAegis.has(b.ip)) continue;
      out.push({
        key: `hand-${b.ip}`, ip: b.ip, mac: b.mac, name: name(b.ip), what: 'blocked by hand',
        why: b.blocked_at ? `Since ${b.blocked_at}` : '', cut: true, until: 0,
      });
    }
    /* What ends by itself first comes first. */
    return out.sort((a, b) => (a.until || Infinity) - (b.until || Infinity) || Number(b.cut) - Number(a.cut));
  }, [dev, evs]);
}
