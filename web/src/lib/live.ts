import { useEffect, useMemo, useSyncExternalStore } from 'react';
import { api, onChanged } from './api';
import { ashWs } from './ws';
import type { AegisEvent, BlockedDeviceEntry, DeviceItem, DevicesResponse, Zone } from './types';

/** One copy of a list the shell and several pages need, loaded once and kept fresh. */
function store<T extends object>(load: () => Promise<T>, empty: T) {
  let value = empty, timer = 0, users = 0, failed = '';
  const listeners = new Set<() => void>();
  const refresh = () => {
    window.clearTimeout(timer);
    timer = window.setTimeout(() => {
      load()
        .then((v) => {
          value = v;
          failed = '';
          listeners.forEach((fn) => fn());
        })
        .catch((err) => {
          failed = err instanceof Error ? err.message : 'No answer';
          value = { ...value };   /* a new object, so that it is drawn again */
          listeners.forEach((fn) => fn());
        });
    }, 120);
  };
  return {
    refresh,
    get: () => value,
    error: () => failed,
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
  loaded: boolean;
  scan?: DevicesResponse['scan_stats'];
  log: string[];
  range: string;
  /** false: Ashwire has not the rights to cut a device off */
  blockReady: boolean;
  list: DeviceItem[];
  blocked: BlockedDeviceEntry[];
  byIp: Map<string, DeviceItem>;
}

const devices = store<Devices>(
  () =>
    api.get<DevicesResponse>('/api/devices').then((r) => ({
      loaded: true,
      scan: r.scan_stats,
      log: r.scan_log ?? [],
      range: r.network_range,
      blockReady: r.arp_block_ready !== false,
      list: r.devices ?? [],
      blocked: r.blocked_devices ?? [],
      byIp: new Map((r.devices ?? []).map((d) => [d.ip, d])),
    })),
  { loaded: false, log: [], range: '', blockReady: true, list: [], blocked: [], byIp: new Map() },
);
const events = store<{ list: AegisEvent[] }>(() => api.get<{ events: AegisEvent[] }>('/api/aegis/events').then((r) => ({ list: r.events ?? [] })), { list: [] });
const zones = store<{ list: Zone[]; loaded: boolean }>(() => api.get<{ zones: Zone[] }>('/api/zones').then((r) => ({ list: r.zones ?? [], loaded: true })), { list: [], loaded: false });

export const useDevices = () => useSyncExternalStore(devices.subscribe, devices.get);
export const devicesError = devices.error;
export const refreshDevices = devices.refresh;
export const useAegisEvents = () => useSyncExternalStore(events.subscribe, events.get).list;
export const useZones = () => useSyncExternalStore(zones.subscribe, zones.get).list;
export const zonesKnown = () => zones.get().loaded || zones.error() !== '';

export const floorName = (level: number) => (level === 0 ? 'Ground' : level < 0 ? `Basement ${-level}` : `Floor ${level}`);

/** "Floor 2, Finance" */
export function placeOf(z?: Zone): string {
  return z ? `${z.building ? `${z.building}, ` : ''}${floorName(z.level)}, ${z.name}` : '';
}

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
      if (path.startsWith('/api/zones')) zones.refresh();
    });
    document.addEventListener('visibilitychange', all);
    return () => {
      window.clearInterval(t);
      offWs();
      offChange();
      document.removeEventListener('visibilitychange', all);
      devices.clear();
      events.clear();
      zones.clear();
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
  const evs = useAegisEvents();
  return useMemo(() => {
    const name = (ip: string) => dev.byIp.get(ip)?.hostname || ip;
    const out: Intervention[] = evs
      .filter((e) => e.status === 2 && e.actions & (ACT.block | ACT.limit | ACT.site))
      .map((e) => ({
        key: `aegis-${e.id}`,
        ip: e.target_ip,
        mac: e.target_mac,
        name: name(e.target_ip),
        what: e.actions & ACT.block ? 'cut off from the internet' : e.actions & ACT.site && e.domain ? `may not reach ${e.domain}` : 'speed limited',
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
