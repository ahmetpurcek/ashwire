/// <reference types="vite/client" />
import type { DeviceItem } from './types';

export type DeviceKind =
  | 'server' | 'nas' | 'switch' | 'router' | 'pc' | 'laptop' | 'phone' | 'camera' | 'tv' | 'printer' | 'ap' | 'iot' | 'unknown';

export const KIND_NAME: Record<DeviceKind, string> = {
  server: 'Server', nas: 'Storage', switch: 'Switch', router: 'Router', pc: 'Computer', laptop: 'Laptop', phone: 'Phone or tablet',
  camera: 'Camera', tv: 'TV', printer: 'Printer', ap: 'Access point', iot: 'Smart device', unknown: 'Not identified',
};

/** Groups of the overview while no floors are set up. */
export const KIND_GROUPS: Array<[string, DeviceKind[]]> = [
  ['Servers and network', ['server', 'nas', 'switch', 'router', 'ap']],
  ['Computers', ['pc', 'laptop']],
  ['Phones', ['phone']],
  ['Printers and TVs', ['printer', 'tv']],
  ['Cameras and smart devices', ['camera', 'iot']],
  ['Not identified', ['unknown']],
];

/* First hit wins, so the specific words come before the general ones. The engine
   names some types in Turkish. */
const WORDS: Array<[DeviceKind, RegExp]> = [
  ['camera', /camera|kamera|\bcam[-_ \d]|hikvision|dahua|reolink|axis comm/],
  ['printer', /printer|yaz[iı]c[iı]|\bprn\b|laserjet|officejet|brother|epson|canon|lexmark|kyocera/],
  ['tv', /\btv\b|smart-tv|chromecast|roku|bravia|media/],
  ['nas', /\bnas\b|synology|qnap|truenas/],
  ['ap', /access point|\bap[-_\d]|ubiquiti|unifi|aruba|ruckus/],
  ['switch', /switch|catalyst|procurve/],
  ['router', /router|gateway|modem|mikrotik/],
  ['laptop', /laptop|macbook|thinkpad|notebook|latitude|elitebook/],
  ['server', /server|sunucu|poweredge|supermicro|proliant|proxmox|esxi/],
  ['phone', /iphone|ipad|android|phone|telefon|mobil|tablet|pixel|galaxy/],
  ['iot', /\biot\b|smart|alexa|echo|sonos|hue|tuya|espressif|sensor|plc|scada/],
  ['pc', /bilgisayar|computer|workstation|desktop|windows|imac|\bpc\b|\bpc[-_\d]|linux|macos/],
];

const cache = new Map<string, DeviceKind>();

export function kindOf(d: DeviceItem): DeviceKind {
  if (d.is_gateway) return 'router';
  const text = [d.hostname, d.type, d.vendor, d.model, d.passive_os_hint, d.passive_services].join(' ').toLowerCase();
  let k = cache.get(text);
  if (!k) {
    k = WORDS.find(([, re]) => re.test(text))?.[0] ?? 'unknown';
    if (cache.size > 20000) cache.clear();
    cache.set(text, k);
  }
  return k;
}

const PICTURES = import.meta.glob<string>('../assets/devices/*.webp', { eager: true, query: '?url', import: 'default' });
const picture = (name: string) => PICTURES[`../assets/devices/${name}.webp`];

/** A device that attacks right now is shown as what it is to the others. */
export const ATTACKING = 80, SUSPICIOUS = 15;   /* limits of WARDEN, warden.c */
export const pictureOf = (d: DeviceItem) => picture((d.attack_score ?? 0) >= ATTACKING ? 'attacker' : kindOf(d));

export const nameOf = (d: DeviceItem) => d.hostname || d.ip;
export const measured = (d: DeviceItem) => d.risk_label !== 'NOT MEASURED';
/** The router and this computer: nothing can be done to them. */
export const isOwn = (d: DeviceItem) => d.is_gateway || d.is_local;
/** No tool is offered for these. */
export const isFixed = (d: DeviceItem) => isOwn(d) || Boolean(d.hands_off);
export const whyFixed = (d: DeviceItem) => (d.is_gateway ? 'This is the router' : d.is_local ? 'This is the computer Ashwire runs on' : 'It is on the list of devices that are never touched');
export const trafficOf = (d: DeviceItem) => (d.bps_in ?? 0) + (d.bps_out ?? 0);

/** What needs attention first: who attacks, then the risk. */
export const byUrgency = (a: DeviceItem, b: DeviceItem) => {
  const x = a.attack_score ?? 0, y = b.attack_score ?? 0;
  return (y >= SUSPICIOUS ? y : 0) - (x >= SUSPICIOUS ? x : 0) || b.risk - a.risk || a.ip.localeCompare(b.ip, 'en', { numeric: true });
};

export const SEEN_BY: Record<string, [short: string, long: string]> = {
  full_dpi_span: ['Mirror port', 'A switch port sends a copy of its traffic'],
  endpoint_agent: ['Agent', 'An agent on the device reports'],
  router_flow: ['Router', 'The router reports its connections'],
  active_mitm: ['Redirected', 'Its traffic is redirected through this computer'],
  arp_only: ['Not seen', 'Only known to exist. Its traffic is not visible'],
};
