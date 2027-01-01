import type { AegisEvent, AegisRule, ArbiterObservation, WardenAlert } from './types';

export const ACT = { notify: 1, watch: 2, cut: 4, limit: 8, site: 16, scan: 32, record: 64, webhook: 128, chain: 256 } as const;

/** What a rule can do, in the order of its force, and what that means for the device. */
export const ACTIONS: Array<[bit: number, name: string, what: string]> = [
  [ACT.cut, 'Isolate the device', 'It loses the internet and all behind the router. Neighbours in its segment still reach it'],
  [ACT.limit, 'Limit its speed', 'Needs its traffic to pass through Ashwire'],
  [ACT.site, 'Block the site', 'For this device only, with ARBITER'],
  [ACT.chain, 'Playbook chain', 'Saves packets, scans, and isolates it when it has a hole that is used in attacks or rated 9 and higher'],
  [ACT.record, 'Save packets', 'Records until the answer ends. The file is next to the evidence in SIPHON'],
  [ACT.scan, 'Scan its ports', 'The 100 most used, with SONAR'],
  [ACT.watch, 'Watch it', 'WARDEN raises alerts for it from then on'],
  [ACT.notify, 'Notify', 'Through the channels in Settings'],
  [ACT.webhook, 'Call a webhook', 'For a SIEM, a ticket system or a chat'],
];

/** These take something away from the device. Safe devices are spared from them. */
export const HARD = ACT.cut | ACT.limit | ACT.site;

const speed = (k: number) => (!k ? 'no limit' : k < 1000 ? `${k} kbit/s` : `${Number((k / 1000).toFixed(1))} Mbit/s`);
export const speedText = (down = 0, up = 0) => `${speed(down)} down, ${speed(up)} up`;

export function actionsText(mask: number, x: { rl_down_kbps?: number; rl_up_kbps?: number; domain?: string } = {}): string[] {
  return ACTIONS.filter(([bit]) => mask & bit).map(([bit, name]) =>
    bit === ACT.limit && (x.rl_down_kbps || x.rl_up_kbps) ? `Limit to ${speedText(x.rl_down_kbps, x.rl_up_kbps)}` : bit === ACT.site && x.domain ? `Block ${x.domain}` : name,
  );
}

/** "Limit to 1 Mbit/s" within a sentence */
export const lower = (t: string) => t[0].toLowerCase() + t.slice(1);

export const TRIGGERS = ['WARDEN alert', 'New device', 'Visited site', 'SONAR result', 'Traffic spike'];
export const SEVERITIES = ['', 'low or higher', 'medium or higher', 'high or higher', 'critical'];
const list = (csv: string) => csv.split(',').map((x) => x.trim().replace(/^=(\* )?/, '')).filter(Boolean).join(', ');

/** The condition of a rule as a sentence. */
export function whenText(r: Pick<AegisRule, 'trigger' | 'min_sev' | 'min_conf' | 'threshold_val' | 'pattern'>): string {
  const p = list(r.pattern ?? '');
  switch (r.trigger) {
    case 0:
      return `WARDEN raises an alert that is ${SEVERITIES[r.min_sev] ?? 'high or higher'}${r.min_conf ? `, at least ${r.min_conf}% sure` : ''}${p ? `, about ${p}` : ''}`;
    case 1:
      return `A device joins that was never seen before${p ? `, and its maker, type or name has ${p}` : ''}`;
    case 2:
      return `A device asks for ${p || '(no site given: never fires)'}`;
    case 3:
      return `SONAR finds ${[r.threshold_val && `a CVE rated ${r.threshold_val.toFixed(1)} or higher`, p && `port ${p} open`].filter(Boolean).join(', or ') || 'nothing: no limit given'}`;
    default:
      return `A device moves more than ${((r.threshold_val && r.threshold_val > 10 ? r.threshold_val : 2048) / 1024).toFixed(1)} MB/s`;
  }
}

export const lasts = (sec: number) => (!sec ? 'until somebody ends it' : sec < 120 ? `for ${sec} seconds` : sec < 7200 ? `for ${Math.round(sec / 60)} minutes` : `for ${Number((sec / 3600).toFixed(1))} hours`);

export const STATE = ['Waiting', 'Simulated', 'Running', 'Undone', 'Ended', 'Rejected', 'Protected', 'Failed'];
/** 0 waits, 2 runs, the rest is history */
export const groupOf = (e: AegisEvent) => (e.status === 0 ? 'waiting' : e.status === 2 ? 'running' : 'past');

/** The same comparison as in aegis.c: parts with commas, * and ? as wildcards, else "has it". */
export function matches(csv: string, text: string): boolean {
  const parts = csv.split(',').map((x) => x.trim().toLowerCase()).filter(Boolean), t = text.toLowerCase();
  if (!csv.trim()) return true;
  return parts.some((p) => (/[*?]/.test(p) ? new RegExp(`^${p.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.')}$`, 's').test(t) : t.includes(p)));
}

/** A rule against an alert: "=Name" is the exact name of a WARDEN rule, other words are looked for in name and text. */
export function alertMatches(csv: string, a: Pick<WardenAlert, 'sig_name' | 'description'>): boolean {
  const parts = csv.split(',').map((x) => x.trim()).filter(Boolean), text = `${a.sig_name.slice(0, 63)} ${(a.description ?? '').slice(0, 127)}`;
  return !csv.trim() || parts.some((p) => (p[0] !== '=' ? matches(p, text) : /[*?]/.test(p) ? matches(p.slice(1), a.sig_name) : p.slice(1).toLowerCase() === a.sig_name.toLowerCase()));
}

/** What the simulation of the last days adds up to: which devices Auto would have touched, and how. */
export function simulated(events: AegisEvent[], since: number): { does: Array<{ what: string; ips: string[] }>; spared: string[]; times: number } {
  const would = events.filter((e) => e.status === 1 && e.created_ts >= since), by = new Map<number, Set<string>>();
  for (const e of would) for (const [bit] of ACTIONS) if (e.actions & bit & (HARD | ACT.chain)) by.set(bit, (by.get(bit) ?? new Set()).add(e.target_ip));
  return {
    does: ACTIONS.filter(([bit]) => by.has(bit)).map(([bit, name]) => ({ what: name, ips: [...by.get(bit)!] })),
    spared: [...new Set(events.filter((e) => e.status === 6 && e.created_ts >= since).map((e) => e.target_ip))],
    times: would.length,
  };
}

const RANK: Record<string, number> = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };

/** Which devices a rule would have answered, with what WARDEN and ARBITER hold now. */
export function wouldAnswer(r: Pick<AegisRule, 'trigger' | 'min_sev' | 'min_conf' | 'pattern' | 'target_ip'>, alerts: WardenAlert[], sites: ArbiterObservation[]): { hits: number; ips: string[] } {
  const ips = r.trigger === 0
    ? alerts
        .filter((a) => a.status !== 3 && (RANK[a.severity.toUpperCase()] ?? 0) >= r.min_sev && a.confidence >= r.min_conf && alertMatches(r.pattern, a))
        .map((a) => a.src_ip || a.dst_ip)
    : r.pattern.trim() ? sites.filter((o) => !o.blocked && matches(r.pattern, o.domain)).map((o) => o.ip) : [];
  const mine = ips.filter((ip) => ip && (!r.target_ip || r.target_ip === ip));
  return { hits: mine.length, ips: [...new Set(mine)] };
}
