import type { WardenAlert } from './types';

/** 2048 alerts are nobody's work list. What a person can work through are the devices behind them. */
export interface Incident {
  key: string;
  /** a device that does something, or a cause that shows up on many devices */
  kind: 'device' | 'cause';
  /** address of the device, or name of the rule */
  id: string;
  alerts: WardenAlert[];
  level: Level;
  title: string;
  sub: string;
  /** devices it aims at (device), devices it comes from (cause) */
  others: string[];
  tactics: string[];
}

export type Level = 'critical' | 'high' | 'medium' | 'low';
export const LEVELS: Level[] = ['critical', 'high', 'medium', 'low'];
export const levelOf = (a: WardenAlert) => {
  const s = a.severity.toLowerCase() as Level;
  return LEVELS.includes(s) ? s : 'low';
};
/** Hidden while "Hide false alarms" is on. */
export const isDoubtful = (a: WardenAlert) => Boolean(a.doubtful) && !isClosed(a);
export const isClosed = (a: WardenAlert) => a.status === 3 || a.status === 4;

export const STATUS = ['New', 'Reviewing', 'Confirmed', 'False alarm', 'Resolved'];

/* ATT&CK order: how far an attack has come */
export const TACTICS = [
  'Reconnaissance', 'Resource Development', 'Initial Access', 'Execution', 'Persistence', 'Privilege Escalation', 'Stealth', 'Defense Impairment',
  'Credential Access', 'Discovery', 'Lateral Movement', 'Collection', 'Command and Control', 'Exfiltration', 'Impact',
];

const rank = (l: Level) => LEVELS.indexOf(l);
const count = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** The worst on top, then the newest. `asked`: devices that need their own line whatever they did. */
export function incidentsOf(alerts: WardenAlert[], asked: Set<string>): Incident[] {
  const bySource = new Map<string, WardenAlert[]>();
  for (const a of alerts) bySource.set(a.src_ip, [...(bySource.get(a.src_ip) ?? []), a]);

  const out: Incident[] = [], quiet = new Map<string, WardenAlert[]>();
  for (const [ip, list] of bySource) {
    list.sort((a, b) => rank(levelOf(a)) - rank(levelOf(b)) || b.seq - a.seq);
    const level = levelOf(list[0]), names = [...new Set(list.map((a) => a.sig_name))], loud = names.filter((n) => list.some((a) => a.sig_name === n && levelOf(a) !== 'low'));
    /* One medium or low finding is noise until it shows up with something else. */
    if (rank(level) > 1 && loud.length < 2 && !asked.has(ip)) {
      for (const a of list) quiet.set(a.sig_name, [...(quiet.get(a.sig_name) ?? []), a]);
      continue;
    }
    const others = [...new Set(list.map((a) => a.dst_ip))];
    const tactics = TACTICS.filter((t) => list.some((a) => a.mitre_tactic === t));
    out.push({
      key: `d:${ip}`, kind: 'device', id: ip, alerts: list, level, others, tactics, title: list[0].sig_name,
      sub: list.length === 1 ? list[0].description : [`${count(list.length, 'alert')}${others.length > 1 ? ` against ${others.length} addresses` : ''}`, tactics.length > 1 && count(tactics.length, 'ATT&CK tactic')].filter(Boolean).join(', '),
    });
  }
  for (const [name, list] of quiet) {
    list.sort((a, b) => rank(levelOf(a)) - rank(levelOf(b)) || b.seq - a.seq);
    const from = [...new Set(list.map((a) => a.src_ip))];
    out.push({
      key: `c:${name}`, kind: 'cause', id: name, alerts: list, level: levelOf(list[0]), others: from, title: name,
      tactics: TACTICS.filter((t) => list.some((a) => a.mitre_tactic === t)), sub: list[0].fp_reason ? `Probably harmless: ${list[0].fp_reason}` : list[0].description,
    });
  }
  const newest = (i: Incident) => Math.max(...i.alerts.map((a) => a.seq));
  return out.sort((a, b) => Number(a.kind === 'cause') - Number(b.kind === 'cause') || rank(a.level) - rank(b.level) || newest(b) - newest(a));
}

const EVIDENCE: Array<[bit: number, text: string]> = [
  [1 << 7, 'There is no ordinary explanation for it'],
  [1 << 4, 'The content matches a known attack'],
  [1 << 1, 'The connection was established'],
  [1 << 0, 'Far more than normal'],
  [1 << 2, 'Seen more than once'],
  [1 << 3, 'Spread over many ports'],
  [1 << 5, 'Involves an address on the internet'],
  [1 << 6, 'A port that attack tools use'],
];
export const evidenceOf = (a: WardenAlert) => EVIDENCE.filter(([bit]) => (a.evidence_bits ?? 0) & bit).map(([, t]) => t);

/** What the engine found out about the target, in one word. */
export function verdictOf(a: WardenAlert): string {
  if (a.description.includes('POST-EXPLOITATION CONFIRMED')) return 'The attack worked';
  if (a.description.includes('CONFIRMED EXPLOITATION RISK')) return 'The target is vulnerable';
  if (a.description.includes('Attempted/Blocked')) return 'The port is closed';
  return '';
}

export const alertPath = (a: Pick<WardenAlert, 'seq' | 'index'>) => (a.seq > 0 ? `/api/warden/alerts/${a.seq}?by=seq` : `/api/warden/alerts/${a.index}`);
