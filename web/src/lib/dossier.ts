import { closesAll } from './scans';
import type { DossierHostItem, DossierSummary } from './types';

export type Advice = DossierSummary['recommendations'][number];
export type Event = DossierSummary['timeline'][number];
export type Hole = NonNullable<DossierHostItem['cves']>[number];

export const LEVEL = ['none', 'low', 'medium', 'high', 'critical'];
const rank = (s: string) => Math.max(0, LEVEL.indexOf(s.toLowerCase()));

/** One thing to do, with every device it is to be done on. */
export interface Task {
  key: string;
  priority: number;
  title: string;
  /** what to do in words, one line for each step */
  steps: string[];
  source: string;
  where: Array<{ ip: string; port: number; version: string; holes: Hole[] }>;
  holes: number;
  worst: number;
  /** one of the holes is used in attacks now (CISA KEV) */
  used: boolean;
}

/**
 * People update a program, not a CVE. So the holes of one program are one task, on however many
 * devices it runs, with the version that closes all of them. The other advice stays as it is.
 */
export function tasksOf(hosts: DossierHostItem[], advice: Advice[]): Task[] {
  const programs = new Map<string, Task>(), rest = new Map<string, Task>();
  for (const h of hosts) {
    for (const port of new Set((h.cves ?? []).map((c) => c.port))) {
      const holes = h.cves!.filter((c) => c.port === port), p = h.ports?.find((x) => x.port === port), name = p?.product || p?.service || `the service on port ${port}`;
      const t = programs.get(name) ?? { key: name, priority: 0, title: name, steps: [], source: 'SONAR', where: [], holes: 0, worst: 0, used: false };
      t.where.push({ ip: h.ip, port, version: p?.version ?? '', holes });
      t.holes += holes.length;
      t.worst = Math.max(t.worst, ...holes.map((c) => c.cvss));
      t.priority = Math.max(t.priority, ...holes.map((c) => rank(c.severity)));
      t.used ||= holes.some((c) => c.kev);
      programs.set(name, t);
    }
  }
  for (const t of programs.values()) {
    const all = t.where.flatMap((w) => w.holes), to = closesAll(all);
    t.title = to ? `Update ${t.key} to ${to} or newer` : `Close the holes in ${t.key}`;
    t.steps = to ? [] : [...new Set(all.map((c) => c.recommendation).filter(Boolean))];
  }
  for (const a of advice) {
    if (/^CVE-/.test(a.title)) continue;   /* said above, for its program */
    const key = `${a.title} ${a.action}`, t = rest.get(key) ?? { key, priority: a.priority, title: a.title, steps: [a.action], source: a.category, where: [], holes: 0, worst: 0, used: false };
    t.priority = Math.max(t.priority, a.priority);
    t.where.push({ ip: a.host_ip, port: 0, version: '', holes: [] });
    rest.set(key, t);
  }
  return [...programs.values(), ...rest.values()].sort((a, b) => b.priority - a.priority || Number(b.used) - Number(a.used) || b.holes - a.holes || b.where.length - a.where.length || a.title.localeCompare(b.title));
}

/** Where a piece of advice or an event is looked into. */
export const PAGE_OF: Record<string, 'sonar' | 'warden' | 'arbiter' | 'aegis'> = { SONAR: 'sonar', WARDEN: 'warden', ARBITER: 'arbiter', AEGIS: 'aegis' };

export const FORMATS = [
  ['pdf', 'PDF', 'To print or to send'],
  ['html', 'HTML', 'Opens in every browser, with search'],
  ['md', 'Markdown', 'For wikis and tickets'],
  ['json', 'JSON', 'For other programs'],
  ['csv', 'CSV', 'The findings as a table'],
  ['sarif', 'SARIF', 'For security platforms'],
] as const;
export type Format = (typeof FORMATS)[number][0];
export const fileName = (f: Format, ip = '') => `ashwire-${ip || 'report'}.${f === 'sarif' ? 'sarif.json' : f}`;
