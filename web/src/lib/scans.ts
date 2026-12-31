import { useEffect, useMemo, useRef, useState } from 'react';
import { api } from './api';
import type { SonarLimit, SonarTargetDetail, SonarTargetSummary } from './types';
import { useLoad } from './useLoad';
import { ashWs } from './ws';

export type ScanPort = SonarTargetDetail['ports'][number];
export type Weakness = ScanPort['vulns'][number];

export interface ScanState {
  running: boolean;
  cve_rules: number;
  cve_user_rules: number;
  nvd_rules: number;
  kev_count: number;
  audit_findings: number;
  cve_updating: boolean;
  cve_update_msg: string;
  /** 0: only the rules that came with Ashwire */
  cve_updated: number;
  target_count: number;
  targets: SonarTargetSummary[];
}

export interface Progress {
  running: boolean;
  targets: number;
  scanned: number;
  total: number;
  open: number;
}

export const LIMIT_TEXT: Record<SonarLimit, string> = {
  connect: 'Ashwire has no right to send raw packets, so it asked with full connections. The target can have logged them.',
  raw: 'Raw or ICMP packets were not possible. Filtered ports can be missing.',
  mac: 'The false MAC address could not be used: the scan came from the real one.',
  decoy: 'The decoys could not be sent: only the real address was visible.',
};

/** The running scan, or null. */
export function useScanProgress(): Progress | null {
  const [p, setP] = useState<Progress | null>(null);
  useEffect(() => ashWs.subscribe((e) => e.type === 'sonar_progress' && setP(e.data?.running ? (e.data as Progress) : null)), []);
  return p;
}

/**
 * What SONAR knows about every target. The list has only numbers, the ports come one
 * target at a time: they are asked for once and again when the numbers change.
 */
export function useScans() {
  const state = useLoad<ScanState>('/api/sonar/results', { on: ['sonar_progress'], every: 15, gap: 2 });
  const [details, setDetails] = useState<Map<string, SonarTargetDetail>>(new Map());
  const had = useRef(new Map<string, string>());
  const targets = state.data?.targets;
  useEffect(() => {
    if (!targets) return;
    let off = false;
    const mark = (t: SonarTargetSummary) => `${t.open_count}/${t.total_vulns}/${t.max_cvss}/${t.scan_type}/${t.is_scanning ? t.total_scanned : 'done'}`;
    const todo = targets.filter((t) => t.open_count > 0 && had.current.get(t.target_ip) !== mark(t)), got = new Map<string, SonarTargetDetail>();
    const known = new Set(targets.map((t) => t.target_ip));
    const show = () => !off && setDetails((m) => new Map([...m, ...got].filter(([ip]) => known.has(ip))));
    const work = async () => {
      for (let t = todo.shift(); t && !off; t = todo.shift()) {
        try {
          got.set(t.target_ip, await api.get<SonarTargetDetail>(`/api/sonar/results?ip=${encodeURIComponent(t.target_ip)}`));
          had.current.set(t.target_ip, mark(t));
        } catch {
          /* gone or no answer: the next round asks again */
        }
        if (got.size % 60 === 0) show();
      }
    };
    void Promise.all(Array.from({ length: 6 }, work)).then(show);
    return () => {
      off = true;
    };
  }, [targets]);
  return { state, details };
}

/** Below this the version fits, but the maker of the system may have patched it without a new number. */
const SURE = 70;
export const isSure = (v: Weakness) => (v.match_confidence ?? 100) >= SURE;
export const LIKELY = 0.1;

export type Urgency = 'used' | 'likely' | 'grave' | 'other' | 'maybe';
export const URGENCY: Array<[Urgency, string, string]> = [
  ['used', 'Attackers use these now', 'On the list of CISA. Fix them within days.'],
  ['likely', 'Likely to be attacked soon', 'EPSS gives them 10% or more for the next 30 days.'],
  ['grave', 'Severe, and nobody can say how likely', 'Rated 9.0 or higher, without a forecast. Treat them like the ones above.'],
  ['other', 'Other weaknesses', 'Less severe or rarely attacked. Fix them with the next update.'],
  ['maybe', 'Perhaps patched already', 'The version is affected, but Linux distributions often patch without a new number. Check the package.'],
];

/** The summary without the marks the engine puts in front: the page shows them in its own way. */
export const plain = (v: Weakness) => v.summary.replace(/^(Likely backport: |\[(CISA )?KEV\] )+/, '');

/** The lowest version that closes all of them, if each one names its version. */
export function closesAll(vulns: Weakness[]): string {
  let top = '';
  for (const v of vulns) {
    const named = [...(v.recommendation ?? '').matchAll(/(\d+(?:\.\d+)+\w*)\+/g)].map((m) => m[1]);
    if (!named.length) return '';
    for (const n of named) if (!top || n.localeCompare(top, 'en', { numeric: true }) > 0) top = n;
  }
  return top;
}

/** One thing to do: update this program there, and all its weaknesses are gone. */
export interface Fix {
  key: string;
  name: string;
  service: string;
  places: Array<{ ip: string; port: number }>;
  vulns: Weakness[];
  worst: Weakness;
  urgency: Urgency;
}

/* used in attacks, then how likely an attack is, then how bad it would be */
export const byDanger = (a: Weakness, b: Weakness) => Number(isSure(b)) - Number(isSure(a)) || Number(b.kev) - Number(a.kev) || b.epss - a.epss || b.cvss - a.cvss;

export function fixesOf(details: Iterable<SonarTargetDetail>): Fix[] {
  const all = new Map<string, Omit<Fix, 'worst' | 'urgency'>>();
  for (const d of details)
    for (const p of d.ports) {
      if (!p.vulns.length) continue;
      const name = [p.product || p.service || 'Unknown service', p.version].filter(Boolean).join(' '), f = all.get(name) ?? { key: name, name, service: p.service, places: [], vulns: [] };
      f.places.push({ ip: d.target_ip, port: p.port });
      for (const v of p.vulns) if (!f.vulns.some((x) => x.cve === v.cve)) f.vulns.push(v);
      all.set(name, f);
    }
  return [...all.values()]
    .map((f) => {
      const vulns = [...f.vulns].sort(byDanger), sure = vulns.filter(isSure);
      const urgency: Urgency = !sure.length ? 'maybe' : sure.some((v) => v.kev) ? 'used' : sure.some((v) => v.epss >= LIKELY) ? 'likely' : sure.some((v) => v.cvss >= 9 && !v.epss) ? 'grave' : 'other';
      return { ...f, vulns, worst: vulns[0], urgency };
    })
    .sort((a, b) => URGENCY.findIndex(([k]) => k === a.urgency) - URGENCY.findIndex(([k]) => k === b.urgency) || byDanger(a.worst, b.worst) || new Set(b.places.map((p) => p.ip)).size - new Set(a.places.map((p) => p.ip)).size);
}

export interface Service {
  key: string;
  port: number;
  protocol: string;
  service: string;
  places: Array<{ ip: string; port: ScanPort }>;
}

/** Which doors stand open in the whole network. */
export function servicesOf(details: Iterable<SonarTargetDetail>): Service[] {
  const all = new Map<string, Service>();
  for (const d of details)
    for (const p of d.ports) {
      if (p.status !== 'open') continue;
      const protocol = p.method?.startsWith('udp') ? 'udp' : p.method === 'ip-proto' ? 'ip' : 'tcp', key = `${p.port}/${protocol}`;
      const s = all.get(key) ?? { key, port: p.port, protocol, service: p.service, places: [] };
      s.places.push({ ip: d.target_ip, port: p });
      all.set(key, s);
    }
  return [...all.values()].sort((a, b) => b.places.length - a.places.length || a.port - b.port);
}
