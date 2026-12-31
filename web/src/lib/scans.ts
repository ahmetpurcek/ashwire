import { useEffect, useState } from 'react';
import type { SonarLimit, SonarTargetDetail, SonarTargetSummary } from './types';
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

/** Below this the version fits, but the maker of the system may have patched it without a new number. */
const SURE = 70;
export const isSure = (v: Weakness) => (v.match_confidence ?? 100) >= SURE;
/* used in attacks, then how likely an attack is, then how bad it would be */
export const byDanger = (a: Weakness, b: Weakness) => Number(isSure(b)) - Number(isSure(a)) || Number(b.kev) - Number(a.kev) || b.epss - a.epss || b.cvss - a.cvss;

/** The summary without the marks the engine puts in front: the page shows them in its own way. */
export const plain = (v: Weakness) => v.summary.replace(/^(Likely backport: |\[(CISA )?KEV\] )+/, '');

/** The lowest version that closes all of them, if each one names its version. */
export function closesAll(vulns: Array<{ recommendation?: string }>): string {
  let top = '';
  for (const v of vulns) {
    const named = [...(v.recommendation ?? '').matchAll(/(\d+(?:\.\d+)+\w*)\+/g)].map((m) => m[1]);
    if (!named.length) return '';
    for (const n of named) if (!top || n.localeCompare(top, 'en', { numeric: true }) > 0) top = n;
  }
  return top;
}

export const levelOf = (cvss: number) => (cvss >= 9 ? 'critical' : cvss >= 7 ? 'high' : cvss >= 4 ? 'medium' : cvss > 0 ? 'low' : 'none');
