import type { ArbiterRule } from './types';

export const METHODS: Array<[id: number, name: string, what: string]> = [
  [3, 'Name and connection', 'The name leads nowhere, and connections that start anyway are cut. Recommended'],
  [1, 'Name only (DNS sinkhole)', 'The name leads to the sinkhole address. A device that knows the address still gets through'],
  [2, 'Connection only (TCP reset)', 'The name works, the connection is cut. For addresses instead of names'],
];
export const methodName = (id: number) => METHODS.find(([k]) => k === id)?.[1] ?? 'Name and connection';

/** "https://www.a.com/x, *.b.com" as the names that ARBITER takes */
export const sitesOf = (text: string) => [...new Set(text.split(/[\s,;]+/).map((x) => x.toLowerCase().replace(/^[a-z]+:\/\//, '').replace(/[/?#].*$/, '').replace(/:\d+$/, '')).filter(Boolean))];
/** a name, an address or a pattern with stars */
export const isSite = (x: string) => /^(\*|[a-z0-9*_-]+(\.[a-z0-9*_-]+)+|\*[a-z0-9_-]{2,}\*?|[a-z0-9_-]{2,}\*)$/.test(x);

/** The same comparison as dc_domain_match in arbiter.c. */
export function siteMatches(rule: string, domain: string): boolean {
  if (rule === '*' || rule === domain) return true;
  if (/^\*\.[^*]+$/.test(rule)) return siteMatches(rule.slice(2), domain);
  if (rule.includes('*')) return new RegExp(`^${rule.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`).test(domain);
  return domain.endsWith(`.${rule}`);
}

export const rulesFor = (rules: ArbiterRule[], ip: string, domain: string) => rules.filter((r) => (r.ip === '*' || r.ip === ip) && siteMatches(r.domain, domain));
export const rulePath = (r: Pick<ArbiterRule, 'ip' | 'domain'>) => `/api/arbiter/rules?ip=${encodeURIComponent(r.ip)}&domain=${encodeURIComponent(r.domain)}`;
