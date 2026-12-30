import { Activity, Cpu, FileText, LayoutDashboard, Network, Radar, Scale, Settings, ShieldAlert, ShieldCheck, type LucideIcon } from 'lucide-react';
import type { NavKey } from '../App';

/** The menu follows the work: notice, investigate, respond, verify, report. */
export const PAGES: Record<NavKey, { name: string; about: string; icon: LucideIcon; key: string }> = {
  dashboard: { name: 'Dashboard', about: '', icon: LayoutDashboard, key: 'd' },
  warden: { name: 'WARDEN', about: 'Threat detection', icon: ShieldAlert, key: 'w' },
  atlas: { name: 'ATLAS', about: 'Network map', icon: Network, key: 'a' },
  siphon: { name: 'SIPHON', about: 'Packets and evidence', icon: Activity, key: 'p' },
  sonar: { name: 'SONAR', about: 'Open ports and CVEs', icon: Radar, key: 's' },
  aegis: { name: 'AEGIS', about: 'Automatic response', icon: ShieldCheck, key: 'e' },
  arbiter: { name: 'ARBITER', about: 'Site blocks and speed limits', icon: Scale, key: 'b' },
  sensors: { name: 'Sensors', about: 'Agents, probes and routers', icon: Cpu, key: 'n' },
  dossier: { name: 'DOSSIER', about: 'Device and compliance reports', icon: FileText, key: 'r' },
  settings: { name: 'Settings', about: '', icon: Settings, key: 'o' },
};

export const GROUPS: Array<[string, NavKey[]]> = [
  ['Notice', ['dashboard', 'warden', 'atlas']],
  ['Investigate', ['siphon', 'sonar']],
  ['Respond', ['aegis', 'arbiter']],
  ['Verify', ['sensors']],
  ['Report', ['dossier']],
];
