export interface AiStatus {
  enabled: boolean;
  provider: string;
  model: string;
  has_api_key: boolean;
  /** 0 not here, 1 downloading, 2 on the disk, 3 starting, 4 running, 5 error */
  local_state: number;
  /** the program that runs the model: is it here, and may Ashwire fetch it itself? */
  engine_found?: boolean;
  engine_fetchable?: boolean;
  model_present?: boolean;
  ram_mb?: number;
  has_gpu?: boolean;
  local_profile: string;
  model_file?: string;
  local_est_mb: number;
  dl_bytes: number;
  dl_total: number;
  local_status: string;
}

/** Whether a question gets an answer now, and by whom. */
export function aiReady(s: AiStatus): boolean {
  return s.has_api_key || (Boolean(s.model_present) && s.engine_found !== false && s.local_state !== 1);
}

export const localWords = (s: AiStatus) => ['Not on this computer yet', 'Being downloaded', 'Ready. It starts when you ask something', 'Starting', 'Running', 'It has a problem'][s.local_state] ?? '';

export const gb = (mb: number) => (mb >= 1000 ? `${(mb / 1000).toFixed(1)} GB` : `${mb} MB`);

export interface Proposal {
  proposal_id?: string;
  action_type: string;
  title: string;
  summary?: string;
  target_ip?: string;
  value: string;
  extra?: string;
}

/** What a proposal does (`ai_tools.c`). Without `effects` it only opens a screen, and analysts may do it too. */
export function proposalWords(p: Proposal): { what: string; button: string; effects?: string[] } {
  const ip = p.target_ip || 'every device';
  switch (p.action_type) {
    case 'focus_host':
      return { what: 'Opens a screen', button: 'Open it' };
    case 'apply_siphon_filter':
      return { what: 'Filters the packets in SIPHON', button: 'Show these packets' };
    case 'telemetry_hunt':
      return { what: 'Searches the traffic log in WARDEN', button: 'Search' };
    case 'add_suricata_rule':
      return { what: 'New rule for WARDEN', button: 'Add the rule', effects: ['WARDEN reports whatever matches this rule, from now on.', 'You can switch it off in WARDEN, under Rules.'] };
    case 'add_suppression':
      return { what: 'WARDEN stays silent', button: 'Stop reporting it', effects: [`"${p.value}" is no longer reported for ${ip}, also when it is a real attack.`, 'You can take this back in WARDEN, under Tuning.'] };
    case 'start_sonar_scan':
      return { what: 'Scan with SONAR', button: 'Start the scan', effects: [`The 100 most common ports of ${p.target_ip || p.value} are tried.`, 'The device can notice it, and very old devices can react badly.'] };
    case 'arbiter_block':
      return { what: 'Block with ARBITER', button: 'Block', effects: [`${p.target_ip ? ip : 'Every device'} can no longer reach ${p.value && p.value !== '*' ? p.value : 'the internet'}.`, 'It stays until you unblock it in ARBITER.'] };
    case 'aegis_create_rule':
      return { what: 'New rule for AEGIS', button: 'Make the rule', effects: ['The rule is made but stays switched off. Look at it in AEGIS, under Rules, and switch it on there.'] };
    case 'save_dossier_note':
      return { what: `Note about ${ip}`, button: 'Save the note', effects: [`It appears in the file and in the reports of ${ip}. A note that is there already is replaced.`] };
    default:
      return { what: p.action_type, button: 'Do it', effects: ['Ashwire carries out what is written here.'] };
  }
}

/** Good first questions for the screen a person looks at. */
export function questions(page: string, ip: string): string[] {
  if (ip) return [`What do the alerts of ${ip} mean?`, `Does ${ip} attack others, or is it attacked?`, `What should I do about ${ip} first?`];
  const first: Record<string, string[]> = {
    siphon: ['Show me only DNS packets that got no answer', 'Who sends the most data to the internet?'],
    sonar: ['Which vulnerabilities should I fix first?', 'Which open ports should not be open?'],
    aegis: ['Suggest a rule against port scans', 'What did AEGIS do, and was it right?'],
    arbiter: ['Which visited sites look dangerous?', 'Who is blocked now, and why?'],
    dossier: ['What are the three most urgent things to do?', 'Explain our risk to somebody who is not a technician'],
    sensors: ['Which devices do we see only half?', 'What do the agents report?'],
  };
  return [...(first[page] ?? ['What is the most urgent thing now?', 'What happened today?']), 'Which devices are at risk, and why?'];
}

/* The engine says it in its own words (`ai_tools.c`). */
const LOOKED: Array<[RegExp, string]> = [
  [/overview/i, 'the network'], [/devices/i, 'the devices'], [/dossier/i, 'the file of the device'], [/WARDEN/, 'alerts'], [/SONAR/, 'ports and vulnerabilities'], [/SIPHON/, 'traffic'],
  [/ATLAS/, 'connections'], [/ARBITER/, 'blocks and rules'], [/historical trends/i, 'the history'], [/agents/i, 'the sensors'], [/story/i, 'the course of the attack'],
];
export function lookedAt(steps: string[]): string {
  const x = [...new Set(steps.filter((t) => !/^Proposed/.test(t)).map((t) => LOOKED.find(([r]) => r.test(t))?.[1] ?? t.replace(/\.+$/, '')))];
  return x.length ? `Looked at ${x.join(', ').replace(/, (?=[^,]*$)/, ' and ')}` : '';
}
