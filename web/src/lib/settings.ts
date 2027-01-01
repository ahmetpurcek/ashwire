/* What the engine keeps as settings, and the words for it. */

export interface Settings {
  retention_days: number;
  geoip_online: boolean;
  restore_blocks_on_start: boolean;
  restore_redirect_on_start: boolean;
  auto_update: boolean;
  abusech_key_set?: boolean;
  capture_mode: 'passive' | 'mirror' | 'redirect';
  capture_iface?: string;
  /** more cards to listen on, and the address ranges of the site, with commas */
  extra_ifaces?: string;
  own_networks?: string;
  whitelabel_company?: string;
  whitelabel_client?: string;
  /** networks that may open the console, '' = all; only administrators get it */
  web_allow?: string;
  your_address?: string;
}

export interface Card {
  name: string;
  ip: string;
  mac: string;
  cidr: string;
  kind: string;
  operstate: string;
  is_up: boolean;
  is_default: boolean;
}

export interface Notify {
  enabled: boolean;
  rate_limit_per_min?: number;
  sent_ok: number;
  sent_fail: number;
  last_status: string;
  [key: string]: string | number | boolean | undefined;
}

export interface AuditEntry {
  id: number;
  ts: number;
  username: string;
  client_ip: string;
  action: string;
  target: string;
  params: string;
  result_code: number;
}

interface Field {
  key: string;
  label: string;
  hint?: string;
  type?: 'number' | 'switch';
  /** never sent back by the engine; this field tells whether one is saved */
  saved?: string;
  optional?: boolean;
  placeholder?: string;
}

export interface Channel {
  id: string;
  name: string;
  on: string;
  what: string;
  fields: Field[];
}

export const CHANNELS: Channel[] = [
  { id: 'email', name: 'E-mail', on: 'smtp_enabled', what: 'Through a mail server of yours.', fields: [
    { key: 'smtp_host', label: 'Mail server', placeholder: 'smtp.example.com' },
    { key: 'smtp_port', label: 'Port', type: 'number', hint: 'Usually 587. The connection is encrypted when the server offers STARTTLS; port 465 does not work.' },
    { key: 'smtp_from', label: 'From', placeholder: 'ashwire@example.com' },
    { key: 'smtp_to', label: 'To', placeholder: 'security@example.com' },
    { key: 'smtp_user', label: 'User name', optional: true },
    { key: 'smtp_pass', label: 'Password', saved: 'has_smtp_pass', optional: true },
  ] },
  { id: 'telegram', name: 'Telegram', on: 'tg_enabled', what: 'A bot of yours writes to you or to a group.', fields: [
    { key: 'tg_bot_token', label: 'Token of the bot', saved: 'has_tg_token', hint: 'BotFather gives it to you when you make the bot.' },
    { key: 'tg_chat_id', label: 'Chat ID', placeholder: '-1001234567890' },
  ] },
  { id: 'slack', name: 'Slack', on: 'slack_enabled', what: 'Into one channel of your workspace.', fields: [
    { key: 'slack_webhook', label: 'Incoming webhook', saved: 'has_slack_webhook', placeholder: 'https://hooks.slack.com/services/…' },
  ] },
  { id: 'discord', name: 'Discord', on: 'discord_enabled', what: 'Into one channel of your server.', fields: [
    { key: 'discord_webhook', label: 'Webhook of the channel', saved: 'has_discord_webhook', placeholder: 'https://discord.com/api/webhooks/…' },
  ] },
  { id: 'webhook', name: 'Webhook', on: 'webhook_enabled', what: 'As JSON to any address, for example your ticket system.', fields: [
    { key: 'webhook_url', label: 'Address', placeholder: 'https://example.com/ashwire' },
    { key: 'webhook_header', label: 'Extra header', optional: true, placeholder: 'Authorization: Bearer …' },
    { key: 'webhook_hmac', label: 'Secret for the signature', saved: 'has_webhook_hmac', optional: true, hint: 'With it, each message carries X-Ashwire-Signature (HMAC SHA-256), so that the receiver can check it.' },
  ] },
  { id: 'syslog', name: 'Syslog', on: 'syslog_enabled', what: 'In CEF, to a log server or SIEM.', fields: [
    { key: 'syslog_host', label: 'Server', placeholder: '192.168.1.20' },
    { key: 'syslog_port', label: 'Port', type: 'number' },
    { key: 'syslog_tcp', label: 'Send over TCP', type: 'switch', hint: 'Off: over UDP. Neither is encrypted.' },
  ] },
  { id: 'file', name: 'File', on: 'jsonl_enabled', what: 'One JSON line per event, on this computer.', fields: [
    { key: 'jsonl_path', label: 'Path of the file' },
  ] },
];

/** Everything it needs is there. */
export const complete = (c: Channel, n: Notify) => c.fields.every((f) => f.optional || f.type || Boolean(f.saved ? n[f.saved] : n[f.key]));

export const TRIGGERS = [
  ['trig_crit_high', 'High and critical alerts', 'What WARDEN reports as serious'],
  ['trig_new_mac', 'A device nobody knows', 'Its hardware address was never seen here'],
  ['trig_crit_cve', 'Critical vulnerabilities', 'What SONAR finds on a device'],
  ['trig_aegis', 'Automatic actions', 'When AEGIS blocks, limits or isolates'],
] as const;

const AREA: Record<string, string> = { ai: 'AI', arbiter: 'ARBITER', aegis: 'AEGIS', atlas: 'ATLAS', warden: 'WARDEN', siphon: 'SIPHON', sonar: 'SONAR', dossier: 'DOSSIER', auth: 'Account' };
const WORD: Record<string, string> = {
  add: 'added', del: 'deleted', delete: 'deleted', remove: 'removed', update: 'changed', set: 'set', create: 'created', start: 'started', stop: 'stopped', upload: 'uploaded', clear: 'cleared', reset: 'reset',
  revert: 'undone', export: 'made', toggle: 'switched', enroll: 'made', revoke: 'revoked', reload: 'read again', bpf: 'capture filter set', test: 'tested', approve: 'proposal approved', reject: 'proposal rejected',
};
const FULL: Record<string, string> = {
  'auth.login': 'Signed in', 'auth.login_failed': 'Wrong name or password', 'auth.locked_out': 'Too many wrong tries', 'auth.code_failed': 'Wrong code of the second step', 'auth.recovery_code_used': 'Signed in with a recovery code',
  'auth.password_reset': 'Password reset on the computer', 'user.create': 'User added on the computer', 'auth.logout': 'Signed out', 'auth.password_change': 'Own password changed', 'auth.two_step_on': 'Two-step sign-in on', 'auth.two_step_off': 'Two-step sign-in off',
  'setup.first_admin': 'First administrator', 'device.arp_block': 'Device cut off or let back', 'device.mitm': 'Redirection of a device', 'devices.scan': 'Search for devices', 'system.backup': 'Backup downloaded',
  'system.restore': 'Backup handed in', 'system.restore_cancel': 'Restore cancelled', 'system.retention': 'Old records deleted', 'sensors.switch_save': 'Switch saved', 'sensors.switch_remove': 'Switch taken off', 'device.switch_port': 'Switch port opened or closed', 'system.iface_switch': 'Network card changed', 'system.tls_cert_install': 'Own certificate installed',
  'bootstrap.token_create': 'Installation link made', 'ai.execute_action': 'AI proposal carried out', 'aegis.emergency_undo': 'AEGIS: everything undone', 'aegis.mode_set': 'AEGIS: mode set',
};

/** `arbiter.rule_add` in plain words. */
export function actionText(a: string): string {
  if (FULL[a]) return FULL[a];
  const [area, rest = ''] = a.split('.'), words = rest.split('_'), last = words.pop() ?? '';
  return `${AREA[area] ?? area[0]?.toUpperCase() + area.slice(1)}: ${[...words, WORD[last] ?? last].join(' ')}`;
}
