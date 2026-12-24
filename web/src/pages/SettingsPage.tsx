import React, { useCallback, useEffect, useState } from 'react';
import * as Tabs from '@radix-ui/react-tabs';
import * as Switch from '@radix-ui/react-switch';
import { Bell, Download, Key, Lock, ShieldCheck, UserPlus } from 'lucide-react';
import { api } from '../lib/api';
import { formatBytes, formatUnixTime } from '../lib/format';
import type { SystemStatus } from '../lib/types';
import { useToast } from '../components/ToastContext';

interface SettingsState {
  retention_days: number;
  geoip_online: boolean;
  arbiter_restore_on_start: boolean;
  capture_mode: string;
}

interface NotifierState {
  enabled: boolean;
  trig_crit_high: boolean;
  trig_new_mac: boolean;
  trig_crit_cve: boolean;
  trig_aegis: boolean;
  tg_enabled: boolean;
  tg_chat_id: string;
  slack_enabled: boolean;
  discord_enabled: boolean;
  webhook_enabled: boolean;
  webhook_url: string;
  syslog_enabled: boolean;
  syslog_host: string;
  syslog_port: number;
  jsonl_enabled: boolean;
  sent_ok: number;
  sent_fail: number;
  last_status: string;
}

interface AuditEntry {
  id: number;
  ts: number;
  username: string;
  client_ip: string;
  action: string;
  target: string;
  params: string;
  result_code: number;
}

interface UserRow {
  id: number;
  username: string;
  role: string;
  created_at: number;
}

export function SettingsPage({ status, isAdmin }: { status: SystemStatus | null; isAdmin: boolean }) {
  const { push } = useToast();
  const [tab, setTab] = useState('general');

  const [settings, setSettings] = useState<SettingsState>({
    retention_days: 90,
    geoip_online: false,
    arbiter_restore_on_start: false,
    capture_mode: 'passive',
  });
  const [notif, setNotif] = useState<NotifierState | null>(null);
  const [tgToken, setTgToken] = useState('');
  const [slackHook, setSlackHook] = useState('');
  const [discordHook, setDiscordHook] = useState('');

  const [certPem, setCertPem] = useState('');
  const [keyPem, setKeyPem] = useState('');

  const [users, setUsers] = useState<UserRow[]>([]);
  const [newUser, setNewUser] = useState('');
  const [newPass, setNewPass] = useState('');
  const [newRole, setNewRole] = useState<'analyst' | 'admin'>('analyst');

  const [audit, setAudit] = useState<AuditEntry[]>([]);

  const [aiKey, setAiKey] = useState('');
  const [license, setLicense] = useState({ valid: false, tier: 'Community', holder: '', email: '', expires: '', status: '' });
  const [licKey, setLicKey] = useState('');

  const loadAll = useCallback(() => {
    api.get<SettingsState>('/api/settings').then(setSettings).catch(() => {});
    api.get<NotifierState>('/api/notifications').then(setNotif).catch(() => {});
    api
      .get<{ items: AuditEntry[] }>('/api/audit-log?limit=80')
      .then((r) => setAudit(r.items || []))
      .catch(() => {});
    api.get<typeof license>('/api/license').then(setLicense).catch(() => {});
    if (isAdmin) {
      api
        .get<{ users: UserRow[] }>('/api/users')
        .then((r) => setUsers(r.users || []))
        .catch(() => {});
    }
  }, [isAdmin]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  async function saveGeneral(e: React.FormEvent) {
    e.preventDefault();
    try {
      await api.put('/api/settings', settings);
      await api.post('/api/system/retention', { keep_days: settings.retention_days });
      push('General settings and data retention updated');
    } catch (err) {
      push(err instanceof Error ? err.message : 'Save failed', 'error');
    }
  }

  async function saveNotifications(e: React.FormEvent) {
    e.preventDefault();
    if (!notif) return;
    try {
      await api.put('/api/notifications', {
        ...notif,
        ...(tgToken ? { tg_bot_token: tgToken } : {}),
        ...(slackHook ? { slack_webhook: slackHook } : {}),
        ...(discordHook ? { discord_webhook: discordHook } : {}),
      });
      setTgToken('');
      setSlackHook('');
      setDiscordHook('');
      push('Notification settings saved');
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Save failed', 'error');
    }
  }

  async function createUser(e: React.FormEvent) {
    e.preventDefault();
    if (!newUser.trim() || newPass.length < 8) {
      push('Username and password (min 8 chars) required', 'error');
      return;
    }
    try {
      await api.post('/api/users', { username: newUser.trim(), password: newPass, role: newRole });
      push(`Created ${newRole} user "${newUser.trim()}"`);
      setNewUser('');
      setNewPass('');
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Failed to create user', 'error');
    }
  }

  return (
    <>
      <div className="page-header">
        <div className="page-header-copy">
          <h1>Settings &amp; security</h1>
          <p className="page-subtitle">
            Engine storage, TLS certificates, external alerts, RBAC accounts, AI API keys, and immutable audit trail.
          </p>
        </div>
        <div className="page-actions">
          {isAdmin && (
            <a className="btn" href="/api/system/backup">
              <Download size={14} strokeWidth={1.5} />
              Download SQLite backup{(status?.db_bytes ?? 0) > 0 ? ` (${formatBytes(status!.db_bytes)})` : ''}
            </a>
          )}
        </div>
      </div>

      <Tabs.Root value={tab} onValueChange={setTab}>
        <Tabs.List className="tabs-list">
          <Tabs.Trigger className="tabs-trigger" value="general">
            General &amp; AI
          </Tabs.Trigger>
          <Tabs.Trigger className="tabs-trigger" value="tls">
            TLS &amp; certificates
          </Tabs.Trigger>
          <Tabs.Trigger className="tabs-trigger" value="notifications">
            Notifications
          </Tabs.Trigger>
          <Tabs.Trigger className="tabs-trigger" value="access">
            Users &amp; audit log
          </Tabs.Trigger>
        </Tabs.List>

        <Tabs.Content value="general" style={{ marginTop: 16 }}>
          <div className="grid-2">
            <form className="card" onSubmit={saveGeneral}>
              <h2>Engine &amp; retention</h2>
              <div className="field">
                <label className="field-label">SQLite data retention (days)</label>
                <input
                  className="input mono"
                  type="number"
                  min={1}
                  max={3650}
                  value={settings.retention_days}
                  onChange={(e) => setSettings({ ...settings, retention_days: Number(e.target.value) })}
                  disabled={!isAdmin}
                />
              </div>
              <div className="field">
                <label className="field-label">Default capture posture</label>
                <select
                  className="select"
                  value={settings.capture_mode}
                  onChange={(e) => setSettings({ ...settings, capture_mode: e.target.value })}
                  disabled={!isAdmin}
                >
                  <option value="passive">Passive first (zero ARP disruption)</option>
                  <option value="mirror">SPAN / Mirror port full DPI</option>
                </select>
              </div>
              <div className="kv-row">
                <div>
                  <div style={{ fontWeight: 500, fontSize: 13 }}>Online GeoIP / ASN enrichment</div>
                  <div className="muted" style={{ fontSize: 12 }}>
                    Falls back to online lookup when local MMDB lacks an external IP.
                  </div>
                </div>
                <Switch.Root
                  className="switch-root"
                  checked={settings.geoip_online}
                  disabled={!isAdmin}
                  onCheckedChange={(v) => setSettings({ ...settings, geoip_online: v })}
                >
                  <Switch.Thumb className="switch-thumb" />
                </Switch.Root>
              </div>
              <div className="kv-row">
                <div>
                  <div style={{ fontWeight: 500, fontSize: 13 }}>Restore Arbiter rules on startup</div>
                  <div className="muted" style={{ fontSize: 12 }}>
                    Re-applies saved domain blocks and tc/HTB rate limits after reboot.
                  </div>
                </div>
                <Switch.Root
                  className="switch-root"
                  checked={settings.arbiter_restore_on_start}
                  disabled={!isAdmin}
                  onCheckedChange={(v) => setSettings({ ...settings, arbiter_restore_on_start: v })}
                >
                  <Switch.Thumb className="switch-thumb" />
                </Switch.Root>
              </div>
              <div>
                <button type="submit" className="btn btn-primary" disabled={!isAdmin}>
                  Save settings
                </button>
              </div>
            </form>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
              <form
                className="card"
                onSubmit={async (e) => {
                  e.preventDefault();
                  try {
                    await api.put('/api/ai/config', { api_key: aiKey.trim() });
                    setAiKey('');
                    push('AI API key saved');
                  } catch (err) {
                    push(err instanceof Error ? err.message : 'Save failed', 'error');
                  }
                }}
              >
                <h2>AI assistant provider (BYOK)</h2>
                <p className="muted" style={{ fontSize: 12.5 }}>
                  Ashwire runs a local model on demand or connects to your own provider key.
                </p>
                <div className="field">
                  <label className="field-label">API key (leave blank to keep local)</label>
                  <input
                    type="password"
                    className="input mono"
                    value={aiKey}
                    onChange={(e) => setAiKey(e.target.value)}
                    placeholder="sk-..."
                    disabled={!isAdmin}
                  />
                </div>
                <div style={{ display: 'flex', gap: 8 }}>
                  <button type="submit" className="btn btn-primary" disabled={!isAdmin}>
                    Save key
                  </button>
                  <button
                    type="button"
                    className="btn"
                    onClick={() =>
                      api
                        .post<{ ok: boolean; message: string }>('/api/ai/test')
                        .then((r) => push(r.message || 'AI connection OK'))
                        .catch((err) => push(err.message, 'error'))
                    }
                  >
                    Test connection
                  </button>
                </div>
              </form>

              <form
                className="card"
                onSubmit={async (e) => {
                  e.preventDefault();
                  if (!licKey.trim()) return;
                  try {
                    await api.post('/api/license', { key: licKey.trim() });
                    setLicKey('');
                    push('License activated');
                    loadAll();
                  } catch (err) {
                    push(err instanceof Error ? err.message : 'Invalid license', 'error');
                  }
                }}
              >
                <div className="card-head-plain">
                  <h2>License</h2>
                  <span className={`badge ${license.valid ? 'badge-signal' : ''}`}>
                    <Key size={12} strokeWidth={1.5} />
                    {license.tier || 'Community'}
                  </span>
                </div>
                <p className="muted" style={{ fontSize: 12.5 }}>
                  {license.status || 'Offline Ed25519 signature verification — no phone-home required.'}
                </p>
                {isAdmin && (
                  <div style={{ display: 'flex', gap: 8 }}>
                    <input
                      className="input mono"
                      value={licKey}
                      onChange={(e) => setLicKey(e.target.value)}
                      placeholder="Paste offline license key..."
                    />
                    <button type="submit" className="btn btn-primary" disabled={!licKey.trim()}>
                      Activate
                    </button>
                  </div>
                )}
              </form>
            </div>
          </div>
        </Tabs.Content>

        <Tabs.Content value="tls" style={{ marginTop: 16 }}>
          <div className="grid-2">
            <div className="card">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <ShieldCheck size={16} strokeWidth={1.5} color="var(--signal)" />
                <h2>Local Ashwire Root CA</h2>
              </div>
              <p className="secondary" style={{ fontSize: 13 }}>
                Ashwire automatically generates a local ECDSA P-256 Root CA and SAN leaf certificate for your LAN IP. Install the Root CA once on admin laptops to trust HTTPS permanently.
              </p>
              <div className="kv-row">
                <span className="kv-label">HTTPS endpoint</span>
                <span className="kv-val mono">
                  https://{status?.lan_ip || '127.0.0.1'}:{status?.https_port || 8443}
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-label">Leaf SHA-256</span>
                <span className="kv-val mono truncate" style={{ maxWidth: 260 }}>
                  {status?.cert_fp || '—'}
                </span>
              </div>
              <div>
                <a className="btn btn-primary" href="/api/system/ca.crt">
                  <Download size={14} strokeWidth={1.5} />
                  Download ashwire-root-ca.crt
                </a>
              </div>
            </div>

            <form
              className="card"
              onSubmit={async (e) => {
                e.preventDefault();
                try {
                  await api.post('/api/system/tls-cert', { cert_pem: certPem, key_pem: keyPem });
                  setCertPem('');
                  setKeyPem('');
                  push('Custom TLS certificate installed — restart ashwire to activate');
                } catch (err) {
                  push(err instanceof Error ? err.message : 'Invalid certificate or key', 'error');
                }
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Lock size={16} strokeWidth={1.5} />
                <h2>Install custom TLS certificate (PEM)</h2>
              </div>
              <div className="field">
                <label className="field-label">Certificate PEM (full chain)</label>
                <textarea
                  className="textarea mono"
                  value={certPem}
                  onChange={(e) => setCertPem(e.target.value)}
                  placeholder="-----BEGIN CERTIFICATE-----"
                  disabled={!isAdmin}
                />
              </div>
              <div className="field">
                <label className="field-label">Private key PEM</label>
                <textarea
                  className="textarea mono"
                  value={keyPem}
                  onChange={(e) => setKeyPem(e.target.value)}
                  placeholder="-----BEGIN PRIVATE KEY-----"
                  disabled={!isAdmin}
                />
              </div>
              <div>
                <button type="submit" className="btn btn-primary" disabled={!isAdmin || !certPem.trim() || !keyPem.trim()}>
                  Validate &amp; install
                </button>
              </div>
            </form>
          </div>
        </Tabs.Content>

        <Tabs.Content value="notifications" style={{ marginTop: 16 }}>
          {notif && (
            <form className="card" onSubmit={saveNotifications}>
              <div className="card-head-plain">
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <Bell size={16} strokeWidth={1.5} />
                  <h2>Alert delivery channels</h2>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <span className="muted mono" style={{ fontSize: 12 }}>
                    {notif.sent_ok} sent · {notif.sent_fail} failed
                  </span>
                  {isAdmin && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() =>
                        api
                          .post<{ ok: boolean; status: string }>('/api/notifications/test')
                          .then((r) => push(r.status || 'Test notification dispatched'))
                          .catch((err) => push(err.message, 'error'))
                      }
                    >
                      Send test
                    </button>
                  )}
                </div>
              </div>

              <div className="grid-2" style={{ gap: 16 }}>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                  <div className="kv-row">
                    <span>Master notifications enabled</span>
                    <Switch.Root
                      className="switch-root"
                      checked={notif.enabled}
                      disabled={!isAdmin}
                      onCheckedChange={(v) => setNotif({ ...notif, enabled: v })}
                    >
                      <Switch.Thumb className="switch-thumb" />
                    </Switch.Root>
                  </div>
                  <div className="kv-row">
                    <span>Critical &amp; High IDS alerts</span>
                    <Switch.Root
                      className="switch-root"
                      checked={notif.trig_crit_high}
                      disabled={!isAdmin}
                      onCheckedChange={(v) => setNotif({ ...notif, trig_crit_high: v })}
                    >
                      <Switch.Thumb className="switch-thumb" />
                    </Switch.Root>
                  </div>
                  <div className="kv-row">
                    <span>New unknown MAC on LAN</span>
                    <Switch.Root
                      className="switch-root"
                      checked={notif.trig_new_mac}
                      disabled={!isAdmin}
                      onCheckedChange={(v) => setNotif({ ...notif, trig_new_mac: v })}
                    >
                      <Switch.Thumb className="switch-thumb" />
                    </Switch.Root>
                  </div>
                  <div className="kv-row">
                    <span>Sentinel response actions</span>
                    <Switch.Root
                      className="switch-root"
                      checked={notif.trig_aegis}
                      disabled={!isAdmin}
                      onCheckedChange={(v) => setNotif({ ...notif, trig_aegis: v })}
                    >
                      <Switch.Thumb className="switch-thumb" />
                    </Switch.Root>
                  </div>
                  <div className="kv-row">
                    <span>Local SIEM JSONL export</span>
                    <Switch.Root
                      className="switch-root"
                      checked={notif.jsonl_enabled}
                      disabled={!isAdmin}
                      onCheckedChange={(v) => setNotif({ ...notif, jsonl_enabled: v })}
                    >
                      <Switch.Thumb className="switch-thumb" />
                    </Switch.Root>
                  </div>
                </div>

                <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                  <div className="field">
                    <label className="field-label">Telegram Bot Token &amp; Chat ID</label>
                    <div className="grid-2" style={{ gap: 8 }}>
                      <input
                        type="password"
                        className="input mono"
                        value={tgToken}
                        onChange={(e) => setTgToken(e.target.value)}
                        placeholder="Bot token (optional update)"
                        disabled={!isAdmin}
                      />
                      <input
                        className="input mono"
                        value={notif.tg_chat_id}
                        onChange={(e) => setNotif({ ...notif, tg_chat_id: e.target.value, tg_enabled: !!e.target.value })}
                        placeholder="Chat ID"
                        disabled={!isAdmin}
                      />
                    </div>
                  </div>
                  <div className="field">
                    <label className="field-label">Slack / Discord Webhook URL</label>
                    <div className="grid-2" style={{ gap: 8 }}>
                      <input
                        type="password"
                        className="input mono"
                        value={slackHook}
                        onChange={(e) => setSlackHook(e.target.value)}
                        placeholder="Slack webhook URL"
                        disabled={!isAdmin}
                      />
                      <input
                        type="password"
                        className="input mono"
                        value={discordHook}
                        onChange={(e) => setDiscordHook(e.target.value)}
                        placeholder="Discord webhook URL"
                        disabled={!isAdmin}
                      />
                    </div>
                  </div>
                  <div className="field">
                    <label className="field-label">Syslog server (host : port)</label>
                    <div style={{ display: 'flex', gap: 8 }}>
                      <input
                        className="input mono"
                        value={notif.syslog_host}
                        onChange={(e) =>
                          setNotif({ ...notif, syslog_host: e.target.value, syslog_enabled: !!e.target.value })
                        }
                        placeholder="192.168.1.5"
                        disabled={!isAdmin}
                      />
                      <input
                        className="input mono"
                        style={{ width: 96 }}
                        type="number"
                        value={notif.syslog_port || 514}
                        onChange={(e) => setNotif({ ...notif, syslog_port: Number(e.target.value) })}
                        disabled={!isAdmin}
                      />
                    </div>
                  </div>
                </div>
              </div>

              <div>
                <button type="submit" className="btn btn-primary" disabled={!isAdmin}>
                  Save notification settings
                </button>
              </div>
            </form>
          )}
        </Tabs.Content>

        <Tabs.Content value="access" style={{ marginTop: 16, display: 'flex', flexDirection: 'column', gap: 14 }}>
          {isAdmin && (
            <div className="grid-2">
              <form className="card" onSubmit={createUser}>
                <h2>Create RBAC account</h2>
                <p className="muted" style={{ fontSize: 12.5 }}>
                  <strong>Analyst</strong> accounts can view alerts, triage incidents, and export reports, but cannot run active network blocks or change settings.
                </p>
                <div className="field">
                  <label className="field-label">Username</label>
                  <input className="input" value={newUser} onChange={(e) => setNewUser(e.target.value)} required />
                </div>
                <div className="grid-2" style={{ gap: 10 }}>
                  <div className="field">
                    <label className="field-label">Password (8+ chars)</label>
                    <input
                      type="password"
                      className="input"
                      value={newPass}
                      onChange={(e) => setNewPass(e.target.value)}
                      required
                    />
                  </div>
                  <div className="field">
                    <label className="field-label">Role</label>
                    <select
                      className="select"
                      value={newRole}
                      onChange={(e) => setNewRole(e.target.value as 'analyst' | 'admin')}
                    >
                      <option value="analyst">Analyst (read + triage)</option>
                      <option value="admin">Admin (full control)</option>
                    </select>
                  </div>
                </div>
                <div>
                  <button type="submit" className="btn btn-primary">
                    <UserPlus size={14} strokeWidth={1.5} />
                    Add user
                  </button>
                </div>
              </form>

              <div className="card card-flush">
                <div className="card-head">
                  <h2>Configured accounts</h2>
                  <span className="badge mono">{users.length}</span>
                </div>
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Username</th>
                        <th>Role</th>
                        <th>Created</th>
                      </tr>
                    </thead>
                    <tbody>
                      {users.map((u) => (
                        <tr key={u.id}>
                          <td className="mono">{u.username}</td>
                          <td>
                            <span className={`badge ${u.role === 'admin' ? 'badge-signal' : 'badge-steel'}`}>
                              {u.role}
                            </span>
                          </td>
                          <td className="mono muted" style={{ fontSize: 12 }}>
                            {formatUnixTime(u.created_at)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          <div className="card card-flush">
            <div className="card-head">
              <h2>Immutable audit log</h2>
              <span className="muted" style={{ fontSize: 12.5 }}>
                Every login, block, scan, and configuration change is logged with actor IP.
              </span>
            </div>
            <div className="table-wrap" style={{ maxHeight: 420, overflowY: 'auto' }}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>User</th>
                    <th>Client IP</th>
                    <th>Action</th>
                    <th>Target</th>
                    <th className="cell-right">HTTP</th>
                  </tr>
                </thead>
                <tbody>
                  {audit.map((a) => (
                    <tr key={a.id}>
                      <td className="mono muted" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
                        {formatUnixTime(a.ts)}
                      </td>
                      <td className="mono">{a.username}</td>
                      <td className="mono muted">{a.client_ip}</td>
                      <td className="mono" style={{ fontSize: 12 }}>
                        {a.action}
                      </td>
                      <td className="mono secondary">{a.target || '—'}</td>
                      <td className="cell-right mono">
                        {a.result_code > 0 ? (
                          <span className={`badge ${a.result_code >= 400 ? 'badge-critical' : 'badge-signal'}`}>
                            {a.result_code}
                          </span>
                        ) : (
                          <span className="muted">—</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </Tabs.Content>
      </Tabs.Root>
    </>
  );
}
