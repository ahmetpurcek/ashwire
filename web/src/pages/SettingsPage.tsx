import React, { useCallback, useEffect, useState } from 'react';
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
  const [subTab, setSubTab] = useState<'general' | 'tls' | 'notifications' | 'access'>('general');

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

  return (
    <div style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }}>
      <div className="subnav-bar">
        <div className="subnav-tabs">
          {[
            { id: 'general', label: 'General & AI' },
            { id: 'tls', label: 'TLS & Certificates' },
            { id: 'notifications', label: 'Notifications' },
            { id: 'access', label: 'Users & Audit Log' },
          ].map((t) => (
            <button
              key={t.id}
              type="button"
              className="subnav-tab"
              data-active={subTab === t.id}
              onClick={() => setSubTab(t.id as typeof subTab)}
            >
              {t.label}
            </button>
          ))}
        </div>
        {isAdmin && (
          <a className="btn btn-sm" href="/api/system/backup">
            <Download size={12} />
            SQLite Backup{(status?.db_bytes ?? 0) > 0 ? ` (${formatBytes(status!.db_bytes)})` : ''}
          </a>
        )}
      </div>

      <div className="page-scroll" style={{ maxWidth: 1320, width: '100%' }}>
        {subTab === 'general' && (
          <div className="grid-2">
            <form
              className="panel"
              onSubmit={async (e) => {
                e.preventDefault();
                try {
                  await api.put('/api/settings', settings);
                  await api.post('/api/system/retention', { keep_days: settings.retention_days });
                  push('Settings and retention saved');
                } catch (err) {
                  push(err instanceof Error ? err.message : 'Failed to save settings', 'error');
                }
              }}
            >
              <span className="panel-title">Engine &amp; Retention</span>
              <div className="field">
                <label className="field-label">SQLite Data Retention (days)</label>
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
                <label className="field-label">Capture Posture</label>
                <select
                  className="select"
                  value={settings.capture_mode}
                  onChange={(e) => setSettings({ ...settings, capture_mode: e.target.value })}
                  disabled={!isAdmin}
                >
                  <option value="passive">Passive First (zero ARP disruption)</option>
                  <option value="mirror">SPAN / Mirror Port Full DPI</option>
                </select>
              </div>
              <div className="kv-row">
                <span style={{ fontSize: 12.5 }}>Online GeoIP / ASN lookup fallback</span>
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
                <span style={{ fontSize: 12.5 }}>Restore Arbiter rules on startup</span>
                <Switch.Root
                  className="switch-root"
                  checked={settings.arbiter_restore_on_start}
                  disabled={!isAdmin}
                  onCheckedChange={(v) => setSettings({ ...settings, arbiter_restore_on_start: v })}
                >
                  <Switch.Thumb className="switch-thumb" />
                </Switch.Root>
              </div>
              <button type="submit" className="btn btn-white" style={{ alignSelf: 'flex-start' }} disabled={!isAdmin}>
                Save Settings
              </button>
            </form>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <form
                className="panel"
                onSubmit={async (e) => {
                  e.preventDefault();
                  try {
                    await api.put('/api/ai/config', { api_key: aiKey.trim() });
                    setAiKey('');
                    push('AI provider key saved');
                  } catch (err) {
                    push(err instanceof Error ? err.message : 'Failed to save AI key', 'error');
                  }
                }}
              >
                <span className="panel-title">AI Assistant (Local LLM / BYOK)</span>
                <input
                  type="password"
                  className="input mono"
                  value={aiKey}
                  onChange={(e) => setAiKey(e.target.value)}
                  placeholder="Optional BYOK API key..."
                  disabled={!isAdmin}
                />
                <div style={{ display: 'flex', gap: 8 }}>
                  <button type="submit" className="btn btn-white" disabled={!isAdmin}>
                    Save Key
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
                    Test Connection
                  </button>
                </div>
              </form>

              <form
                className="panel"
                onSubmit={async (e) => {
                  e.preventDefault();
                  if (!licKey.trim()) return;
                  try {
                    await api.post('/api/license', { key: licKey.trim() });
                    setLicKey('');
                    push('License activated');
                    loadAll();
                  } catch (err) {
                    push(err instanceof Error ? err.message : 'Invalid license key', 'error');
                  }
                }}
              >
                <div className="panel-head-plain">
                  <span className="panel-title">License</span>
                  <span className={`pill ${license.valid ? 'pill-signal' : 'pill-amber'}`}>
                    <Key size={11} /> {license.tier || 'Community'}
                  </span>
                </div>
                <p className="muted" style={{ fontSize: 12 }}>
                  {license.status || 'Offline Ed25519 signature verification.'}
                </p>
                {isAdmin && (
                  <div style={{ display: 'flex', gap: 8 }}>
                    <input className="input mono" value={licKey} onChange={(e) => setLicKey(e.target.value)} placeholder="License key..." />
                    <button type="submit" className="btn btn-white" disabled={!licKey.trim()}>
                      Activate
                    </button>
                  </div>
                )}
              </form>
            </div>
          </div>
        )}

        {subTab === 'tls' && (
          <div className="grid-2">
            <div className="panel">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <ShieldCheck size={16} color="var(--amber)" />
                <span className="panel-title">Local Ashwire Root CA</span>
              </div>
              <p className="secondary" style={{ fontSize: 12.5 }}>
                Install the local Root CA once on LAN workstations to trust HTTPS with zero browser warnings.
              </p>
              <div className="kv-row">
                <span className="kv-label">Endpoint</span>
                <span className="kv-val mono">
                  https://{status?.lan_ip || '127.0.0.1'}:{status?.https_port || 8443}
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-label">SHA-256 Pin</span>
                <span className="kv-val mono truncate" style={{ maxWidth: 260 }}>
                  {status?.cert_fp || '—'}
                </span>
              </div>
              <a className="btn btn-white" style={{ alignSelf: 'flex-start' }} href="/api/system/ca.crt">
                <Download size={13} /> Download ashwire-root-ca.crt
              </a>
            </div>

            <form
              className="panel"
              onSubmit={async (e) => {
                e.preventDefault();
                try {
                  await api.post('/api/system/tls-cert', { cert_pem: certPem, key_pem: keyPem });
                  setCertPem('');
                  setKeyPem('');
                  push('Custom TLS certificate installed (restart ashwire to apply)');
                } catch (err) {
                  push(err instanceof Error ? err.message : 'TLS certificate validation failed', 'error');
                }
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Lock size={15} />
                <span className="panel-title">Custom PEM Certificate</span>
              </div>
              <textarea
                className="textarea mono"
                value={certPem}
                onChange={(e) => setCertPem(e.target.value)}
                placeholder="-----BEGIN CERTIFICATE-----"
                disabled={!isAdmin}
              />
              <textarea
                className="textarea mono"
                value={keyPem}
                onChange={(e) => setKeyPem(e.target.value)}
                placeholder="-----BEGIN PRIVATE KEY-----"
                disabled={!isAdmin}
              />
              <button type="submit" className="btn btn-white" style={{ alignSelf: 'flex-start' }} disabled={!isAdmin || !certPem.trim() || !keyPem.trim()}>
                Validate &amp; Install
              </button>
            </form>
          </div>
        )}

        {subTab === 'notifications' && notif && (
          <form
            className="panel"
            onSubmit={async (e) => {
              e.preventDefault();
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
                push('Notification channels saved');
                loadAll();
              } catch (err) {
                push(err instanceof Error ? err.message : 'Failed to save notifications', 'error');
              }
            }}
          >
            <div className="panel-head-plain">
              <span className="panel-title">
                <Bell size={15} /> Alert Delivery Channels
              </span>
              {isAdmin && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() =>
                    api
                      .post<{ status: string }>('/api/notifications/test')
                      .then((r) => push(r.status || 'Test alert sent'))
                      .catch((err) => push(err.message, 'error'))
                  }
                >
                  Send Test
                </button>
              )}
            </div>
            <div className="grid-2" style={{ gap: 16 }}>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                {[
                  { key: 'enabled', label: 'Master notifications enabled' },
                  { key: 'trig_crit_high', label: 'Critical & High WARDEN alerts' },
                  { key: 'trig_new_mac', label: 'New unknown MAC on LAN' },
                  { key: 'trig_aegis', label: 'AEGIS automated actions' },
                  { key: 'jsonl_enabled', label: 'Local SIEM JSONL export' },
                ].map((item) => (
                  <div key={item.key} className="kv-row">
                    <span style={{ fontSize: 12.5 }}>{item.label}</span>
                    <Switch.Root
                      className="switch-root"
                      checked={Boolean((notif as any)[item.key])}
                      disabled={!isAdmin}
                      onCheckedChange={(v) => setNotif({ ...notif, [item.key]: v })}
                    >
                      <Switch.Thumb className="switch-thumb" />
                    </Switch.Root>
                  </div>
                ))}
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <div className="grid-2">
                  <input type="password" className="input mono" value={tgToken} onChange={(e) => setTgToken(e.target.value)} placeholder="Telegram bot token" />
                  <input className="input mono" value={notif.tg_chat_id} onChange={(e) => setNotif({ ...notif, tg_chat_id: e.target.value, tg_enabled: !!e.target.value })} placeholder="Telegram chat ID" />
                </div>
                <input type="password" className="input mono" value={slackHook} onChange={(e) => setSlackHook(e.target.value)} placeholder="Slack webhook URL" />
                <input type="password" className="input mono" value={discordHook} onChange={(e) => setDiscordHook(e.target.value)} placeholder="Discord webhook URL" />
                <div style={{ display: 'flex', gap: 8 }}>
                  <input className="input mono" value={notif.syslog_host} onChange={(e) => setNotif({ ...notif, syslog_host: e.target.value, syslog_enabled: !!e.target.value })} placeholder="Syslog host" />
                  <input className="input mono" style={{ width: 90 }} type="number" value={notif.syslog_port || 514} onChange={(e) => setNotif({ ...notif, syslog_port: Number(e.target.value) })} />
                </div>
              </div>
            </div>
            <button type="submit" className="btn btn-white" style={{ alignSelf: 'flex-start' }} disabled={!isAdmin}>
              Save Notifications
            </button>
          </form>
        )}

        {subTab === 'access' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {isAdmin && (
              <div className="grid-2">
                <form
                  className="panel"
                  onSubmit={async (e) => {
                    e.preventDefault();
                    try {
                      await api.post('/api/users', { username: newUser.trim(), password: newPass, role: newRole });
                      setNewUser('');
                      setNewPass('');
                      push('User created');
                      loadAll();
                    } catch (err) {
                      push(err instanceof Error ? err.message : 'Unable to create user', 'error');
                    }
                  }}
                >
                  <span className="panel-title">Create RBAC Account</span>
                  <input className="input" value={newUser} onChange={(e) => setNewUser(e.target.value)} placeholder="Username" required />
                  <div className="grid-2">
                    <input type="password" className="input" value={newPass} onChange={(e) => setNewPass(e.target.value)} placeholder="Password (8+ chars)" required />
                    <select className="select" value={newRole} onChange={(e) => setNewRole(e.target.value as 'analyst' | 'admin')}>
                      <option value="analyst">Analyst (read + triage)</option>
                      <option value="admin">Admin (full control)</option>
                    </select>
                  </div>
                  <button type="submit" className="btn btn-white" style={{ alignSelf: 'flex-start' }}>
                    <UserPlus size={13} /> Add User
                  </button>
                </form>

                <div className="panel panel-flush">
                  <div className="panel-head">
                    <span className="panel-title">Accounts ({users.length})</span>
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
                              <span className={`pill ${u.role === 'admin' ? 'pill-amber' : 'pill-steel'}`}>{u.role}</span>
                            </td>
                            <td className="mono muted" style={{ fontSize: 11.5 }}>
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

            <div className="panel panel-flush">
              <div className="panel-head">
                <span className="panel-title">Immutable Audit Log</span>
              </div>
              <div className="table-wrap" style={{ maxHeight: 380, overflowY: 'auto' }}>
                <table className="data-table mono" style={{ fontSize: 12 }}>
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
                        <td className="muted">{formatUnixTime(a.ts)}</td>
                        <td>{a.username}</td>
                        <td className="muted">{a.client_ip}</td>
                        <td style={{ color: 'var(--amber)' }}>{a.action}</td>
                        <td className="secondary">{a.target || '—'}</td>
                        <td className="cell-right">
                          {a.result_code > 0 ? (
                            <span className={`pill ${a.result_code >= 400 ? 'pill-critical' : 'pill-signal'}`}>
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
          </div>
        )}
      </div>
    </div>
  );
}
