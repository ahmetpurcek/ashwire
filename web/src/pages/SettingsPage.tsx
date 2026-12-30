import React, { useCallback, useEffect, useState } from 'react';
import * as Switch from '@radix-ui/react-switch';
import { Bell, Download, Key, Lock, ShieldCheck } from 'lucide-react';
import { api } from '../lib/api';
import { formatUnixTime } from '../lib/format';
import { replaceParam } from '../lib/route';
import type { AuthMe, SystemStatus } from '../lib/types';
import { AccountPanel } from '../components/AccountPanel';
import { BackupPanel } from '../components/BackupPanel';
import { UsersPanel } from '../components/UsersPanel';
import { REDIRECT_RISK, devicesText, useConfirm } from '../components/ConfirmContext';
import { useToast } from '../components/ToastContext';

interface SettingsState {
  retention_days: number;
  geoip_online: boolean;
  restore_blocks_on_start: boolean;
  restore_redirect_on_start: boolean;
  auto_update: boolean;
  abusech_key_set?: boolean;
  capture_mode: string;
  capture_iface?: string;
}

interface IfaceOption {
  name: string;
  ip: string;
  mac: string;
  cidr: string;
  kind: string;
  operstate: string;
  is_up: boolean;
  is_default: boolean;
}

interface NotifierState {
  enabled: boolean;
  trig_crit_high: boolean;
  trig_new_mac: boolean;
  trig_crit_cve: boolean;
  trig_aegis: boolean;
  rate_limit_per_min?: number;
  tg_enabled: boolean;
  tg_chat_id: string;
  has_tg_token?: boolean;
  slack_enabled: boolean;
  has_slack_webhook?: boolean;
  discord_enabled: boolean;
  has_discord_webhook?: boolean;
  webhook_enabled: boolean;
  webhook_url: string;
  webhook_header?: string;
  has_webhook_hmac?: boolean;
  smtp_enabled?: boolean;
  smtp_host?: string;
  smtp_port?: number;
  smtp_user?: string;
  has_smtp_pass?: boolean;
  smtp_from?: string;
  smtp_to?: string;
  syslog_enabled: boolean;
  syslog_host: string;
  syslog_port: number;
  syslog_tcp?: boolean;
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

const TABS = [
  { id: 'general', label: 'General & AI' },
  { id: 'tls', label: 'TLS & Certificates' },
  { id: 'notifications', label: 'Notifications' },
  { id: 'access', label: 'Users & Audit Log' },
] as const;

interface SettingsPageProps {
  status: SystemStatus | null;
  isAdmin: boolean;
  me: AuthMe;
  param: string;
  onAccountChanged: () => void;
}

export function SettingsPage({ status, isAdmin, me, param, onAccountChanged }: SettingsPageProps) {
  const { push } = useToast();
  const confirm = useConfirm();
  const [subTab, setSubTab] = useState<(typeof TABS)[number]['id']>('general');
  useEffect(() => {
    setSubTab(TABS.find((t) => t.id === param)?.id ?? 'general');
  }, [param]);

  const [settings, setSettings] = useState<SettingsState>({
    retention_days: 90,
    geoip_online: false,
    restore_blocks_on_start: true,
    restore_redirect_on_start: true,
    auto_update: true,
    capture_mode: 'passive',
    capture_iface: '',
  });
  const [ifaces, setIfaces] = useState<IfaceOption[]>([]);
  const [selectedIface, setSelectedIface] = useState('');
  const [notif, setNotif] = useState<NotifierState | null>(null);
  const [tgToken, setTgToken] = useState('');
  const [slackHook, setSlackHook] = useState('');
  const [discordHook, setDiscordHook] = useState('');
  const [certPem, setCertPem] = useState('');
  const [keyPem, setKeyPem] = useState('');
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [abuseKey, setAbuseKey] = useState('');
  const [aiKey, setAiKey] = useState('');
  const [license, setLicense] = useState({ valid: false, tier: 'Community', holder: '', email: '', expires: '', status: '' });
  const [licKey, setLicKey] = useState('');

  const loadAll = useCallback(() => {
    api
      .get<SettingsState>('/api/settings')
      .then((s) => {
        setSettings(s);
        if (s.capture_iface) setSelectedIface(s.capture_iface);
      })
      .catch(() => {});
    api
      .get<{ interfaces: IfaceOption[] }>('/api/system/ifaces')
      .then((r) => {
        const list = r.interfaces || [];
        setIfaces(list);
        setSelectedIface((prev) => prev || list.find((x) => x.is_default)?.name || list[0]?.name || '');
      })
      .catch(() => {});
    if (isAdmin) {
      api.get<NotifierState>('/api/notifications').then(setNotif).catch(() => {});
      api
        .get<{ items: AuditEntry[] }>('/api/audit-log?limit=80')
        .then((r) => setAudit(r.items || []))
        .catch(() => {});
    }
    api.get<typeof license>('/api/license').then(setLicense).catch(() => {});
  }, [isAdmin]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const notifToggles: Array<{
    key: 'enabled' | 'trig_crit_high' | 'trig_new_mac' | 'trig_crit_cve' | 'trig_aegis' | 'jsonl_enabled';
    label: string;
  }> = [
    { key: 'enabled', label: 'Master notifications enabled' },
    { key: 'trig_crit_high', label: 'Critical & High WARDEN alerts' },
    { key: 'trig_new_mac', label: 'New unknown MAC on LAN' },
    { key: 'trig_crit_cve', label: 'Critical SONAR CVEs' },
    { key: 'trig_aegis', label: 'AEGIS automated actions' },
    { key: 'jsonl_enabled', label: 'Local SIEM JSONL export' },
  ];

  return (
    <div className="settings-shell">
      <div className="subnav-bar">
        <div className="subnav-tabs">
          {TABS.map((t) => (
            <button
              key={t.id}
              type="button"
              className="subnav-tab"
              data-active={subTab === t.id}
              onClick={() => {
                setSubTab(t.id);
                replaceParam('settings', t.id === 'general' ? '' : t.id);
              }}
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>

      <div className="page-scroll settings-scroll">
        {subTab === 'general' && (
          <div className="grid-2">
            <form
              className="panel"
              onSubmit={async (e) => {
                e.preventDefault();
                const n = status?.redirect_candidates ?? 0;
                if (
                  settings.capture_mode === 'redirect' &&
                  status?.capture_policy !== 'redirect' &&
                  !(await confirm({
                    title: 'Redirect the traffic of all watched devices?',
                    description: `Applies while monitoring is on, now to ${devicesText(n)}, and to every device you watch later. ${REDIRECT_RISK}`,
                    confirmLabel: 'Allow redirection',
                    danger: true,
                  }))
                )
                  return;
                try {
                  await api.put('/api/settings', abuseKey.trim() ? { ...settings, abusech_key: abuseKey.trim() } : settings);
                  setAbuseKey('');
                  await api.post('/api/system/retention', { keep_days: settings.retention_days });
                  push('Settings and retention saved');
                  loadAll();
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
                <label className="field-label">Capture Interface</label>
                <div className="settings-inline-row">
                  <select
                    className="select mono"
                    value={selectedIface}
                    onChange={(e) => setSelectedIface(e.target.value)}
                    disabled={!isAdmin || ifaces.length === 0}
                  >
                    {ifaces.length === 0 && (
                      <option value={selectedIface || status?.local_iface || 'eth0'}>
                        {selectedIface || status?.local_iface || 'eth0'}
                      </option>
                    )}
                    {ifaces.map((ifc) => (
                      <option key={ifc.name} value={ifc.name}>
                        {ifc.name} ({ifc.ip || 'no IP'} · {ifc.kind || 'nic'} · {ifc.is_up ? 'up' : 'down'})
                      </option>
                    ))}
                  </select>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={!isAdmin || !selectedIface}
                    onClick={() =>
                      api
                        .put('/api/system/iface', { iface: selectedIface })
                        .then(() => {
                          push(`Capture interface switched to ${selectedIface}`);
                          loadAll();
                        })
                        .catch((err) => push(err.message, 'error'))
                    }
                  >
                    Apply NIC
                  </button>
                </div>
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
                  <option value="mirror">SPAN / Mirror Port Full DPI (never redirects)</option>
                  <option value="redirect">Redirect watched devices (ARP)</option>
                </select>
              </div>
              <div className="kv-row settings-switch-row">
                <span>Online GeoIP / ASN lookup fallback</span>
                <Switch.Root
                  className="switch-root"
                  checked={settings.geoip_online}
                  disabled={!isAdmin}
                  onCheckedChange={(v) => setSettings({ ...settings, geoip_online: v })}
                >
                  <Switch.Thumb className="switch-thumb" />
                </Switch.Root>
              </div>
              <div className="kv-row settings-switch-row">
                <span>After a restart, put blocks, rate limits and quarantines back</span>
                <Switch.Root
                  className="switch-root"
                  checked={settings.restore_blocks_on_start}
                  disabled={!isAdmin}
                  onCheckedChange={(v) => setSettings({ ...settings, restore_blocks_on_start: v })}
                >
                  <Switch.Thumb className="switch-thumb" />
                </Switch.Root>
              </div>
              <div className="kv-row settings-switch-row">
                <span>After a restart, resume redirecting devices' traffic (ARP) on the same network</span>
                <Switch.Root
                  className="switch-root"
                  checked={settings.restore_redirect_on_start}
                  disabled={!isAdmin}
                  onCheckedChange={(v) => setSettings({ ...settings, restore_redirect_on_start: v })}
                >
                  <Switch.Thumb className="switch-thumb" />
                </Switch.Root>
              </div>
              <div className="kv-row settings-switch-row">
                <span>Fetch new threat lists and CVE data from the internet once a day</span>
                <Switch.Root
                  className="switch-root"
                  checked={settings.auto_update}
                  disabled={!isAdmin}
                  onCheckedChange={(v) => setSettings({ ...settings, auto_update: v })}
                >
                  <Switch.Thumb className="switch-thumb" />
                </Switch.Root>
              </div>
              <div className="field">
                <label className="field-label" htmlFor="abusech-key">
                  abuse.ch Auth-Key (free, from{' '}
                  <a href="https://auth.abuse.ch/" target="_blank" rel="noreferrer">
                    auth.abuse.ch
                  </a>
                  )
                </label>
                <div className="settings-inline-row">
                  <input
                    id="abusech-key"
                    className="input mono"
                    type="password"
                    autoComplete="off"
                    value={abuseKey}
                    onChange={(e) => setAbuseKey(e.target.value)}
                    placeholder={settings.abusech_key_set ? 'Saved. Type a new one to replace it' : 'Without it ThreatFox and URLhaus stay off'}
                    disabled={!isAdmin}
                  />
                  {settings.abusech_key_set && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={!isAdmin}
                      onClick={() =>
                        api
                          .put('/api/settings', { abusech_key: '' })
                          .then(() => {
                            setAbuseKey('');
                            push('abuse.ch Auth-Key cleared');
                            loadAll();
                          })
                          .catch((err) => push(err.message, 'error'))
                      }
                    >
                      Clear
                    </button>
                  )}
                </div>
              </div>
              <button type="submit" className="btn btn-white settings-submit-btn" disabled={!isAdmin}>
                Save Settings
              </button>
            </form>

            <div className="settings-stack">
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
                <div className="settings-btn-row">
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
                <p className="muted settings-desc">
                  {license.status || 'Offline Ed25519 signature verification.'}
                </p>
                {isAdmin && (
                  <div className="settings-inline-row">
                    <input className="input mono" value={licKey} onChange={(e) => setLicKey(e.target.value)} placeholder="License key..." />
                    <button type="submit" className="btn btn-white" disabled={!licKey.trim()}>
                      Activate
                    </button>
                  </div>
                )}
              </form>
              {isAdmin && <BackupPanel dbBytes={status?.db_bytes ?? 0} demo={me.demo_mode} />}
            </div>
          </div>
        )}

        {subTab === 'tls' && (
          <div className="grid-2">
            <div className="panel">
              <div className="settings-title-row">
                <ShieldCheck size={16} className="settings-icon-amber" />
                <span className="panel-title">Local Ashwire Root CA</span>
              </div>
              <p className="secondary settings-desc-md">
                Install the local Root CA once on LAN workstations to trust HTTPS with zero browser warnings.
              </p>
              <div className="settings-info-box">
                <div className="kv-row">
                  <span className="kv-label">Endpoint</span>
                  <span className="kv-val mono">
                    https://{status?.lan_ip || '127.0.0.1'}:{status?.https_port || 8443}
                  </span>
                </div>
                <div className="kv-row">
                  <span className="kv-label">SHA-256 Pin</span>
                  <span className="kv-val mono truncate settings-fp-val">
                    {status?.cert_fp || '—'}
                  </span>
                </div>
              </div>
              <a className="btn btn-white settings-submit-btn" href="/api/system/ca.crt">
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
              <div className="settings-title-row">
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
              <button type="submit" className="btn btn-white settings-submit-btn" disabled={!isAdmin || !certPem.trim() || !keyPem.trim()}>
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
                  ...(tgToken ? { tg_bot_token: tgToken, tg_enabled: true } : {}),
                  ...(slackHook ? { slack_webhook: slackHook, slack_enabled: true } : {}),
                  ...(discordHook ? { discord_webhook: discordHook, discord_enabled: true } : {}),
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
              <div>
                <span className="panel-title">
                  <Bell size={15} /> Alert Delivery Channels
                </span>
                <div className="mono muted" style={{ fontSize: 12, marginTop: 2 }}>
                  Sent: {notif.sent_ok} · Failed: {notif.sent_fail}
                  {notif.last_status ? ` · ${notif.last_status}` : ''}
                </div>
              </div>
              {isAdmin && (
                <button
                  type="button"
                  className="btn btn-sm btn-amber"
                  onClick={() =>
                    api
                      .post<{ ok?: boolean; status: string }>('/api/notifications/test')
                      .then((r) => {
                        if (r.ok === false) push(r.status || 'Test alert delivery failed', 'error');
                        else push(r.status || 'Test alert sent');
                        loadAll();
                      })
                      .catch((err) => {
                        push(err.message, 'error');
                        loadAll();
                      })
                  }
                >
                  Send Test
                </button>
              )}
            </div>
            <div className="grid-2 settings-notif-grid">
              <div className="settings-col-stack">
                {notifToggles.map((item) => (
                  <div key={item.key} className="kv-row settings-switch-row">
                    <span>{item.label}</span>
                    <Switch.Root
                      className="switch-root"
                      checked={Boolean(notif[item.key])}
                      disabled={!isAdmin}
                      onCheckedChange={(v) => setNotif({ ...notif, [item.key]: v })}
                    >
                      <Switch.Thumb className="switch-thumb" />
                    </Switch.Root>
                  </div>
                ))}
              </div>
              <div className="settings-col-stack">
                <div className="grid-2">
                  <input
                    type="password"
                    className="input mono"
                    value={tgToken}
                    onChange={(e) => setTgToken(e.target.value)}
                    placeholder={notif.has_tg_token ? 'Telegram token (saved)' : 'Telegram bot token'}
                  />
                  <input
                    className="input mono"
                    value={notif.tg_chat_id}
                    onChange={(e) => setNotif({ ...notif, tg_chat_id: e.target.value, tg_enabled: !!e.target.value })}
                    placeholder="Telegram chat ID"
                  />
                </div>
                <div className="settings-inline-row">
                  <input
                    type="password"
                    className="input mono"
                    value={slackHook}
                    onChange={(e) => setSlackHook(e.target.value)}
                    placeholder={notif.has_slack_webhook ? 'Slack webhook (saved)' : 'Slack webhook URL'}
                  />
                  <Switch.Root
                    className="switch-root"
                    checked={notif.slack_enabled}
                    disabled={!isAdmin}
                    onCheckedChange={(v) => setNotif({ ...notif, slack_enabled: v })}
                  >
                    <Switch.Thumb className="switch-thumb" />
                  </Switch.Root>
                </div>
                <div className="settings-inline-row">
                  <input
                    type="password"
                    className="input mono"
                    value={discordHook}
                    onChange={(e) => setDiscordHook(e.target.value)}
                    placeholder={notif.has_discord_webhook ? 'Discord webhook (saved)' : 'Discord webhook URL'}
                  />
                  <Switch.Root
                    className="switch-root"
                    checked={notif.discord_enabled}
                    disabled={!isAdmin}
                    onCheckedChange={(v) => setNotif({ ...notif, discord_enabled: v })}
                  >
                    <Switch.Thumb className="switch-thumb" />
                  </Switch.Root>
                </div>
                <div className="settings-inline-row">
                  <input
                    className="input mono"
                    value={notif.webhook_url}
                    onChange={(e) => setNotif({ ...notif, webhook_url: e.target.value, webhook_enabled: !!e.target.value })}
                    placeholder="Generic JSON webhook URL (optional)"
                  />
                  <Switch.Root
                    className="switch-root"
                    checked={notif.webhook_enabled}
                    disabled={!isAdmin}
                    onCheckedChange={(v) => setNotif({ ...notif, webhook_enabled: v })}
                  >
                    <Switch.Thumb className="switch-thumb" />
                  </Switch.Root>
                </div>
                <div className="settings-inline-row">
                  <input
                    className="input mono"
                    value={notif.syslog_host}
                    onChange={(e) => setNotif({ ...notif, syslog_host: e.target.value, syslog_enabled: !!e.target.value })}
                    placeholder="Syslog host"
                  />
                  <input
                    className="input mono settings-syslog-port"
                    type="number"
                    value={notif.syslog_port || 514}
                    onChange={(e) => setNotif({ ...notif, syslog_port: Number(e.target.value) })}
                  />
                </div>
              </div>
            </div>
            <button type="submit" className="btn btn-white settings-submit-btn" disabled={!isAdmin}>
              Save Notifications
            </button>
          </form>
        )}

        {subTab === 'access' && (
          <div className="settings-stack">
            <AccountPanel me={me} onChanged={onAccountChanged} />
            {isAdmin && <UsersPanel me={me.username ?? ''} onChanged={loadAll} />}
            {isAdmin && (
            <div className="panel panel-flush">
              <div className="panel-head">
                <span className="panel-title">Audit log</span>
              </div>
              <div className="table-wrap settings-audit-wrap">
                <table className="data-table data-table-sticky mono settings-audit-table">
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
                        <td className="settings-action-cell">{a.action}</td>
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
            )}
          </div>
        )}
      </div>
    </div>
  );
}
