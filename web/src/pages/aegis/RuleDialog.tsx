import * as Dialog from '@radix-ui/react-dialog';
import { X } from 'lucide-react';
import { useState } from 'react';
import { devicesText } from '../../components/ConfirmContext';
import { useToast } from '../../components/ToastContext';
import { ACT, ACTIONS, HARD, SEVERITIES, TRIGGERS, lasts, wouldAnswer } from '../../lib/aegis';
import { api } from '../../lib/api';
import { nameOf } from '../../lib/device';
import { useDevices } from '../../lib/live';
import type { AegisRule, ArbiterObservation, WardenAlertsResponse } from '../../lib/types';
import { useLoad } from '../../lib/useLoad';

const FORMATS = [['generic', 'Generic JSON'], ['splunk_hec', 'Splunk HEC'], ['thehive', 'TheHive'], ['pagerduty', 'PagerDuty v2'], ['teams', 'Microsoft Teams'], ['wazuh', 'Wazuh'], ['jira', 'Jira'], ['slack', 'Slack'], ['discord', 'Discord'], ['telegram', 'Telegram']];
const TIMES = [[60, '1 minute'], [300, '5 minutes'], [900, '15 minutes'], [3600, '1 hour'], [28800, '8 hours'], [86400, '1 day'], [0, 'Until somebody ends it']] as const;
const PATTERN = [
  ['Only alerts about', '=SYN Flood, =* Brute Force', 'With commas. =Name is the exact name of an alert, * stands for anything. Without = the words may be anywhere in its name or text. Empty: every alert'],
  ['Only when maker, type or name has', 'Hikvision, camera', 'Empty: every new device'],
  ['Sites', '*coinhive*, *.badsite.com', 'With commas. * stands for anything. Without a site the rule never fires'],
  ['Or one of these ports is open', '23, 445, 3389', 'With commas'],
  ['', '', ''],
];

/** A rule from top to bottom as it works: when, what, how long. */
export function RuleDialog({ rule, onClose }: { rule?: AegisRule; onClose: () => void }) {
  const devices = useDevices(), { push } = useToast();
  const [name, setName] = useState(rule?.name ?? ''), [trigger, setTrigger] = useState(rule?.trigger ?? 0), [sev, setSev] = useState(rule?.min_sev || 3), [conf, setConf] = useState(String(rule?.min_conf ?? 60));
  const [pattern, setPattern] = useState(rule?.pattern ?? ''), [limit, setLimit] = useState(String(rule?.threshold_val || '')), [target, setTarget] = useState(rule?.target_ip ?? '');
  const [actions, setActions] = useState(rule?.actions ?? (ACT.cut | ACT.record)), [ttl, setTtl] = useState(rule?.ttl_sec ?? 300), [cool, setCool] = useState(String(rule?.cooldown_sec ?? 90));
  const [down, setDown] = useState(String(rule?.rl_down_kbps || 1000)), [up, setUp] = useState(String(rule?.rl_up_kbps || 500)), [domain, setDomain] = useState(rule?.action_domain ?? '');
  const [hook, setHook] = useState({ url: rule?.webhook_url ?? '', fmt: rule?.webhook_fmt || 'generic', auth: '' }), [error, setError] = useState(''), [busy, setBusy] = useState(false);
  const alerts = useLoad<WardenAlertsResponse>(trigger === 0 ? '/api/warden/alerts?limit=2048' : ''), sites = useLoad<{ observations: ArbiterObservation[] }>(trigger === 2 ? '/api/arbiter/observations?limit=5000' : '');

  const least = trigger === 4 ? Number(limit) || 4096 : Number(limit) || 0;
  const loaded = trigger === 0 ? alerts.data : sites.data;
  const seen = loaded && wouldAnswer({ trigger, min_sev: sev, min_conf: Number(conf) || 0, pattern, target_ip: target.trim() }, alerts.data?.alerts ?? [], sites.data?.observations ?? []);
  const cut = actions & (ACT.cut | ACT.chain), known = TIMES.some(([s]) => s === ttl);

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await api.post('/api/aegis/rules', {
        id: rule?.id ?? 0, enabled: rule?.enabled ?? true, name: name.trim(), trigger, min_sev: sev, min_conf: Number(conf) || 0, threshold_val: trigger > 2 ? least : 0,
        pattern: trigger === 4 ? '' : pattern.trim(), target_ip: target.trim(), actions, ttl_sec: ttl, cooldown_sec: Number(cool) || 60, action_domain: actions & ACT.site ? domain.trim() : '',
        rl_down_kbps: actions & ACT.limit ? Number(down) || 0 : 0, rl_up_kbps: actions & ACT.limit ? Number(up) || 0 : 0,
        webhook_url: actions & ACT.webhook ? hook.url.trim() : '', webhook_fmt: hook.fmt, webhook_auth: hook.auth.trim() || undefined,
      });
      push(rule ? `${name.trim()} is changed` : `${name.trim()} is on`);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The rule was not saved');
      setBusy(false);
    }
  }

  return (
    <Dialog.Root open onOpenChange={(o) => !o && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="dialog-overlay" />
        <Dialog.Content className="dialog-content bench-dialog rule-dialog" aria-describedby={undefined}>
          <form className="policy-form" onSubmit={save}>
            <div className="dialog-header">
              <Dialog.Title asChild>
                <h2>{rule ? `Edit ${rule.name}` : 'New rule'}</h2>
              </Dialog.Title>
              <Dialog.Close asChild>
                <button type="button" className="btn btn-ghost btn-icon" aria-label="Close">
                  <X size={15} aria-hidden="true" />
                </button>
              </Dialog.Close>
            </div>
            <div className="bench-dialog-body rule-body">
              <label className="policy-field">
                Name
                <input className="input" autoFocus required maxLength={63} value={name} onChange={(e) => setName(e.target.value)} placeholder="Scan brake" />
              </label>

              <fieldset>
                <legend>When</legend>
                <div className="seg" role="group" aria-label="Trigger">
                  {TRIGGERS.map((t, i) => (
                    <button key={t} type="button" aria-pressed={trigger === i} onClick={() => {
                      setTrigger(i);
                      setPattern(rule?.trigger === i ? rule.pattern : '');
                      setLimit(rule?.trigger === i ? String(rule.threshold_val || '') : i === 3 ? '8' : i === 4 ? '4096' : '');
                    }}>
                      {t}
                    </button>
                  ))}
                </div>
                <div className="rule-grid">
                  {trigger === 0 && (
                    <>
                      <label className="policy-field">
                        Severity
                        <select className="select" value={sev} onChange={(e) => setSev(Number(e.target.value))}>
                          {[1, 2, 3, 4].map((s) => (
                            <option key={s} value={s}>
                              {SEVERITIES[s][0].toUpperCase() + SEVERITIES[s].slice(1)}
                            </option>
                          ))}
                        </select>
                      </label>
                      <label className="policy-field">
                        At least this sure, %
                        <input className="input" type="number" min={0} max={100} value={conf} onChange={(e) => setConf(e.target.value)} />
                      </label>
                    </>
                  )}
                  {trigger === 3 && (
                    <label className="policy-field">
                      A CVE is rated at least
                      <input className="input" type="number" min={0} max={10} step={0.1} value={limit} onChange={(e) => setLimit(e.target.value)} />
                    </label>
                  )}
                  {trigger === 4 && (
                    <label className="policy-field">
                      More than, KB/s
                      <input className="input" type="number" min={11} required value={limit} onChange={(e) => setLimit(e.target.value)} />
                      <small>{(least / 1024).toFixed(1)} MB/s, in and out together</small>
                    </label>
                  )}
                  {trigger !== 4 && (
                    <label className="policy-field" title={PATTERN[trigger][2]}>
                      {PATTERN[trigger][0]}
                      <input className="input" maxLength={127} required={trigger === 2} value={pattern} onChange={(e) => setPattern(e.target.value)} placeholder={PATTERN[trigger][1]} spellCheck={false} />
                      <small>{PATTERN[trigger][2]}</small>
                    </label>
                  )}
                  <label className="policy-field">
                    Only this device
                    <input className="input" list="rule-devices" value={target} onChange={(e) => setTarget(e.target.value)} placeholder="Every device" spellCheck={false} />
                    <datalist id="rule-devices">
                      {devices.list.map((d) => (
                        <option key={d.ip} value={d.ip}>
                          {nameOf(d)}
                        </option>
                      ))}
                    </datalist>
                  </label>
                </div>
                {seen && (
                  <p className="dv-note" role="status">
                    {seen.hits
                      ? `Would have answered ${seen.hits} ${trigger ? 'visited site' : 'alert'}${seen.hits === 1 ? '' : 's'} of ${devicesText(seen.ips.length)} that Ashwire holds now: ${seen.ips.slice(0, 4).map((ip) => devices.byIp.get(ip)?.hostname || ip).join(', ')}${seen.ips.length > 4 ? ' and others' : ''}.`
                      : `Nothing that ${trigger ? 'ARBITER' : 'WARDEN'} holds now would have set it off.`}
                  </p>
                )}
              </fieldset>

              <fieldset>
                <legend>Do</legend>
                <div className="rule-acts">
                  {ACTIONS.map(([bit, title, what]) => (
                    <label key={bit} className="rail-check">
                      <input type="checkbox" checked={(actions & bit) !== 0} onChange={(e) => setActions(e.target.checked ? actions | bit : actions & ~bit)} />
                      <span>
                        <b>{title}</b>
                        <small>{what}</small>
                      </span>
                    </label>
                  ))}
                </div>
                <div className="rule-grid">
                  {(actions & ACT.limit) !== 0 && (
                    <>
                      <label className="policy-field">
                        Download, kbit/s
                        <input className="input" type="number" min={1} required value={down} onChange={(e) => setDown(e.target.value)} />
                      </label>
                      <label className="policy-field">
                        Upload, kbit/s
                        <input className="input" type="number" min={1} required value={up} onChange={(e) => setUp(e.target.value)} />
                      </label>
                    </>
                  )}
                  {(actions & ACT.site) !== 0 && (
                    <label className="policy-field">
                      Site to block
                      <input className="input" required={trigger !== 2} value={domain} onChange={(e) => setDomain(e.target.value)} placeholder={trigger === 2 ? 'The site it asked for' : '*.bad-c2.example'} spellCheck={false} />
                    </label>
                  )}
                  {(actions & ACT.webhook) !== 0 && (
                    <>
                      <label className="policy-field">
                        Address of the webhook
                        <input className="input" type="url" required maxLength={255} value={hook.url} onChange={(e) => setHook({ ...hook, url: e.target.value })} placeholder="https://splunk:8088/services/collector" />
                      </label>
                      <label className="policy-field">
                        Format
                        <select className="select" value={hook.fmt} onChange={(e) => setHook({ ...hook, fmt: e.target.value })}>
                          {FORMATS.map(([k, t]) => (
                            <option key={k} value={k}>
                              {t}
                            </option>
                          ))}
                        </select>
                      </label>
                      <label className="policy-field">
                        Token, routing key or chat ID
                        <input className="input" type="password" autoComplete="off" maxLength={127} value={hook.auth} onChange={(e) => setHook({ ...hook, auth: e.target.value })} placeholder={rule?.has_webhook_auth ? 'Saved. Leave empty to keep it' : 'If it needs one'} />
                      </label>
                    </>
                  )}
                </div>
              </fieldset>

              <fieldset>
                <legend>How long</legend>
                <div className="rule-grid">
                  <label className="policy-field">
                    It ends after
                    <select className="select" value={ttl} onChange={(e) => setTtl(Number(e.target.value))}>
                      {!known && <option value={ttl}>{lasts(ttl).replace('for ', '')}</option>}
                      {TIMES.map(([s, t]) => (
                        <option key={s} value={s}>
                          {t}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label className="policy-field">
                    Leaves the same device alone for, seconds
                    <input className="input" type="number" min={1} value={cool} onChange={(e) => setCool(e.target.value)} />
                  </label>
                </div>
                {ttl === 0 && (actions & HARD) !== 0 && <p className="dv-warn">This stays until somebody ends it. In Auto mode nobody is asked, so a false alarm keeps a device {cut ? 'offline' : 'limited'} until it is noticed.</p>}
              </fieldset>
            </div>
            {error && <p className="dv-warn" role="alert">{error}</p>}
            <div className="dialog-footer">
              <button type="submit" className="btn btn-white" disabled={busy || !name.trim() || !actions}>
                {rule ? 'Save the rule' : 'Add the rule'}
              </button>
              <Dialog.Close asChild>
                <button type="button" className="btn">
                  Cancel
                </button>
              </Dialog.Close>
            </div>
          </form>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
