import React, { useCallback, useEffect, useState } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import { Check, Plus, RotateCcw, X } from 'lucide-react';
import { api } from '../lib/api';
import { ashWs } from '../lib/ws';
import { decodeAegisActions, formatDuration, formatUnixTime } from '../lib/format';
import type { AegisEvent, AegisModeInfo, AegisRule } from '../lib/types';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { useToast } from '../components/ToastContext';

const MODES = [
  { id: 0, label: 'Off', desc: 'Playbooks paused — alerts logged only.' },
  { id: 1, label: 'Simulate', desc: 'Dry-run mode — logs simulated responses without acting.' },
  { id: 2, label: 'Ask Me', desc: 'Waits for your 1-click approval before acting.' },
  { id: 3, label: 'Auto', desc: 'Applies playbooks immediately with TTL auto-revert.' },
];

const SEV_NAMES = ['', 'LOW+', 'MEDIUM+', 'HIGH+', 'CRITICAL'];

export function SentinelPage({ isAdmin }: { isAdmin: boolean }) {
  const { push } = useToast();
  const [subTab, setSubTab] = useState<'rules' | 'activity' | 'safelist'>('rules');
  const [modeInfo, setModeInfo] = useState<AegisModeInfo | null>(null);
  const [rules, setRules] = useState<AegisRule[]>([]);
  const [events, setEvents] = useState<AegisEvent[]>([]);
  const [safelist, setSafelist] = useState<Array<{ index: number; value: string; note: string }>>([]);

  const [undoOpen, setUndoOpen] = useState(false);
  const [undoBusy, setUndoBusy] = useState(false);

  // Rule modal
  const [ruleModalOpen, setRuleModalOpen] = useState(false);
  const [editingRule, setEditingRule] = useState<AegisRule | null>(null);
  const [rName, setRName] = useState('');
  const [rTrigger, setRTrigger] = useState(0);
  const [rMinSev, setRMinSev] = useState(3);
  const [rMinConf, setRMinConf] = useState(60);
  const [rPattern, setRPattern] = useState('');
  const [rTargetIp, setRTargetIp] = useState('');
  const [rThreshold, setRThreshold] = useState('0');
  const [rActions, setRActions] = useState((1 << 2) | (1 << 6));
  const [rTtl, setRTtl] = useState(300);
  const [rCooldown, setRCooldown] = useState(90);

  // Safelist form
  const [safeVal, setSafeVal] = useState('');
  const [safeNote, setSafeNote] = useState('');

  const loadAll = useCallback(() => {
    api.get<AegisModeInfo>('/api/aegis/mode').then(setModeInfo).catch(() => {});
    api
      .get<{ rules: AegisRule[] }>('/api/aegis/rules')
      .then((r) => setRules(r.rules || []))
      .catch(() => {});
    api
      .get<{ events: AegisEvent[] }>('/api/aegis/events')
      .then((r) => setEvents(r.events || []))
      .catch(() => {});
    api
      .get<{ safelist: typeof safelist }>('/api/aegis/safelist')
      .then((r) => setSafelist(r.safelist || []))
      .catch(() => {});
  }, []);

  useEffect(() => {
    loadAll();
    const unsub = ashWs.subscribe((ev) => {
      if (ev.type === 'aegis_events') loadAll();
    });
    return unsub;
  }, [loadAll]);

  function openNewRule() {
    setEditingRule(null);
    setRName('');
    setRTrigger(0);
    setRMinSev(3);
    setRMinConf(60);
    setRPattern('');
    setRTargetIp('');
    setRThreshold('0');
    setRActions((1 << 2) | (1 << 6));
    setRTtl(300);
    setRCooldown(90);
    setRuleModalOpen(true);
  }

  function openEditRule(r: AegisRule) {
    setEditingRule(r);
    setRName(r.name);
    setRTrigger(r.trigger);
    setRMinSev(r.min_sev);
    setRMinConf(r.min_conf);
    setRPattern(r.pattern || '');
    setRTargetIp(r.target_ip || '');
    setRThreshold(String(r.threshold_val || 0));
    setRActions(r.actions);
    setRTtl(r.ttl_sec);
    setRCooldown(r.cooldown_sec);
    setRuleModalOpen(true);
  }

  async function saveRuleModal(e: React.FormEvent) {
    e.preventDefault();
    try {
      await api.post('/api/aegis/rules', {
        id: editingRule?.id || 0,
        name: rName.trim() || 'Custom Playbook',
        enabled: editingRule ? editingRule.enabled : true,
        trigger: rTrigger,
        min_sev: rMinSev,
        min_conf: rMinConf,
        threshold_val: Number(rThreshold) || 0,
        pattern: rPattern.trim(),
        target_ip: rTargetIp.trim(),
        action_domain: editingRule?.action_domain || '',
        rl_down_kbps: editingRule?.rl_down_kbps || 0,
        rl_up_kbps: editingRule?.rl_up_kbps || 0,
        actions: rActions,
        ttl_sec: rTtl,
        cooldown_sec: rCooldown,
      });
      push('Playbook saved');
      setRuleModalOpen(false);
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Save failed', 'error');
    }
  }

  function formatWhen(r: AegisRule): string {
    if (r.trigger === 0) {
      return `WARDEN · ${SEV_NAMES[r.min_sev] || 'HIGH+'} · Conf >= ${r.min_conf}%${r.pattern ? ` · ${r.pattern}` : ''}`;
    }
    if (r.trigger === 1) return 'New MAC joins LAN';
    if (r.trigger === 2) return `Domain / SNI matches ${r.pattern || '*'}`;
    if (r.trigger === 3) {
      return `SONAR · CVSS >= ${(r.threshold_val || 8.0).toFixed(1)}${r.pattern ? ` or Ports: ${r.pattern}` : ''}`;
    }
    if (r.trigger === 4) {
      const kb = r.threshold_val || 4096;
      return `Traffic >= ${Math.round(kb)} KB/s (${(kb / 1024).toFixed(1)} MB/s)`;
    }
    return r.trigger_name;
  }

  const curMode = MODES.find((m) => m.id === (modeInfo?.mode ?? 2)) || MODES[2];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }}>
      {/* Subnav Ribbon (exact aegis.png) */}
      <div className="subnav-bar">
        <div className="subnav-tabs">
          <button type="button" className="subnav-tab" data-active={subTab === 'rules'} onClick={() => setSubTab('rules')}>
            Playbook Rules
          </button>
          <button type="button" className="subnav-tab" data-active={subTab === 'activity'} onClick={() => setSubTab('activity')}>
            Activity &amp; Approvals ({modeInfo?.pending_count ?? 0})
          </button>
          <button type="button" className="subnav-tab" data-active={subTab === 'safelist'} onClick={() => setSubTab('safelist')}>
            Safe Devices
          </button>
        </div>
      </div>

      <div className="console-split">
        {/* LEFT RAIL: Response Mode + 2x2 KPIs + Quick Controls + Recent Activity (exact aegis.png) */}
        <aside className="console-rail">
          <div className="panel-head-plain">
            <div>
              <div className="panel-title">AEGIS</div>
              <div className="muted" style={{ fontSize: 11.5 }}>
                Automatic Threat Response
              </div>
            </div>
            <span className="mono" style={{ fontSize: 11.5, color: 'var(--amber)', fontWeight: 600 }}>
              {curMode.label.toUpperCase()}
            </span>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            <span className="field-label">Response Mode</span>
            <div className="seg-group" style={{ width: '100%' }}>
              {MODES.map((m) => (
                <button
                  key={m.id}
                  type="button"
                  className="seg-btn"
                  style={{ flex: 1, padding: '0 6px' }}
                  disabled={!isAdmin}
                  data-active={modeInfo?.mode === m.id}
                  onClick={() =>
                    api
                      .put('/api/aegis/mode', { mode: m.id })
                      .then(() => {
                        push(`AEGIS mode set to ${m.label}`);
                        loadAll();
                      })
                      .catch((err) => push(err.message, 'error'))
                  }
                >
                  {m.label}
                </button>
              ))}
            </div>
            <div className="callout" style={{ padding: '7px 10px', fontSize: 11.5 }}>
              <span className="dot dot-amber" style={{ marginTop: 4 }} />
              <span>{curMode.desc}</span>
            </div>
          </div>

          <div className="grid-2" style={{ gap: 8 }}>
            <div className="kpi-card" style={{ padding: '9px 10px' }}>
              <span className="kpi-label">Enabled Rules</span>
              <span className="kpi-value" style={{ fontSize: 18 }}>
                {modeInfo?.enabled_rules ?? 0} / {modeInfo?.rule_count ?? 0}
              </span>
              <span className="kpi-sub">active playbooks</span>
            </div>
            <div className="kpi-card" style={{ padding: '9px 10px' }}>
              <span className="kpi-label">
                <span className="dot dot-amber" /> Pending
              </span>
              <span className="kpi-value" style={{ fontSize: 18, color: 'var(--amber)' }}>
                {modeInfo?.pending_count ?? 0}
              </span>
              <span className="kpi-sub">awaiting approval</span>
            </div>
            <div className="kpi-card" style={{ padding: '9px 10px' }}>
              <span className="kpi-label">
                <span className="dot dot-ember" /> Active Actions
              </span>
              <span className="kpi-value" style={{ fontSize: 18, color: 'var(--ember-bright)' }}>
                {modeInfo?.active_count ?? 0}
              </span>
              <span className="kpi-sub">can be undone</span>
            </div>
            <div className="kpi-card" style={{ padding: '9px 10px' }}>
              <span className="kpi-label">Triggers</span>
              <span className="kpi-value" style={{ fontSize: 18, color: 'var(--amber)' }}>
                {modeInfo?.total_triggers ?? 0}
              </span>
              <span className="kpi-sub">
                {modeInfo?.total_applied ?? 0} applied · {modeInfo?.total_reverted ?? 0} undone
              </span>
            </div>
          </div>

          {isAdmin && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <span className="field-label">Quick Controls</span>
              <button type="button" className="btn btn-sm" style={{ alignSelf: 'flex-start' }} onClick={() => setUndoOpen(true)}>
                Undo All Active Actions
              </button>
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() =>
                    api
                      .post('/api/aegis/safelist/trust-current')
                      .then(() => {
                        push('Current LAN devices trusted in baseline');
                        loadAll();
                      })
                      .catch((err) => push(err.message, 'error'))
                  }
                >
                  Trust Current Devices ({modeInfo?.baseline_count ?? 0})
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() =>
                    api
                      .post('/api/aegis/rules/reset')
                      .then(() => {
                        push('Default playbooks restored');
                        loadAll();
                      })
                      .catch((err) => push(err.message, 'error'))
                  }
                >
                  Reset Defaults
                </button>
              </div>
            </div>
          )}

          {/* RECENT ACTIVITY live feed in left rail (exact aegis.png bottom-left!) */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6, paddingTop: 6, borderTop: '1px solid var(--border-subtle)' }}>
            <div className="panel-head-plain">
              <span className="field-label">RECENT ACTIVITY</span>
              <span className="muted" style={{ fontSize: 11 }}>
                latest
              </span>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {events.slice(0, 6).map((ev) => {
                const st = (ev.status_name || '').toUpperCase();
                const tone = st.includes('ACTIVE') ? 'var(--ember-bright)' : st.includes('PEND') ? 'var(--amber)' : 'var(--ink-muted)';
                return (
                  <div
                    key={ev.id}
                    style={{ fontSize: 11.5, cursor: 'pointer' }}
                    onClick={() => setSubTab('activity')}
                  >
                    <div className="truncate">
                      <span className="dot dot-amber" style={{ width: 5, height: 5, marginRight: 6 }} />
                      <span className="mono muted">{new Date(ev.created_ts * 1000).toLocaleTimeString('en-GB', { hour12: false })}</span>{' '}
                      <span style={{ color: 'var(--ink-primary)' }}>{ev.rule_name}</span>
                    </div>
                    <div className="mono" style={{ paddingLeft: 12, fontSize: 11, color: tone }}>
                      {ev.target_ip || ev.domain} · {st}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </aside>

        {/* RIGHT WORKSPACE */}
        <section className="console-work">
          {subTab === 'rules' && (
            <div className="panel panel-grow" style={{ gap: 10 }}>
              <div className="panel-head-plain">
                <span className="panel-title">Playbook Rules ({rules.length})</span>
                {isAdmin && (
                  <div style={{ display: 'flex', gap: 8 }}>
                    <button
                      type="button"
                      className="btn"
                      onClick={() =>
                        api
                          .post('/api/aegis/save')
                          .then(() => push('Playbooks saved to config'))
                          .catch((err) => push(err.message, 'error'))
                      }
                    >
                      Save
                    </button>
                    <button type="button" className="btn btn-white" onClick={openNewRule}>
                      <Plus size={13} />
                      New Rule
                    </button>
                  </div>
                )}
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {rules.map((r) => {
                  const acts = decodeAegisActions(r.actions, r.rl_down_kbps, r.rl_up_kbps);
                  return (
                    <div
                      key={r.id}
                      className="panel"
                      style={{
                        backgroundColor: '#0c0c10',
                        padding: '11px 14px',
                        gap: 8,
                        opacity: r.enabled ? 1 : 0.65,
                      }}
                    >
                      <div className="panel-head-plain">
                        <span style={{ fontWeight: 600, fontSize: 13.5 }}>{r.name}</span>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                          <span className="pill">{r.target_ip || 'Any Device'}</span>
                          <span className="pill pill-amber mono">x{r.trigger_count}</span>
                          {isAdmin && (
                            <>
                              <button
                                type="button"
                                className={`btn btn-sm ${r.enabled ? 'btn-amber' : ''}`}
                                onClick={() =>
                                  api
                                    .post(`/api/aegis/rules/${r.id}`)
                                    .then(() => loadAll())
                                    .catch((err) => push(err.message, 'error'))
                                }
                              >
                                {r.enabled && <span className="dot dot-amber" style={{ width: 5, height: 5 }} />}
                                {r.enabled ? 'On' : 'Off'}
                              </button>
                              <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() =>
                                  api
                                    .post(`/api/aegis/rules/${r.id}/test`)
                                    .then(() => {
                                      push(`Simulated "${r.name}" (dry-run)`);
                                      loadAll();
                                    })
                                    .catch((err) => push(err.message, 'error'))
                                }
                              >
                                Test
                              </button>
                              <button type="button" className="btn btn-sm" onClick={() => openEditRule(r)}>
                                Edit
                              </button>
                              <button
                                type="button"
                                className="btn btn-sm btn-ghost"
                                onClick={() =>
                                  api
                                    .del(`/api/aegis/rules/${r.id}`)
                                    .then(() => {
                                      push('Playbook deleted');
                                      loadAll();
                                    })
                                    .catch((err) => push(err.message, 'error'))
                                }
                              >
                                Delete
                              </button>
                            </>
                          )}
                        </div>
                      </div>

                      <div style={{ fontSize: 12 }}>
                        <span className="mono" style={{ color: 'var(--amber)', marginRight: 10 }}>
                          When:
                        </span>
                        <span className="secondary">{formatWhen(r)}</span>
                      </div>

                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                          <span className="mono" style={{ color: 'var(--amber)', marginRight: 6, fontSize: 12 }}>
                            Do:
                          </span>
                          {acts.map((a) => (
                            <span key={a.label} className={`pill ${a.tone}`}>
                              {a.label}
                            </span>
                          ))}
                        </div>
                        <span className="mono muted" style={{ fontSize: 11.5 }}>
                          Duration: {formatDuration(r.ttl_sec)} · Cooldown: {r.cooldown_sec}s
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {subTab === 'activity' && (
            <div className="panel panel-flush panel-grow">
              <div className="panel-head">
                <span className="panel-title">Approval Queue &amp; Active Responses ({events.length})</span>
              </div>
              <div className="table-wrap panel-scroll-body">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Status</th>
                      <th>Playbook &amp; Detail</th>
                      <th>Target</th>
                      {isAdmin && <th className="cell-right">Action</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {events.map((ev) => {
                      const s = (ev.status_name || '').toLowerCase();
                      const isPend = s.includes('pend');
                      const isAct = s.includes('active');
                      return (
                        <tr key={ev.id}>
                          <td className="mono muted" style={{ fontSize: 11.5 }}>
                            {formatUnixTime(ev.created_ts)}
                          </td>
                          <td>
                            <span className={`pill ${isAct ? 'pill-critical' : isPend ? 'pill-amber' : ''}`}>
                              {ev.status_name}
                            </span>
                          </td>
                          <td>
                            <div style={{ fontWeight: 500 }}>{ev.rule_name}</div>
                            <div className="muted" style={{ fontSize: 11.5 }}>
                              {ev.detail || ev.outcome}
                            </div>
                          </td>
                          <td className="mono">{ev.target_ip || ev.domain || '—'}</td>
                          {isAdmin && (
                            <td className="cell-right">
                              <div style={{ display: 'inline-flex', gap: 6 }}>
                                {isPend && (
                                  <>
                                    <button
                                      type="button"
                                      className="btn btn-sm btn-signal"
                                      onClick={() =>
                                        api
                                          .post(`/api/aegis/events/${ev.id}/approve`)
                                          .then(() => {
                                            push('Approved');
                                            loadAll();
                                          })
                                          .catch((err) => push(err.message, 'error'))
                                      }
                                    >
                                      <Check size={12} /> Approve
                                    </button>
                                    <button
                                      type="button"
                                      className="btn btn-sm"
                                      onClick={() =>
                                        api
                                          .post(`/api/aegis/events/${ev.id}/reject`)
                                          .then(() => {
                                            push('Rejected');
                                            loadAll();
                                          })
                                          .catch((err) => push(err.message, 'error'))
                                      }
                                    >
                                      <X size={12} /> Reject
                                    </button>
                                  </>
                                )}
                                {isAct && (
                                  <button
                                    type="button"
                                    className="btn btn-sm btn-ember"
                                    onClick={() =>
                                      api
                                        .post(`/api/aegis/events/${ev.id}/revert`)
                                        .then(() => {
                                          push('Reverted');
                                          loadAll();
                                        })
                                        .catch((err) => push(err.message, 'error'))
                                    }
                                  >
                                    <RotateCcw size={12} /> Revert
                                  </button>
                                )}
                              </div>
                            </td>
                          )}
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {subTab === 'safelist' && (
            <div className="panel panel-grow" style={{ gap: 12 }}>
              <span className="panel-title">Protected Safe Devices</span>
              {isAdmin && (
                <form
                  style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}
                  onSubmit={async (e) => {
                    e.preventDefault();
                    if (!safeVal.trim()) return;
                    try {
                      await api.put('/api/aegis/safelist', { value: safeVal.trim(), note: safeNote.trim() });
                      setSafeVal('');
                      setSafeNote('');
                      push('Added to Safe Devices');
                      loadAll();
                    } catch (err) {
                      push(err instanceof Error ? err.message : 'Failed to protect device', 'error');
                    }
                  }}
                >
                  <input
                    className="input mono"
                    style={{ width: 200 }}
                    value={safeVal}
                    onChange={(e) => setSafeVal(e.target.value)}
                    placeholder="IP or MAC"
                  />
                  <input
                    className="input"
                    style={{ flex: 1, minWidth: 200 }}
                    value={safeNote}
                    onChange={(e) => setSafeNote(e.target.value)}
                    placeholder="Reason / device label"
                  />
                  <button type="submit" className="btn btn-white" disabled={!safeVal.trim()}>
                    Protect Device
                  </button>
                </form>
              )}
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Protected IP / MAC</th>
                      <th>Note</th>
                      {isAdmin && <th className="cell-right">Remove</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {safelist.map((s) => (
                      <tr key={s.index}>
                        <td className="mono">{s.value}</td>
                        <td className="secondary">{s.note || '—'}</td>
                        {isAdmin && (
                          <td className="cell-right">
                            <button
                              type="button"
                              className="btn btn-sm btn-ember"
                              onClick={() =>
                                api
                                  .del(`/api/aegis/safelist/${s.index}`)
                                  .then(() => loadAll())
                                  .catch((err) => push(err.message, 'error'))
                              }
                            >
                              Remove
                            </button>
                          </td>
                        )}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </section>
      </div>

      {/* Create/Edit Rule Modal */}
      <Dialog.Root open={ruleModalOpen} onOpenChange={setRuleModalOpen}>
        <Dialog.Portal>
          <Dialog.Overlay className="dialog-overlay" />
          <Dialog.Content className="dialog-content">
            <Dialog.Title asChild>
              <h2>{editingRule ? `Edit Playbook: ${editingRule.name}` : 'New AEGIS Playbook Rule'}</h2>
            </Dialog.Title>
            <form onSubmit={saveRuleModal} style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div className="field">
                <label className="field-label">Rule Name</label>
                <input className="input" value={rName} onChange={(e) => setRName(e.target.value)} required />
              </div>
              <div className="grid-2">
                <div className="field">
                  <label className="field-label">Trigger Source</label>
                  <select className="select" value={rTrigger} onChange={(e) => setRTrigger(Number(e.target.value))}>
                    <option value={0}>WARDEN IDS Alert</option>
                    <option value={1}>New MAC Joins LAN</option>
                    <option value={2}>Domain / SNI Match</option>
                    <option value={3}>SONAR Critical CVE / Port</option>
                    <option value={4}>Traffic Spike</option>
                  </select>
                </div>
                <div className="field">
                  <label className="field-label">Min Severity</label>
                  <select className="select" value={rMinSev} onChange={(e) => setRMinSev(Number(e.target.value))}>
                    <option value={1}>Low+</option>
                    <option value={2}>Medium+</option>
                    <option value={3}>High+</option>
                    <option value={4}>Critical</option>
                  </select>
                </div>
              </div>
              <div className="grid-2">
                <div className="field">
                  <label className="field-label">Pattern (signatures, domains, or ports)</label>
                  <input className="input mono" value={rPattern} onChange={(e) => setRPattern(e.target.value)} />
                </div>
                <div className="field">
                  <label className="field-label">Target IP (blank = Any)</label>
                  <input className="input mono" value={rTargetIp} onChange={(e) => setRTargetIp(e.target.value)} placeholder="Any Device" />
                </div>
              </div>
              {(rTrigger === 3 || rTrigger === 4) && (
                <div className="field">
                  <label className="field-label">{rTrigger === 3 ? 'Min CVSS Threshold' : 'Traffic Spike (KB/s)'}</label>
                  <input className="input mono" type="number" step="0.1" value={rThreshold} onChange={(e) => setRThreshold(e.target.value)} />
                </div>
              )}
              <div className="grid-3">
                <div className="field">
                  <label className="field-label">Min Conf (%)</label>
                  <input className="input mono" type="number" value={rMinConf} onChange={(e) => setRMinConf(Number(e.target.value))} />
                </div>
                <div className="field">
                  <label className="field-label">Duration (sec, 0=Perm)</label>
                  <input className="input mono" type="number" value={rTtl} onChange={(e) => setRTtl(Number(e.target.value))} />
                </div>
                <div className="field">
                  <label className="field-label">Cooldown (sec)</label>
                  <input className="input mono" type="number" value={rCooldown} onChange={(e) => setRCooldown(Number(e.target.value))} />
                </div>
              </div>
              <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', fontSize: 12 }}>
                {[
                  { bit: 1 << 2, label: 'Isolate Device' },
                  { bit: 1 << 4, label: 'Block Domain' },
                  { bit: 1 << 3, label: 'Speed Cap' },
                  { bit: 1 << 1, label: 'Watch' },
                  { bit: 1 << 5, label: 'Port Scan' },
                  { bit: 1 << 6, label: 'Save Packets' },
                  { bit: 1 << 0, label: 'Notify' },
                ].map((a) => (
                  <label key={a.bit} style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                    <input
                      type="checkbox"
                      checked={(rActions & a.bit) !== 0}
                      onChange={(e) => setRActions((p) => (e.target.checked ? p | a.bit : p & ~a.bit))}
                    />
                    {a.label}
                  </label>
                ))}
              </div>
              <div className="dialog-footer">
                <Dialog.Close asChild>
                  <button type="button" className="btn">
                    Cancel
                  </button>
                </Dialog.Close>
                <button type="submit" className="btn btn-white">
                  Save Playbook
                </button>
              </div>
            </form>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>

      <ConfirmDialog
        open={undoOpen}
        onOpenChange={setUndoOpen}
        danger
        busy={undoBusy}
        title="Undo all active AEGIS actions?"
        description="Immediately reverts every active ARP quarantine, domain block, and bandwidth limit triggered by AEGIS."
        confirmLabel="Undo All Actions"
        onConfirm={async () => {
          setUndoBusy(true);
          try {
            const r = await api.post<{ reverted: number }>('/api/aegis/emergency-undo');
            push(`Reverted ${r.reverted} active actions`);
            setUndoOpen(false);
            loadAll();
          } catch (err) {
            push(err instanceof Error ? err.message : 'Undo failed', 'error');
          } finally {
            setUndoBusy(false);
          }
        }}
      />
    </div>
  );
}
