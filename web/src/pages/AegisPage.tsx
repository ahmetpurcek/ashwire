import React, { useCallback, useEffect, useState } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import { Check, Plus, RotateCcw, Trash2, X } from 'lucide-react';
import { api } from '../lib/api';
import { ashWs } from '../lib/ws';
import { decodeAegisActions, formatDuration, formatUnixTime } from '../lib/format';
import type { AegisEvent, AegisModeInfo, AegisRule } from '../lib/types';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { useToast } from '../components/ToastContext';

const MODES = [
  { id: 0, label: 'Off', desc: 'Playbooks paused — alerts logged only' },
  { id: 1, label: 'Simulate', desc: 'Dry-run mode — logs simulated responses without acting' },
  { id: 2, label: 'Ask Me', desc: 'Waits for 1-click approval before applying containment' },
  { id: 3, label: 'Auto', desc: 'Applies playbooks immediately with TTL auto-revert' },
];

const SEV_NAMES = ['', 'LOW+', 'MEDIUM+', 'HIGH+', 'CRITICAL'];

export function AegisPage({ isAdmin }: { isAdmin: boolean }) {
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
  const [rWhUrl, setRWhUrl] = useState('');
  const [rWhFmt, setRWhFmt] = useState('generic');
  const [rWhAuth, setRWhAuth] = useState('');
  const [rActionDomain, setRActionDomain] = useState('');
  const [rRlDown, setRRlDown] = useState('1000');
  const [rRlUp, setRRlUp] = useState('500');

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
    setRWhUrl('');
    setRWhFmt('generic');
    setRWhAuth('');
    setRActionDomain('');
    setRRlDown('1000');
    setRRlUp('500');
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
    setRWhUrl(r.webhook_url || '');
    setRWhFmt(r.webhook_fmt || 'generic');
    setRWhAuth('');
    setRActionDomain(r.action_domain || '');
    setRRlDown(String(r.rl_down_kbps || 1000));
    setRRlUp(String(r.rl_up_kbps || 500));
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
        action_domain: rActionDomain.trim(),
        webhook_url: rWhUrl.trim(),
        webhook_fmt: rWhFmt,
        webhook_auth: rWhAuth.trim() || undefined,
        rl_down_kbps: (rActions & (1 << 3)) !== 0 ? Number(rRlDown) || 1000 : 0,
        rl_up_kbps: (rActions & (1 << 3)) !== 0 ? Number(rRlUp) || 500 : 0,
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
    <div className="aegis-shell">
      {/* Subnav Ribbon */}
      <div className="subnav-bar">
        <div className="subnav-tabs" role="tablist" aria-label="Aegis sections">
          <button
            type="button"
            role="tab"
            aria-selected={subTab === 'rules'}
            className="subnav-tab"
            data-active={subTab === 'rules'}
            onClick={() => setSubTab('rules')}
          >
            Playbook rules <span className="tab-strip-count">{rules.length}</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={subTab === 'activity'}
            className="subnav-tab"
            data-active={subTab === 'activity'}
            onClick={() => setSubTab('activity')}
          >
            Activity &amp; approvals <span className="tab-strip-count">{modeInfo?.pending_count ?? 0}</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={subTab === 'safelist'}
            className="subnav-tab"
            data-active={subTab === 'safelist'}
            onClick={() => setSubTab('safelist')}
          >
            Safe devices <span className="tab-strip-count">{safelist.length}</span>
          </button>
        </div>
      </div>

      <div className="console-split">
        {/* LEFT RAIL: Response Mode + Hairline Stats Grid + Quick Controls + Recent Activity */}
        <aside className="console-rail">
          <div className="panel-head-plain">
            <div>
              <div className="panel-title">Aegis SOAR</div>
              <div className="warden-rail-sub">Autonomous threat response</div>
            </div>
            <span className="aegis-mode-badge" data-mode={curMode.id}>
              <span
                className={`dot ${curMode.id === 3 ? 'dot-ember' : curMode.id === 0 ? '' : 'dot-amber'}`}
                aria-hidden="true"
              />
              {curMode.label}
            </span>
          </div>

          <div className="warden-section">
            <span className="field-label">Response mode</span>
            <div className="aegis-mode-strip" role="group" aria-label="Aegis response mode">
              {MODES.map((m) => (
                <button
                  key={m.id}
                  type="button"
                  className="aegis-mode-btn"
                  disabled={!isAdmin}
                  data-active={modeInfo?.mode === m.id}
                  data-mode={m.id}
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
            <div className="aegis-mode-desc">
              <span className="dot dot-amber" aria-hidden="true" />
              <span>{curMode.desc}</span>
            </div>
            <div className="mono muted" style={{ fontSize: 12, marginTop: 6 }}>
              {modeInfo?.event_driven_active ? 'Event-Driven <5ms Listener' : 'Polling'} ·{' '}
              {(modeInfo?.avg_latency_ms ?? 0).toFixed(2)} ms avg · Ref Blocks: {modeInfo?.refcounted_blocks ?? 0} · WH {modeInfo?.webhook_sent ?? 0}/{modeInfo?.webhook_queued ?? 0}
            </div>
          </div>

          {/* Open 2x2 Hairline Stats Grid (no 4 nested card boxes) */}
          <div className="aegis-stats-grid">
            <div className="aegis-stat-cell">
              <span className="aegis-stat-label">Enabled rules</span>
              <span className="aegis-stat-val">
                {modeInfo?.enabled_rules ?? 0}/{modeInfo?.rule_count ?? 0}
              </span>
              <span className="aegis-stat-sub">active playbooks</span>
            </div>
            <div className="aegis-stat-cell">
              <span className="aegis-stat-label">
                <span className="dot dot-amber" aria-hidden="true" /> Pending
              </span>
              <span className="aegis-stat-val" data-tone="amber">
                {modeInfo?.pending_count ?? 0}
              </span>
              <span className="aegis-stat-sub">awaiting approval</span>
            </div>
            <div className="aegis-stat-cell">
              <span className="aegis-stat-label">
                <span className="dot dot-ember" aria-hidden="true" /> Active actions
              </span>
              <span className="aegis-stat-val" data-tone="crimson">
                {modeInfo?.active_count ?? 0}
              </span>
              <span className="aegis-stat-sub">can be undone</span>
            </div>
            <div className="aegis-stat-cell">
              <span className="aegis-stat-label">Triggers</span>
              <span className="aegis-stat-val" data-tone="amber">
                {modeInfo?.total_triggers ?? 0}
              </span>
              <span className="aegis-stat-sub">
                {modeInfo?.total_applied ?? 0} applied · {modeInfo?.total_reverted ?? 0} undone
              </span>
            </div>
          </div>

          {isAdmin && (
            <div className="aegis-quick-controls">
              <span className="field-label">Quick controls</span>
              <div className="aegis-quick-row">
                <button type="button" className="btn btn-sm btn-ember" onClick={() => setUndoOpen(true)}>
                  <RotateCcw size={14} strokeWidth={1.5} aria-hidden="true" />
                  Undo all active
                </button>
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
                  Trust current ({modeInfo?.baseline_count ?? 0})
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-ghost"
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
                  Reset defaults
                </button>
              </div>
            </div>
          )}

          {/* Recent Activity Feed */}
          <div className="warden-section">
            <div className="panel-head-plain">
              <span className="field-label">Recent activity</span>
              <span className="mono muted warden-feeds-meta">Latest</span>
            </div>
            <div className="aegis-activity-list">
              {events.length === 0 ? (
                <span className="muted warden-feeds-meta">No response events recorded yet</span>
              ) : (
                events.slice(0, 6).map((ev) => {
                  const st = (ev.status_name || '').toUpperCase();
                  const tone = st.includes('ACTIVE') ? 'crimson' : st.includes('PEND') ? 'amber' : undefined;
                  return (
                    <button
                      key={ev.id}
                      type="button"
                      className="aegis-activity-item"
                      onClick={() => setSubTab('activity')}
                    >
                      <div className="aegis-activity-head truncate">
                        <span
                          className={`dot ${tone === 'crimson' ? 'dot-ember' : 'dot-amber'}`}
                          aria-hidden="true"
                        />
                        <span className="mono muted">
                          {new Date(ev.created_ts * 1000).toLocaleTimeString('en-GB', { hour12: false })}
                        </span>
                        <span className="aegis-activity-name truncate">{ev.rule_name}</span>
                      </div>
                      <div className="mono aegis-activity-meta truncate" data-tone={tone}>
                        {ev.target_ip || ev.domain || 'LAN'} · {st}
                      </div>
                    </button>
                  );
                })
              )}
            </div>
          </div>
        </aside>

        {/* RIGHT WORKSPACE */}
        <section className="console-work">
          {subTab === 'rules' && (
            <div className="panel panel-flush panel-grow">
              <div className="panel-head">
                <span className="panel-title">Playbook rules ({rules.length})</span>
                {isAdmin && (
                  <div className="warden-actions-row">
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() =>
                        api
                          .post('/api/aegis/save')
                          .then(() => push('Playbooks saved to config'))
                          .catch((err) => push(err.message, 'error'))
                      }
                    >
                      Save
                    </button>
                    <button type="button" className="btn btn-sm btn-white" onClick={openNewRule}>
                      <Plus size={14} strokeWidth={1.5} aria-hidden="true" />
                      New rule
                    </button>
                  </div>
                )}
              </div>

              <div className="panel-scroll-body aegis-rules-list">
                {rules.length === 0 ? (
                  <div className="empty-state">No playbook rules configured</div>
                ) : (
                  rules.map((r) => {
                    const acts = decodeAegisActions(r.actions, r.rl_down_kbps, r.rl_up_kbps);
                    return (
                      <div key={r.id} className="aegis-rule-row" data-enabled={r.enabled}>
                        <div className="panel-head-plain">
                          <span className="aegis-rule-title">{r.name}</span>
                          <div className="aegis-rule-controls">
                            <span className="aegis-rule-target">{r.target_ip || 'Any device'}</span>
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
                                  {r.enabled && <span className="dot dot-amber" aria-hidden="true" />}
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
                                  className="btn btn-sm btn-ember"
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

                        <div className="aegis-rule-line">
                          <span className="aegis-rule-key">When</span>
                          <span className="secondary">{formatWhen(r)}</span>
                        </div>

                        <div className="aegis-rule-bottom">
                          <div className="aegis-rule-actions">
                            <span className="aegis-rule-key">Do</span>
                            {acts.map((a) => (
                              <span key={a.label} className={`pill ${a.tone}`}>
                                {a.label}
                              </span>
                            ))}
                          </div>
                          <span className="mono muted aegis-rule-timing">
                            Duration {formatDuration(r.ttl_sec)} · Cooldown {r.cooldown_sec}s
                          </span>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </div>
          )}

          {subTab === 'activity' && (
            <div className="panel panel-flush panel-grow">
              <div className="panel-head">
                <span className="panel-title">Approval queue &amp; active responses ({events.length})</span>
                {isAdmin && (
                  <div className="aegis-bulk-actions">
                    {(modeInfo?.pending_count ?? 0) > 0 && (
                      <>
                        <button
                          type="button"
                          className="btn btn-sm btn-signal"
                          onClick={() =>
                            api
                              .post<{ message?: string }>('/api/aegis/events/approve-all')
                              .then((r) => {
                                push(r.message || 'Approved all pending actions');
                                loadAll();
                              })
                              .catch((err) => push(err.message, 'error'))
                          }
                        >
                          <Check size={13} strokeWidth={1.5} aria-hidden="true" /> Approve all
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() =>
                            api
                              .post<{ message?: string }>('/api/aegis/events/reject-all')
                              .then((r) => {
                                push(r.message || 'Rejected all pending actions');
                                loadAll();
                              })
                              .catch((err) => push(err.message, 'error'))
                          }
                        >
                          <X size={13} strokeWidth={1.5} aria-hidden="true" /> Reject all
                        </button>
                      </>
                    )}
                    {events.length > 0 && (
                      <button
                        type="button"
                        className="btn btn-sm btn-ghost"
                        onClick={() =>
                          api
                            .del('/api/aegis/events')
                            .then(() => {
                              push('Event history cleared');
                              loadAll();
                            })
                            .catch((err) => push(err.message, 'error'))
                        }
                      >
                        <Trash2 size={13} strokeWidth={1.5} aria-hidden="true" /> Clear history
                      </button>
                    )}
                  </div>
                )}
              </div>
              <div className="table-wrap panel-scroll-body">
                <table className="data-table data-table-sticky">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Status</th>
                      <th>Playbook &amp; detail</th>
                      <th>Target</th>
                      {isAdmin && <th className="cell-right">Action</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {events.length === 0 ? (
                      <tr>
                        <td colSpan={isAdmin ? 5 : 4}>
                          <div className="empty-state">No response events in queue</div>
                        </td>
                      </tr>
                    ) : (
                      events.map((ev) => {
                        const s = (ev.status_name || '').toLowerCase();
                        const isPend = s.includes('pend');
                        const isAct = s.includes('active');
                        return (
                          <tr key={ev.id}>
                            <td className="mono muted warden-nowrap-meta">{formatUnixTime(ev.created_ts)}</td>
                            <td>
                              <span className={`pill ${isAct ? 'pill-critical' : isPend ? 'pill-amber' : ''}`}>
                                {ev.status_name}
                              </span>
                            </td>
                            <td>
                              <div className="warden-threat-name">{ev.rule_name}</div>
                              <div className="muted aegis-event-detail">{ev.detail || ev.outcome}</div>
                            </td>
                            <td className="mono">{ev.target_ip || ev.domain || '—'}</td>
                            {isAdmin && (
                              <td className="cell-right">
                                <div className="dash-controls-inline">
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
                                        <Check size={14} strokeWidth={1.5} aria-hidden="true" /> Approve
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
                                        <X size={14} strokeWidth={1.5} aria-hidden="true" /> Reject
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
                                      <RotateCcw size={14} strokeWidth={1.5} aria-hidden="true" /> Revert
                                    </button>
                                  )}
                                </div>
                              </td>
                            )}
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {subTab === 'safelist' && (
            <div className="panel panel-flush panel-grow">
              <div className="panel-head">
                <span className="panel-title">Protected safe devices ({safelist.length})</span>
              </div>
              {isAdmin && (
                <form
                  className="aegis-safelist-form"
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
                    className="input mono aegis-safe-ip"
                    value={safeVal}
                    onChange={(e) => setSafeVal(e.target.value)}
                    placeholder="IP or MAC"
                    aria-label="IP or MAC address"
                  />
                  <input
                    className="input aegis-safe-note"
                    value={safeNote}
                    onChange={(e) => setSafeNote(e.target.value)}
                    placeholder="Reason or device label"
                    aria-label="Safe device note"
                  />
                  <button type="submit" className="btn btn-white" disabled={!safeVal.trim()}>
                    Protect device
                  </button>
                </form>
              )}
              <div className="table-wrap panel-scroll-body">
                <table className="data-table data-table-sticky">
                  <thead>
                    <tr>
                      <th>Protected IP / MAC</th>
                      <th>Note</th>
                      {isAdmin && <th className="cell-right">Remove</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {safelist.length === 0 ? (
                      <tr>
                        <td colSpan={isAdmin ? 3 : 2}>
                          <div className="empty-state">No protected devices in safelist</div>
                        </td>
                      </tr>
                    ) : (
                      safelist.map((s) => (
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
                      ))
                    )}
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
            <div className="dialog-header">
              <Dialog.Title asChild>
                <h2>{editingRule ? `Edit playbook: ${editingRule.name}` : 'New Aegis playbook rule'}</h2>
              </Dialog.Title>
              <Dialog.Close asChild>
                <button type="button" className="btn btn-ghost btn-icon" aria-label="Close">
                  <X size={16} strokeWidth={1.5} aria-hidden="true" />
                </button>
              </Dialog.Close>
            </div>
            <Dialog.Description className="sr-only">
              Configure trigger conditions, thresholds, actions, duration, and cooldown for an Aegis playbook rule.
            </Dialog.Description>
            <form onSubmit={saveRuleModal} className="aegis-modal-form">
              <div className="field">
                <label className="field-label" htmlFor="aegis-rule-name">
                  Rule name
                </label>
                <input
                  id="aegis-rule-name"
                  className="input"
                  value={rName}
                  onChange={(e) => setRName(e.target.value)}
                  required
                />
              </div>
              <div className="grid-2">
                <div className="field">
                  <label className="field-label" htmlFor="aegis-rule-trigger">
                    Trigger source
                  </label>
                  <select
                    id="aegis-rule-trigger"
                    className="select"
                    value={rTrigger}
                    onChange={(e) => setRTrigger(Number(e.target.value))}
                  >
                    <option value={0}>WARDEN IDS Alert</option>
                    <option value={1}>New MAC Joins LAN</option>
                    <option value={2}>Domain / SNI Match</option>
                    <option value={3}>SONAR Critical CVE / Port</option>
                    <option value={4}>Traffic Spike</option>
                  </select>
                </div>
                <div className="field">
                  <label className="field-label" htmlFor="aegis-rule-sev">
                    Min severity
                  </label>
                  <select
                    id="aegis-rule-sev"
                    className="select"
                    value={rMinSev}
                    onChange={(e) => setRMinSev(Number(e.target.value))}
                  >
                    <option value={1}>Low+</option>
                    <option value={2}>Medium+</option>
                    <option value={3}>High+</option>
                    <option value={4}>Critical</option>
                  </select>
                </div>
              </div>
              <div className="grid-2">
                <div className="field">
                  <label className="field-label" htmlFor="aegis-rule-pattern">
                    Pattern (signatures, domains, or ports)
                  </label>
                  <input
                    id="aegis-rule-pattern"
                    className="input mono"
                    value={rPattern}
                    onChange={(e) => setRPattern(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label className="field-label" htmlFor="aegis-rule-target">
                    Target IP (blank = Any)
                  </label>
                  <input
                    id="aegis-rule-target"
                    className="input mono"
                    value={rTargetIp}
                    onChange={(e) => setRTargetIp(e.target.value)}
                    placeholder="Any device"
                  />
                </div>
              </div>
              {(rTrigger === 3 || rTrigger === 4) && (
                <div className="field">
                  <label className="field-label" htmlFor="aegis-rule-threshold">
                    {rTrigger === 3 ? 'Min CVSS threshold' : 'Traffic spike (KB/s)'}
                  </label>
                  <input
                    id="aegis-rule-threshold"
                    className="input mono"
                    type="number"
                    step="0.1"
                    value={rThreshold}
                    onChange={(e) => setRThreshold(e.target.value)}
                  />
                </div>
              )}
              <div className="grid-3">
                <div className="field">
                  <label className="field-label" htmlFor="aegis-rule-conf">
                    Min conf (%)
                  </label>
                  <input
                    id="aegis-rule-conf"
                    className="input mono"
                    type="number"
                    value={rMinConf}
                    onChange={(e) => setRMinConf(Number(e.target.value))}
                  />
                </div>
                <div className="field">
                  <label className="field-label" htmlFor="aegis-rule-ttl">
                    Duration (sec, 0=Perm)
                  </label>
                  <input
                    id="aegis-rule-ttl"
                    className="input mono"
                    type="number"
                    value={rTtl}
                    onChange={(e) => setRTtl(Number(e.target.value))}
                  />
                </div>
                <div className="field">
                  <label className="field-label" htmlFor="aegis-rule-cd">
                    Cooldown (sec)
                  </label>
                  <input
                    id="aegis-rule-cd"
                    className="input mono"
                    type="number"
                    value={rCooldown}
                    onChange={(e) => setRCooldown(Number(e.target.value))}
                  />
                </div>
              </div>
              <div className="aegis-action-checks">
                {[
                  { bit: 1 << 2, label: 'Isolate Device' },
                  { bit: 1 << 4, label: 'Block Domain' },
                  { bit: 1 << 3, label: 'Speed Cap' },
                  { bit: 1 << 1, label: 'Watch' },
                  { bit: 1 << 5, label: 'Port Scan' },
                  { bit: 1 << 6, label: 'Save Packets' },
                  { bit: 1 << 0, label: 'Notify' },
                  { bit: 1 << 7, label: 'Webhook SOAR' },
                  { bit: 1 << 8, label: 'Playbook Chain (PCAP→SONAR→KEV)' },
                ].map((a) => (
                  <label key={a.bit} className="aegis-check-label">
                    <input
                      type="checkbox"
                      checked={(rActions & a.bit) !== 0}
                      onChange={(e) => setRActions((p) => (e.target.checked ? p | a.bit : p & ~a.bit))}
                    />
                    {a.label}
                  </label>
                ))}
              </div>
              {(rActions & (1 << 3)) !== 0 && (
                <div className="grid-2" style={{ gap: 8 }}>
                  <div className="field">
                    <label className="field-label">Download cap (Kbps)</label>
                    <input
                      className="input mono"
                      type="number"
                      value={rRlDown}
                      onChange={(e) => setRRlDown(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label className="field-label">Upload cap (Kbps)</label>
                    <input
                      className="input mono"
                      type="number"
                      value={rRlUp}
                      onChange={(e) => setRRlUp(e.target.value)}
                    />
                  </div>
                </div>
              )}
              {(rActions & (1 << 4)) !== 0 && (
                <div className="field">
                  <label className="field-label">Domain to block (blank = matched domain)</label>
                  <input
                    className="input mono"
                    value={rActionDomain}
                    onChange={(e) => setRActionDomain(e.target.value)}
                    placeholder="e.g. *.bad-c2.example"
                  />
                </div>
              )}
              {(rActions & (1 << 7)) !== 0 && (
                <div className="grid-2" style={{ gap: 8 }}>
                  <div className="field">
                    <label className="field-label">Webhook URL</label>
                    <input
                      className="input mono"
                      value={rWhUrl}
                      onChange={(e) => setRWhUrl(e.target.value)}
                      placeholder="https://splunk:8088/services/collector"
                    />
                  </div>
                  <div className="field">
                    <label className="field-label">Format</label>
                    <select className="select" value={rWhFmt} onChange={(e) => setRWhFmt(e.target.value)}>
                      <option value="generic">Generic JSON</option>
                      <option value="splunk_hec">Splunk HEC</option>
                      <option value="thehive">TheHive</option>
                      <option value="pagerduty">PagerDuty v2</option>
                      <option value="teams">Microsoft Teams</option>
                      <option value="wazuh">Wazuh</option>
                      <option value="jira">Jira</option>
                      <option value="slack">Slack</option>
                      <option value="discord">Discord</option>
                      <option value="telegram">Telegram</option>
                    </select>
                  </div>
                  <div className="field" style={{ gridColumn: '1 / -1' }}>
                    <label className="field-label">Auth Token / Routing Key / Chat ID</label>
                    <input
                      className="input mono"
                      value={rWhAuth}
                      onChange={(e) => setRWhAuth(e.target.value)}
                      placeholder="Leave blank to keep saved secret, or enter new token / routing_key / chat_id"
                    />
                  </div>
                </div>
              )}
              <div className="dialog-footer">
                <Dialog.Close asChild>
                  <button type="button" className="btn">
                    Cancel
                  </button>
                </Dialog.Close>
                <button type="submit" className="btn btn-white">
                  Save playbook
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
