import React, { useCallback, useEffect, useState } from 'react';
import * as Tabs from '@radix-ui/react-tabs';
import * as Switch from '@radix-ui/react-switch';
import { Check, OctagonX, Plus, RotateCcw, Shield, Trash2, X } from 'lucide-react';
import { api } from '../lib/api';
import { ashWs } from '../lib/ws';
import { formatUnixTime } from '../lib/format';
import type { AegisEvent, AegisModeInfo, AegisRule } from '../lib/types';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { useToast } from '../components/ToastContext';

const MODES = [
  { id: 0, title: 'Off', desc: 'Playbooks paused. Alerts are logged only.' },
  { id: 1, title: 'Simulate', desc: 'Dry-run mode. Shows what Sentinel would block without touching traffic.' },
  { id: 2, title: 'Ask me', desc: 'Recommended. Queues automated responses here for 1-click approval.' },
  { id: 3, title: 'Auto', desc: 'Executes quarantine or rate-limits automatically with TTL auto-revert.' },
];

export function SentinelPage({ isAdmin }: { isAdmin: boolean }) {
  const { push } = useToast();
  const [tab, setTab] = useState('events');
  const [modeInfo, setModeInfo] = useState<AegisModeInfo | null>(null);
  const [events, setEvents] = useState<AegisEvent[]>([]);
  const [rules, setRules] = useState<AegisRule[]>([]);
  const [safelist, setSafelist] = useState<Array<{ index: number; value: string; note: string }>>([]);

  const [undoConfirm, setUndoConfirm] = useState(false);
  const [undoBusy, setUndoBusy] = useState(false);

  // New rule state
  const [rName, setRName] = useState('');
  const [rPattern, setRPattern] = useState('');
  const [rMinSev, setRMinSev] = useState(3);
  const [rTtl, setRTtl] = useState(300);
  const [rActions, setRActions] = useState(1 | 2); // notify + arp block default

  // New safelist entry
  const [safeVal, setSafeVal] = useState('');
  const [safeNote, setSafeNote] = useState('');

  const loadAll = useCallback(() => {
    api.get<AegisModeInfo>('/api/aegis/mode').then(setModeInfo).catch(() => {});
    api
      .get<{ events: AegisEvent[] }>('/api/aegis/events')
      .then((r) => setEvents(r.events || []))
      .catch(() => {});
    api
      .get<{ rules: AegisRule[] }>('/api/aegis/rules')
      .then((r) => setRules(r.rules || []))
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

  async function setMode(mode: number) {
    try {
      await api.put('/api/aegis/mode', { mode });
      push(`Sentinel mode set to ${MODES[mode].title}`);
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Mode update failed', 'error');
    }
  }

  async function runEmergencyUndo() {
    setUndoBusy(true);
    try {
      const res = await api.post<{ reverted: number }>('/api/aegis/emergency-undo');
      push(`Emergency undo complete — reverted ${res.reverted} active actions`);
      setUndoConfirm(false);
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Emergency undo failed', 'error');
    } finally {
      setUndoBusy(false);
    }
  }

  async function createRule(e: React.FormEvent) {
    e.preventDefault();
    if (!rName.trim()) return;
    try {
      await api.post('/api/aegis/rules', {
        name: rName.trim(),
        pattern: rPattern.trim(),
        min_sev: rMinSev,
        min_conf: 60,
        actions: rActions,
        ttl_sec: rTtl,
        cooldown_sec: 60,
        enabled: true,
      });
      push(`Saved playbook rule "${rName.trim()}"`);
      setRName('');
      setRPattern('');
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Failed to save rule', 'error');
    }
  }

  async function addSafeDevice(e: React.FormEvent) {
    e.preventDefault();
    if (!safeVal.trim()) return;
    try {
      await api.put('/api/aegis/safelist', { value: safeVal.trim(), note: safeNote.trim() });
      push(`Added ${safeVal.trim()} to safe devices`);
      setSafeVal('');
      setSafeNote('');
      loadAll();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Failed to add safe device', 'error');
    }
  }

  return (
    <>
      <div className="page-header">
        <div className="page-header-copy">
          <h1>Sentinel automated response (AEGIS)</h1>
          <p className="page-subtitle">
            Playbook-driven quarantine, rate-limiting, and approval workflows with automatic TTL expiry and a 1-click emergency brake.
          </p>
        </div>
        <div className="page-actions">
          {isAdmin && (
            <button type="button" className="btn btn-danger" onClick={() => setUndoConfirm(true)}>
              <OctagonX size={15} strokeWidth={1.6} />
              Undo all active actions ({modeInfo?.active_count ?? 0})
            </button>
          )}
        </div>
      </div>

      {/* 4-Mode Selector */}
      <div className="grid-4">
        {MODES.map((m) => {
          const active = modeInfo?.mode === m.id;
          return (
            <button
              key={m.id}
              type="button"
              className="card"
              disabled={!isAdmin}
              style={{
                textAlign: 'left',
                cursor: isAdmin ? 'pointer' : 'default',
                borderColor: active ? (m.id === 3 ? 'var(--ember-border)' : 'var(--border-focus)') : 'var(--border-hairline)',
                backgroundColor: active ? 'var(--bg-surface-2)' : 'var(--bg-surface)',
              }}
              onClick={() => setMode(m.id)}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', width: '100%' }}>
                <span style={{ fontWeight: 500, fontSize: 14 }}>{m.title}</span>
                <span
                  className={`dot ${
                    active ? (m.id === 3 ? 'dot-ember' : m.id === 2 ? 'dot-signal' : 'dot-amber') : ''
                  }`}
                />
              </div>
              <p className="muted" style={{ fontSize: 12 }}>
                {m.desc}
              </p>
            </button>
          );
        })}
      </div>

      <Tabs.Root value={tab} onValueChange={setTab}>
        <Tabs.List className="tabs-list">
          <Tabs.Trigger className="tabs-trigger" value="events">
            Approval queue &amp; events
            {(modeInfo?.pending_count ?? 0) > 0 && (
              <span className="nav-badge nav-badge-warn">{modeInfo!.pending_count}</span>
            )}
          </Tabs.Trigger>
          <Tabs.Trigger className="tabs-trigger" value="rules">
            Playbook rules
            <span className="nav-badge">{rules.length}</span>
          </Tabs.Trigger>
          <Tabs.Trigger className="tabs-trigger" value="safelist">
            Safe devices
            <span className="nav-badge">{safelist.length}</span>
          </Tabs.Trigger>
        </Tabs.List>

        <Tabs.Content value="events" style={{ marginTop: 16 }}>
          <div className="card card-flush">
            <div className="card-head">
              <h2>Response queue &amp; active quarantines</h2>
              <span className="muted mono" style={{ fontSize: 12 }}>
                {modeInfo?.total_triggers ?? 0} triggers · {modeInfo?.total_reverted ?? 0} reverted
              </span>
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Status</th>
                    <th>Rule &amp; reason</th>
                    <th>Target</th>
                    {isAdmin && <th className="cell-right">Action</th>}
                  </tr>
                </thead>
                <tbody>
                  {events.length === 0 ? (
                    <tr>
                      <td colSpan={isAdmin ? 5 : 4}>
                        <div className="empty-state">
                          <Shield size={18} strokeWidth={1.5} />
                          <span className="empty-state-title">No Sentinel response events yet</span>
                          <span>When a playbook matches a Warden alert, it appears here for approval or tracking.</span>
                        </div>
                      </td>
                    </tr>
                  ) : (
                    events.map((ev) => {
                      const stLower = (ev.status_name || '').toLowerCase();
                      const isPending = stLower.includes('pend');
                      const isActive = stLower.includes('active');
                      return (
                        <tr key={ev.id}>
                          <td className="mono muted" style={{ fontSize: 12 }}>
                            {formatUnixTime(ev.created_ts)}
                          </td>
                          <td>
                            <span
                              className={`badge ${
                                isActive ? 'badge-critical' : isPending ? 'badge-high' : 'badge-steel'
                              }`}
                            >
                              {ev.status_name}
                            </span>
                          </td>
                          <td>
                            <div style={{ fontWeight: 500 }}>{ev.rule_name}</div>
                            <div className="muted" style={{ fontSize: 12 }}>
                              {ev.detail || ev.outcome}
                            </div>
                          </td>
                          <td className="mono" style={{ fontSize: 12 }}>
                            {ev.target_ip || ev.domain || '—'}
                          </td>
                          {isAdmin && (
                            <td className="cell-right">
                              <div style={{ display: 'inline-flex', gap: 6 }}>
                                {isPending && (
                                  <>
                                    <button
                                      type="button"
                                      className="btn btn-sm btn-signal-ghost"
                                      onClick={() =>
                                        api
                                          .post(`/api/aegis/events/${ev.id}/approve`)
                                          .then(() => {
                                            push('Response approved');
                                            loadAll();
                                          })
                                          .catch((err) => push(err.message, 'error'))
                                      }
                                    >
                                      <Check size={13} strokeWidth={1.5} />
                                      Approve
                                    </button>
                                    <button
                                      type="button"
                                      className="btn btn-sm"
                                      onClick={() =>
                                        api
                                          .post(`/api/aegis/events/${ev.id}/reject`)
                                          .then(() => {
                                            push('Response rejected');
                                            loadAll();
                                          })
                                          .catch((err) => push(err.message, 'error'))
                                      }
                                    >
                                      <X size={13} strokeWidth={1.5} />
                                      Reject
                                    </button>
                                  </>
                                )}
                                {isActive && (
                                  <button
                                    type="button"
                                    className="btn btn-sm btn-danger-ghost"
                                    onClick={() =>
                                      api
                                        .post(`/api/aegis/events/${ev.id}/revert`)
                                        .then(() => {
                                          push('Active quarantine reverted');
                                          loadAll();
                                        })
                                        .catch((err) => push(err.message, 'error'))
                                    }
                                  >
                                    <RotateCcw size={13} strokeWidth={1.5} />
                                    Revert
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
        </Tabs.Content>

        <Tabs.Content value="rules" style={{ marginTop: 16, display: 'flex', flexDirection: 'column', gap: 14 }}>
          {isAdmin && (
            <form className="card" onSubmit={createRule}>
              <h2>Create playbook rule</h2>
              <div className="form-row">
                <div className="field" style={{ flex: '1 1 200px' }}>
                  <label className="field-label">Rule name</label>
                  <input
                    className="input"
                    value={rName}
                    onChange={(e) => setRName(e.target.value)}
                    placeholder="Isolate Ransomware SMB burst"
                  />
                </div>
                <div className="field" style={{ flex: '1 1 180px' }}>
                  <label className="field-label">Signature substring (optional)</label>
                  <input
                    className="input mono"
                    value={rPattern}
                    onChange={(e) => setRPattern(e.target.value)}
                    placeholder="e.g. SMB, Port Scan, C2"
                  />
                </div>
                <div className="field" style={{ width: 140 }}>
                  <label className="field-label">Min severity</label>
                  <select className="select" value={rMinSev} onChange={(e) => setRMinSev(Number(e.target.value))}>
                    <option value={1}>Low (1+)</option>
                    <option value={2}>Medium (2+)</option>
                    <option value={3}>High (3+)</option>
                    <option value={4}>Critical (4)</option>
                  </select>
                </div>
                <div className="field" style={{ width: 130 }}>
                  <label className="field-label">Auto-revert (sec)</label>
                  <input
                    className="input mono"
                    type="number"
                    min="30"
                    value={rTtl}
                    onChange={(e) => setRTtl(Number(e.target.value))}
                  />
                </div>
                <button type="submit" className="btn btn-primary" disabled={!rName.trim()}>
                  <Plus size={14} strokeWidth={1.5} />
                  Add rule
                </button>
              </div>
              <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap', fontSize: 12.5, color: 'var(--ink-secondary)' }}>
                {[
                  { bit: 1, label: 'Notify operator' },
                  { bit: 2, label: 'ARP Black-Hole host' },
                  { bit: 4, label: 'Domain block' },
                  { bit: 8, label: 'Bandwidth throttle' },
                ].map((a) => (
                  <label key={a.bit} style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                    <input
                      type="checkbox"
                      checked={(rActions & a.bit) !== 0}
                      onChange={(e) => setRActions((prev) => (e.target.checked ? prev | a.bit : prev & ~a.bit))}
                    />
                    {a.label}
                  </label>
                ))}
              </div>
            </form>
          )}

          <div className="card card-flush">
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Enabled</th>
                    <th>Playbook</th>
                    <th>Trigger / Pattern</th>
                    <th>TTL</th>
                    <th className="cell-right">Triggers</th>
                    {isAdmin && <th className="cell-right">Delete</th>}
                  </tr>
                </thead>
                <tbody>
                  {rules.map((r) => (
                    <tr key={r.id}>
                      <td>
                        <Switch.Root
                          className="switch-root"
                          checked={r.enabled}
                          disabled={!isAdmin}
                          onCheckedChange={() =>
                            api
                              .post(`/api/aegis/rules/${r.id}`)
                              .then(() => loadAll())
                              .catch((err) => push(err.message, 'error'))
                          }
                        >
                          <Switch.Thumb className="switch-thumb" />
                        </Switch.Root>
                      </td>
                      <td style={{ fontWeight: 500 }}>{r.name}</td>
                      <td className="secondary">
                        {r.trigger_name} {r.pattern ? `· "${r.pattern}"` : ''}
                      </td>
                      <td className="mono muted">{r.ttl_sec}s</td>
                      <td className="cell-right mono">{r.trigger_count}</td>
                      {isAdmin && (
                        <td className="cell-right">
                          <button
                            type="button"
                            className="btn btn-sm btn-danger-ghost"
                            onClick={() =>
                              api
                                .del(`/api/aegis/rules/${r.id}`)
                                .then(() => {
                                  push('Rule deleted');
                                  loadAll();
                                })
                                .catch((err) => push(err.message, 'error'))
                            }
                          >
                            <Trash2 size={13} strokeWidth={1.5} />
                          </button>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </Tabs.Content>

        <Tabs.Content value="safelist" style={{ marginTop: 16, display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div className="callout">
            <span>
              Your local host and default gateway are permanently protected by the C engine and can never be quarantined. Add critical servers, domain controllers, or admin laptops below.
            </span>
          </div>

          {isAdmin && (
            <form className="card" onSubmit={addSafeDevice}>
              <div className="form-row">
                <div className="field" style={{ width: 220 }}>
                  <label className="field-label">IP address or MAC</label>
                  <input
                    className="input mono"
                    value={safeVal}
                    onChange={(e) => setSafeVal(e.target.value)}
                    placeholder="192.168.1.10"
                  />
                </div>
                <div className="field" style={{ flex: '1 1 240px' }}>
                  <label className="field-label">Note</label>
                  <input
                    className="input"
                    value={safeNote}
                    onChange={(e) => setSafeNote(e.target.value)}
                    placeholder="e.g. Primary NAS / Admin workstation"
                  />
                </div>
                <button type="submit" className="btn btn-primary" disabled={!safeVal.trim()}>
                  <Plus size={14} strokeWidth={1.5} />
                  Protect device
                </button>
              </div>
            </form>
          )}

          <div className="card card-flush">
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
                  {safelist.length === 0 ? (
                    <tr>
                      <td colSpan={isAdmin ? 3 : 2}>
                        <div className="empty-state">
                          <span className="empty-state-title">No extra safe devices added</span>
                        </div>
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
                              className="btn btn-sm btn-danger-ghost"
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
        </Tabs.Content>
      </Tabs.Root>

      <ConfirmDialog
        open={undoConfirm}
        onOpenChange={setUndoConfirm}
        danger
        busy={undoBusy}
        title="Revert all active Sentinel actions?"
        description="This immediately releases every active ARP quarantine, domain block, and bandwidth cap applied by Sentinel."
        confirmLabel="Undo all actions"
        onConfirm={runEmergencyUndo}
      />
    </>
  );
}
