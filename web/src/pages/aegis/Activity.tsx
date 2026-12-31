import { Search, X } from 'lucide-react';
import { useMemo, useState } from 'react';
import type { NavKey } from '../../App';
import { ActionMenu } from '../../components/ActionMenu';
import { devicesText, useConfirm } from '../../components/ConfirmContext';
import { HeadTools } from '../../components/HeadTools';
import { LongList } from '../../components/LongList';
import { proposal } from '../../components/NeedsNow';
import { useToast } from '../../components/ToastContext';
import { Who } from '../../components/Who';
import { STATE, actionsText, groupOf, lower } from '../../lib/aegis';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import { useAegisEvents, useDevices } from '../../lib/live';
import type { AegisEvent, AegisRule } from '../../lib/types';
import { Left } from '../../shell/Interventions';

const GROUPS = [['activity', 'All'], ['waiting', 'Waiting'], ['running', 'Running'], ['past', 'Past']] as const;
/** the time alone when it was today */
const when = (ts: number) => {
  const d = new Date(ts * 1000), time = d.toLocaleTimeString('en-GB');
  return d.toDateString() === new Date().toDateString() ? time : `${d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' })}, ${time.slice(0, 5)}`;
};
const ORDER = { waiting: 0, running: 1, past: 2 };

/** What AEGIS asks, does and did. What needs an answer is on top. */
export function Activity({ at, rules, isAdmin, onGo }: { at: string; rules: AegisRule[]; isAdmin: boolean; onGo: (page: NavKey, param?: string) => void }) {
  const events = useAegisEvents(), devices = useDevices(), act = useDeviceActions(), confirm = useConfirm(), { push } = useToast();
  const rule = at.startsWith('rule:') ? Number(at.slice(5)) : 0;
  const [past, setPast] = useState(false), [q, setQ] = useState('');
  const show = past ? 'past' : rule ? 'activity' : at;
  const name = (ip: string) => devices.byIp.get(ip)?.hostname || ip;
  const list = useMemo(() => {
    const t = q.trim().toLowerCase();
    return events
      .filter((e) => (show === 'activity' || groupOf(e) === show) && (!rule || e.rule_id === rule) && (!t || [e.rule_name, e.target_ip, devices.byIp.get(e.target_ip)?.hostname, e.domain, e.detail, e.outcome, STATE[e.status]].some((x) => x?.toLowerCase().includes(t))))
      .sort((a, b) => ORDER[groupOf(a)] - ORDER[groupOf(b)] || b.created_ts - a.created_ts);
  }, [events, show, rule, q, devices]);
  const waiting = events.filter((e) => e.status === 0), old = events.filter((e) => groupOf(e) === 'past').length;

  async function answerAll(yes: boolean) {
    const ips = [...new Set(waiting.map((e) => e.target_ip))], cut = [...new Set(waiting.filter((e) => proposal(e).cut).map((e) => name(e.target_ip)))];
    if (
      !(await confirm(
        yes
          ? {
              title: `Approve all ${waiting.length} proposals?`,
              effects: [`They reach ${devicesText(ips.length)}: ${ips.slice(0, 5).map(name).join(', ')}${ips.length > 5 ? ' and others' : ''}.`, ...(cut.length ? [`Cut off from the internet: ${cut.slice(0, 6).join(', ')}${cut.length > 6 ? ` and ${cut.length - 6} more` : ''}.`] : []), 'Each ends when its rule says so, and can be undone.'],
              confirmLabel: 'Approve all',
              danger: cut.length > 0,
            }
          : { title: `Reject all ${waiting.length} proposals?`, effects: ['Nothing is done to these devices. AEGIS asks again when it happens again.'], confirmLabel: 'Reject all' },
      ))
    )
      return;
    const ids = new Set(waiting.map((e) => e.id));
    try {
      await api.post(`/api/aegis/events/${yes ? 'approve' : 'reject'}-all`);
      if (!yes) return push('All proposals were rejected');
      /* A yes can fail, or meet a safe device. */
      const now = (await api.get<{ events: AegisEvent[] }>('/api/aegis/events')).events.filter((e) => ids.has(e.id)), bad = now.filter((e) => e.status !== 2);
      push(bad.length ? `${now.length - bad.length} of ${now.length} done. ${name(bad[0].target_ip)}: ${bad[0].outcome}` : `${now.length} done`, bad.length ? 'error' : 'ok');
    } catch (err) {
      push(err instanceof Error ? err.message : 'That did not work', 'error');
    }
  }

  async function revert(e: AegisEvent) {
    const did = actionsText(e.applied, e).map(lower).join(', ');
    if (await confirm({ title: `Undo ${e.rule_name} for ${name(e.target_ip)}?`, effects: [`It acted because of this: ${e.detail}.`, did ? `Taken back now: ${did}.` : 'It ends now instead of at the planned time.', 'What was set by hand stays.'], confirmLabel: 'Undo it' }))
      await act.run(() => api.post(`/api/aegis/events/${e.id}/revert`), `Undone for ${name(e.target_ip)}`);
  }

  return (
    <>
      <HeadTools>
        {isAdmin && waiting.length > 1 && (
          <>
            <button type="button" className="btn btn-sm btn-white" onClick={() => void answerAll(true)}>
              Approve all {waiting.length}
            </button>
            <button type="button" className="btn btn-sm" onClick={() => void answerAll(false)}>
              Reject all
            </button>
          </>
        )}
        {isAdmin && old > 0 && (
          <ActionMenu
            label="More"
            items={[
              {
                label: 'Clear the history',
                danger: true,
                onClick: async () => {
                  if (await confirm({ title: `Delete ${old} past entries?`, effects: ['What AEGIS did, simulated and was refused is gone, for everybody and from the reports.', 'What waits or runs stays.', 'This cannot be undone.'], confirmLabel: 'Delete the history', danger: true }))
                    await act.run(() => api.del('/api/aegis/events'), 'The history is empty');
                },
              },
            ]}
          />
        )}
      </HeadTools>
      <div className="ward-tools">
        <div className="dash-chips" role="group" aria-label="Show">
        {GROUPS.map(([k, t]) => (
          <button
            key={k}
            type="button"
            className="fchip"
            aria-pressed={show === k}
            onClick={() => {
              setPast(k === 'past');
              if (k !== 'past') onGo('aegis', k);
            }}
          >
            {t} <span>{k === 'activity' ? events.length : events.filter((e) => groupOf(e) === k).length}</span>
          </button>
        ))}
        {rule > 0 && (
          <button type="button" className="fchip" aria-pressed="true" onClick={() => onGo('aegis', 'activity')} aria-label="Show every rule">
            {rules.find((r) => r.id === rule)?.name ?? `Rule ${rule}`} <X size={13} aria-hidden="true" />
          </button>
        )}
        </div>
        <label className="dash-search">
          <Search size={14} aria-hidden="true" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Device, rule or reason" aria-label="Search the activity" spellCheck={false} />
        </label>
      </div>
      <div className="bench-table">
        <table className="tbl acts-table">
          <thead>
            <tr>
              <th>Device</th>
              <th>State</th>
              <th>Rule and reason</th>
              <th>Done</th>
              <th>Time</th>
              <th aria-label="Answer" />
            </tr>
          </thead>
          <tbody>
            <LongList items={list} colSpan={6}>
              {(e) => {
                const group = groupOf(e), p = proposal(e);
                return (
                  <tr key={e.id}>
                    <td>
                      <Who ip={e.target_ip} />
                    </td>
                    <td>
                      <span className="state" data-s={group === 'past' && e.status === 7 ? 'failed' : group}>
                        {STATE[e.status]}
                      </span>
                      {e.status === 2 && e.expires_ts > 0 && <Left until={e.expires_ts} />}
                    </td>
                    <td>
                      <b>{e.rule_name}</b>
                      <small>{e.detail}</small>
                    </td>
                    <td>
                      {e.status === 0 ? `Would ${actionsText(e.actions, e).map(lower).join(', ')}` : e.outcome}
                      {e.pcap && (
                        <button type="button" className="link" onClick={() => onGo('siphon', 'evidence')} title={e.pcap}>
                          Its recording in SIPHON
                        </button>
                      )}
                    </td>
                    <td className="when">{when(e.created_ts)}</td>
                    <td>
                      {isAdmin && e.status === 0 && (
                        <div className="tools-row row-end">
                          <button type="button" className="btn btn-sm btn-white" onClick={() => void act.decide(e.id, true, p.cut, name(e.target_ip))}>
                            Approve
                          </button>
                          <button type="button" className="btn btn-sm" onClick={() => void act.decide(e.id, false, false, name(e.target_ip))}>
                            Reject
                          </button>
                        </div>
                      )}
                      {isAdmin && e.status === 2 && (
                        <div className="tools-row row-end">
                          <button type="button" className="btn btn-sm" onClick={() => void revert(e)}>
                            Undo
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                );
              }}
            </LongList>
          </tbody>
        </table>
        {!list.length && <p className="dv-note bench-none">{q ? 'Nothing matches.' : show === 'waiting' ? 'No proposal waits for an answer.' : show === 'running' ? 'AEGIS is doing nothing to any device now.' : 'AEGIS has not answered anything yet.'}</p>}
      </div>
    </>
  );
}
