import { Search, X } from 'lucide-react';
import { useMemo, useState, type ReactNode } from 'react';
import type { NavKey } from '../../App';
import { ActionMenu } from '../../components/ActionMenu';
import { devicesText, useConfirm } from '../../components/ConfirmContext';
import { LongList } from '../../components/LongList';
import { proposal } from '../../components/NeedsNow';
import { useToast } from '../../components/ToastContext';
import { Who } from '../../components/Who';
import { STATE, actionsText, groupOf, lower } from '../../lib/aegis';
import { useDeviceActions } from '../../lib/actions';
import { api, serverNow } from '../../lib/api';
import { useAegisEvents, useDevices } from '../../lib/live';
import type { AegisEvent, AegisRule } from '../../lib/types';
import { Left } from '../../shell/Interventions';

/** the time alone when it was today */
const when = (ts: number) => {
  const d = new Date(ts * 1000), time = d.toLocaleTimeString('en-GB');
  return d.toDateString() === new Date().toDateString() ? time : `${d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' })}, ${time.slice(0, 5)}`;
};

/** Every answer on its way: it waits for a yes, it runs, it is done. */
export function Board({ rule, rules, mode, isAdmin, onGo, onRule }: { rule: number; rules: AegisRule[]; mode: number; isAdmin: boolean; onGo: (page: NavKey, param?: string) => void; onRule: (id: number) => void }) {
  const events = useAegisEvents(), devices = useDevices(), act = useDeviceActions(), confirm = useConfirm(), { push } = useToast(), [q, setQ] = useState('');
  const name = (ip: string) => devices.byIp.get(ip)?.hostname || ip;
  const list = useMemo(() => {
    const t = q.trim().toLowerCase();
    return events
      .filter((e) => (!rule || e.rule_id === rule) && (!t || [e.rule_name, e.target_ip, devices.byIp.get(e.target_ip)?.hostname, e.domain, e.detail, e.outcome, STATE[e.status]].some((x) => x?.toLowerCase().includes(t))))
      .sort((a, b) => b.created_ts - a.created_ts);
  }, [events, rule, q, devices]);
  const waiting = list.filter((e) => groupOf(e) === 'waiting'), running = list.filter((e) => groupOf(e) === 'running').sort((a, b) => (a.expires_ts || Infinity) - (b.expires_ts || Infinity)), past = list.filter((e) => groupOf(e) === 'past');
  const allWaiting = events.filter((e) => e.status === 0), old = events.filter((e) => groupOf(e) === 'past').length;

  async function answerAll(yes: boolean) {
    const ips = [...new Set(allWaiting.map((e) => e.target_ip))], cut = [...new Set(allWaiting.filter((e) => proposal(e).cut).map((e) => name(e.target_ip)))];
    if (
      !(await confirm(
        yes
          ? {
              title: `Approve all ${allWaiting.length} proposals?`,
              effects: [`They reach ${devicesText(ips.length)}: ${ips.slice(0, 5).map(name).join(', ')}${ips.length > 5 ? ' and others' : ''}.`, ...(cut.length ? [`Cut off from the internet: ${cut.slice(0, 6).join(', ')}${cut.length > 6 ? ` and ${cut.length - 6} more` : ''}.`] : []), 'Each ends when its rule says so, and can be undone.'],
              confirmLabel: 'Approve all',
              danger: cut.length > 0,
            }
          : { title: `Reject all ${allWaiting.length} proposals?`, effects: ['Nothing is done to these devices. AEGIS asks again when it happens again.'], confirmLabel: 'Reject all' },
      ))
    )
      return;
    const ids = new Set(allWaiting.map((e) => e.id));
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

  const card = (e: AegisEvent, body: ReactNode) => (
    <article key={e.id} className="ticket" data-s={groupOf(e)}>
      <header>
        <Who ip={e.target_ip} />
        <time>{when(e.created_ts)}</time>
      </header>
      <p className="ticket-why">{e.detail}</p>
      {body}
    </article>
  );
  const ruleLink = (e: AegisEvent) => (
    <button type="button" className="link" onClick={() => onRule(e.rule_id)} disabled={!rules.some((r) => r.id === e.rule_id)} title="Show only this rule">
      {e.rule_name}
    </button>
  );
  const tape = (e: AegisEvent) =>
    e.pcap && (
      <button type="button" className="link" onClick={() => onGo('siphon', 'evidence')} title={e.pcap}>
        Its recording
      </button>
    );

  return (
    <>
      <section className="panel lane" aria-label="Waiting">
        <header>
          <h3>Waiting</h3>
          <span className="count">{waiting.length}</span>
          {isAdmin && allWaiting.length > 1 && !rule && !q && (
            <div className="tools-row">
              <button type="button" className="btn btn-sm btn-white" onClick={() => void answerAll(true)}>
                Approve all
              </button>
              <button type="button" className="btn btn-sm" onClick={() => void answerAll(false)}>
                Reject all
              </button>
            </div>
          )}
        </header>
        <div className="lane-list">
          {waiting.map((e) => {
            const p = proposal(e);
            return card(
              e,
              <>
                <p>
                  Would {actionsText(e.actions, e).map(lower).join(', ')}
                  <small>{ruleLink(e)}</small>
                </p>
                {isAdmin ? (
                  <div className="tools-row">
                    <button type="button" className="btn btn-sm btn-white truncate" onClick={() => void act.decide(e.id, true, p.cut, name(e.target_ip))}>
                      {p.label}
                    </button>
                    <button type="button" className="btn btn-sm" onClick={() => void act.decide(e.id, false, false, name(e.target_ip))}>
                      Reject
                    </button>
                  </div>
                ) : (
                  <small>An admin has to decide.</small>
                )}
              </>,
            );
          })}
          {!waiting.length && <p className="lane-none">{mode === 2 ? 'No proposal waits for an answer.' : mode === 3 ? 'In Auto mode nothing waits: the rules act at once.' : mode === 1 ? 'AEGIS only simulates, so it asks nothing.' : 'AEGIS is off and proposes nothing.'}</p>}
        </div>
      </section>

      <section className="panel lane" aria-label="Running">
        <header>
          <h3>Running</h3>
          <span className="count">{running.length}</span>
        </header>
        <div className="lane-list">
          {running.map((e) =>
            card(
              e,
              <>
                <p>
                  {e.outcome}
                  <small>
                    {ruleLink(e)} {tape(e)}
                  </small>
                </p>
                <div className="ticket-end">
                  {e.expires_ts > 0 ? (
                    <>
                      <Left until={e.expires_ts} />
                      <span className="busy-bar">
                        <i style={{ width: `${Math.max(2, Math.min(100, ((e.expires_ts - serverNow()) / Math.max(1, e.expires_ts - e.created_ts)) * 100))}%` }} />
                      </span>
                    </>
                  ) : (
                    <small>until somebody ends it</small>
                  )}
                  {isAdmin && (
                    <button type="button" className="btn btn-sm" onClick={() => void revert(e)}>
                      Undo
                    </button>
                  )}
                </div>
              </>,
            ),
          )}
          {!running.length && <p className="lane-none">AEGIS is doing nothing to any device now.</p>}
        </div>
      </section>

      <section className="panel lane" aria-label="Past">
        <header>
          <h3>Past</h3>
          <span className="count">{past.length}</span>
          {rule > 0 && (
            <button type="button" className="fchip" aria-pressed="true" onClick={() => onRule(0)} aria-label="Show every rule">
              <span className="truncate">{rules.find((r) => r.id === rule)?.name ?? `Rule ${rule}`}</span> <X size={13} aria-hidden="true" />
            </button>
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
        </header>
        <label className="dash-search">
          <Search size={14} aria-hidden="true" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Device, rule or reason" aria-label="Search the board" spellCheck={false} />
        </label>
        <div className="lane-list">
          <LongList items={past} step={60}>
            {(e) =>
              card(
                e,
                <p>
                  <span className="state" data-s={e.status === 7 ? 'failed' : 'past'}>
                    {STATE[e.status]}
                  </span>
                  {e.outcome}
                  <small>
                    {ruleLink(e)} {tape(e)}
                  </small>
                </p>,
              )
            }
          </LongList>
          {!past.length && <p className="lane-none">{q || rule ? 'Nothing matches.' : 'AEGIS has not answered anything yet.'}</p>}
        </div>
      </section>
    </>
  );
}
