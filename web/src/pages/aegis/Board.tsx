import type { ReactNode } from 'react';
import type { NavKey } from '../../App';
import { devicesText, useConfirm } from '../../components/ConfirmContext';
import { proposal } from '../../components/NeedsNow';
import { useToast } from '../../components/ToastContext';
import { Who } from '../../components/Who';
import { actionsText, groupOf, lower, simulated } from '../../lib/aegis';
import { useDeviceActions } from '../../lib/actions';
import { api, serverNow } from '../../lib/api';
import { useAegisEvents, useDevices } from '../../lib/live';
import type { AegisEvent, AegisRule } from '../../lib/types';
import { Left } from '../../shell/Interventions';

/** the time alone when it was today */
export const when = (ts: number) => {
  const d = new Date(ts * 1000), time = d.toLocaleTimeString('en-GB');
  return d.toDateString() === new Date().toDateString() ? time : `${d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' })}, ${time.slice(0, 5)}`;
};

/** What needs an answer now, and what AEGIS is doing now. */
export function Board({ rules, mode, isAdmin, onGo, onRule }: { rules: AegisRule[]; mode: number; isAdmin: boolean; onGo: (page: NavKey, param?: string) => void; onRule: (id: number) => void }) {
  const events = useAegisEvents(), devices = useDevices(), act = useDeviceActions(), confirm = useConfirm(), { push } = useToast();
  const name = (ip: string) => devices.byIp.get(ip)?.hostname || ip;
  const waiting = events.filter((e) => groupOf(e) === 'waiting').sort((a, b) => b.created_ts - a.created_ts), running = events.filter((e) => groupOf(e) === 'running').sort((a, b) => (a.expires_ts || Infinity) - (b.expires_ts || Infinity)), allWaiting = events.filter((e) => e.status === 0);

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
    <button type="button" className="link" onClick={() => onRule(e.rule_id)} disabled={!rules.some((r) => r.id === e.rule_id)} title="What this rule did">
      {e.rule_name}
    </button>
  );
  const tape = (e: AegisEvent) =>
    e.pcap && (
      <button type="button" className="link" onClick={() => onGo('siphon', 'evidence')} title={e.pcap}>
        Its recording
      </button>
    );

  const week = simulated(events, serverNow() - 7 * 86400), some = (ips: string[]) => `${ips.slice(0, 3).map(name).join(', ')}${ips.length > 3 ? ` and ${ips.length - 3} more` : ''}`;
  const trial = mode === 1 && (
    <section className="panel trial" aria-label="What Auto would have done">
      <h3>What Auto would have done in the last 7 days</h3>
      {week.does.length || week.spared.length ? (
        <ul>
          {week.does.map((d) => (
            <li key={d.what}>
              {d.what}: {devicesText(d.ips.length)} <small>{some(d.ips)}</small>
            </li>
          ))}
          {week.spared.length > 0 && (
            <li>
              Spared although a rule fired: {devicesText(week.spared.length)} <small>{some(week.spared)}</small>
            </li>
          )}
        </ul>
      ) : (
        <p className="secondary">{week.times ? `Nothing that a device would notice. The rules fired ${week.times === 1 ? 'once' : `${week.times} times`}, only to watch, scan or record.` : 'Nothing. No rule fired.'}</p>
      )}
      <button type="button" className="link" onClick={() => onGo('aegis', 'history')}>
        Every case, one by one
      </button>
    </section>
  );

  return (
    <div className="lanes">
      {trial}
      <section className="panel lane" aria-label="Waiting">
        <header>
          <h3>Waiting</h3>
          <span className="count">{waiting.length}</span>
          {isAdmin && allWaiting.length > 1 && (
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

    </div>
  );
}
