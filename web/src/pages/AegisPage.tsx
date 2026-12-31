import { RotateCcw } from 'lucide-react';
import { useEffect, useState } from 'react';
import type { NavKey } from '../App';
import { ActionMenu } from '../components/ActionMenu';
import { devicesText, useConfirm } from '../components/ConfirmContext';
import { AskBox } from '../components/NeedsNow';
import { Skeleton, StateView } from '../components/State';
import { ACT, STATE, groupOf } from '../lib/aegis';
import { useDeviceActions } from '../lib/actions';
import { api } from '../lib/api';
import { formatNum } from '../lib/format';
import { useAegisEvents, useDevices } from '../lib/live';
import { readRoute } from '../lib/route';
import type { AegisModeInfo, AegisRule } from '../lib/types';
import { useLoad } from '../lib/useLoad';
import { Activity } from './aegis/Activity';
import { RuleList } from './aegis/RuleList';
import { SafeList, type Safe } from './aegis/SafeList';

const MODES = [
  ['Off', 'No rule acts. WARDEN still raises its alerts.'],
  ['Simulate', 'Writes down what it would do, and does nothing.'],
  ['Ask me', 'Proposes an action and waits for your answer.'],
  ['Auto', 'Acts at once. What has an end is taken back by itself.'],
] as const;

/** Automatic response. `#/aegis/activity`, `/waiting`, `/running`, `/safe`; `rule:3` what one rule did. */
export function AegisPage({ isAdmin, onNavigate }: { isAdmin: boolean; onNavigate: (page: NavKey, param?: string) => void }) {
  const [at, setAt] = useState(() => readRoute().param);
  useEffect(() => {
    const f = () => readRoute().page === 'aegis' && setAt(readRoute().param);
    window.addEventListener('hashchange', f);
    return () => window.removeEventListener('hashchange', f);
  }, []);
  const tab = at === 'safe' ? 'safe' : at === 'activity' || at === 'waiting' || at === 'running' || at.startsWith('rule:') ? 'activity' : '';
  const go = (x: string) => onNavigate('aegis', x);

  const live = { on: ['aegis_events'], every: 15, gap: 1 };
  const info = useLoad<AegisModeInfo>('/api/aegis/mode', live), ruleset = useLoad<{ rules: AegisRule[] }>('/api/aegis/rules', live), safe = useLoad<{ safelist: Safe[] }>('/api/aegis/safelist');
  const events = useAegisEvents(), devices = useDevices(), act = useDeviceActions(), confirm = useConfirm();
  const m = info.data, rules = ruleset.data?.rules ?? [];
  if (!m || !ruleset.data) return info.error ?? ruleset.error ? <StateView kind="error" title="AEGIS did not load" action={<button type="button" className="btn btn-white" onClick={() => { info.reload(); ruleset.reload(); }}>Try again</button>}>{info.error ?? ruleset.error}</StateView> : <Skeleton rows={9} />;

  const waiting = events.filter((e) => e.status === 0), running = events.filter((e) => groupOf(e) === 'running');
  const latest = [...events].filter((e) => e.status !== 0).sort((a, b) => b.created_ts - a.created_ts).slice(0, 30);
  const name = (ip: string) => devices.byIp.get(ip)?.hostname || ip;

  async function setMode(mode: number) {
    if (mode === m!.mode) return;
    const on = rules.filter((r) => r.enabled), with_ = (bit: number) => on.filter((r) => r.actions & bit).map((r) => r.name);
    const cut = with_(ACT.cut | ACT.chain), limit = with_(ACT.limit), site = with_(ACT.site);
    if (
      mode === 3 &&
      !(await confirm({
        title: 'Let AEGIS act without asking?',
        effects: [
          `${on.length} rule${on.length === 1 ? ' is' : 's are'} on and will act within seconds, also at night.`,
          ...(cut.length ? [`Can cut a device off from the internet: ${cut.join(', ')}.`] : []),
          ...(limit.length ? [`Can limit the speed: ${limit.join(', ')}.`] : []),
          ...(site.length ? [`Can block sites: ${site.join(', ')}.`] : []),
          'Safe devices, the router and this computer are spared. Undo stays at the bottom of every screen.',
          ...(waiting.length ? [`The ${waiting.length} proposal${waiting.length === 1 ? '' : 's'} waiting now still need an answer.`] : []),
        ],
        confirmLabel: 'Act without asking',
        danger: true,
      }))
    )
      return;
    if (
      mode === 0 &&
      !(await confirm({
        title: 'Switch AEGIS off?',
        effects: ['No rule acts or asks any more. Attacks are only reported by WARDEN.', ...(running.length ? [`${running.length} action${running.length === 1 ? '' : 's'} that run now stay until their end.`] : [])],
        confirmLabel: 'Switch off',
      }))
    )
      return;
    await act.run(() => api.put('/api/aegis/mode', { mode }), `AEGIS: ${MODES[mode][0]}. ${MODES[mode][1]}`);
  }

  const cell = (label: string, value: string, sub: string, to: string) => (
    <button type="button" onClick={() => go(to)}>
      <small>{label}</small>
      <b>{value}</b>
      <small>{sub}</small>
    </button>
  );

  return (
    <div className="bench">
      <aside className="panel rail" aria-label="Response">
        <section>
          <header>
            <h3>Response</h3>
            <small>{MODES[m.mode][0]}</small>
          </header>
          <div className="seg seg-small" role="group" aria-label="What AEGIS may do">
            {MODES.map(([t, what], i) => (
              <button key={t} type="button" aria-pressed={m.mode === i} disabled={!isAdmin} title={what} onClick={() => void setMode(i)}>
                {t}
              </button>
            ))}
          </div>
          <p className="rail-hint">{MODES[m.mode][1]}</p>
        </section>

        <section>
          <div className="cells">
            {cell('Rules on', `${m.enabled_rules} of ${m.rule_count}`, m.event_driven_active ? (m.event_driven_hits ? `answer in ${(m.avg_latency_ms ?? 0).toFixed(1)} ms` : 'react at once') : 'check every few seconds', '')}
            {cell('Waiting', String(m.pending_count), 'for your answer', 'waiting')}
            {cell('Running', String(m.active_count), 'can be undone', 'running')}
            {cell('Set off', formatNum(m.total_triggers), `${formatNum(m.total_applied ?? 0)} done, ${formatNum(m.total_reverted)} undone${m.total_expired ? `, ${formatNum(m.total_expired)} ended` : ''}`, 'activity')}
          </div>
          {((m.webhook_queued ?? 0) > 0 || (m.webhook_failed ?? 0) > 0) && (
            <p className={m.webhook_failed ? 'dv-warn' : 'rail-hint'}>
              Webhooks: {m.webhook_sent ?? 0} of {m.webhook_queued} delivered{m.webhook_failed ? `, ${m.webhook_failed} failed` : ''}.
            </p>
          )}
        </section>

        {isAdmin && (
          <section>
            <div className="tools-row">
              <button type="button" className="btn btn-sm" disabled={!running.length} onClick={() => void act.undoAll(running.length)}>
                <RotateCcw size={14} aria-hidden="true" />
                Undo all
              </button>
              <button
                type="button"
                className="btn btn-sm"
                title={`${m.baseline_count ?? 0} devices are known`}
                onClick={async () => {
                  const n = devices.list.length;
                  if (await confirm({ title: `Treat ${devicesText(n)} as known?`, effects: ['Everything on the network now counts as known. The rule for new devices stays quiet about it.', 'Check first that no stranger is among them.', 'This does not protect them: AEGIS still answers their attacks.'], confirmLabel: 'They are known' }))
                    await act.run(() => api.post('/api/aegis/safelist/trust-current'), `${devicesText(n)} count as known`);
                }}
              >
                Trust current
              </button>
              <ActionMenu
                label="More"
                items={[
                  { label: 'Write the rules to disk now', onClick: () => void act.run(() => api.post('/api/aegis/save'), 'The rules are on the disk'), title: 'Every change is saved by itself. This only makes sure.' },
                  {
                    label: 'Go back to the first rules',
                    danger: true,
                    onClick: async () => {
                      if (await confirm({ title: 'Go back to the first rules?', effects: [`Your ${rules.length} rules are deleted, your own and your changes included.`, 'The six rules that come with Ashwire are set again.', 'This cannot be undone. Actions that run now go on.'], confirmLabel: 'Delete and start again', danger: true }))
                        await act.run(() => api.post('/api/aegis/rules/reset'), 'The six first rules are back');
                    },
                  },
                ]}
              />
            </div>
          </section>
        )}

        {waiting.length > 0 && (
          <section>
            <header>
              <h3>Waiting for you</h3>
              {waiting.length > 3 && (
                <button type="button" className="link" onClick={() => go('waiting')}>
                  All {waiting.length}
                </button>
              )}
            </header>
            <div className="asks">
              {waiting.slice(0, 3).map((e) => (
                <div key={e.id}>
                  <b>{name(e.target_ip)}</b>
                  <AskBox event={e} name={name(e.target_ip)} isAdmin={isAdmin} />
                </div>
              ))}
            </div>
          </section>
        )}

        <section className="rail-grow">
          <header>
            <h3>Recent activity</h3>
          </header>
          {latest.length ? (
            <ol className="lately">
              {latest.map((e) => (
                <li key={e.id}>
                  <button type="button" onClick={() => go('activity')}>
                    <time>{new Date(e.created_ts * 1000).toLocaleTimeString('en-GB')}</time>
                    <span>
                      <b className="truncate">{e.rule_name}</b>
                      <small className="truncate">
                        {name(e.target_ip) || e.domain}, {STATE[e.status].toLowerCase()}
                      </small>
                    </span>
                  </button>
                </li>
              ))}
            </ol>
          ) : (
            <p className="rail-hint">Nothing yet.</p>
          )}
        </section>
      </aside>

      <section className="panel bench-main" aria-label="AEGIS">
        <header className="bench-head">
          <div className="seg" role="group" aria-label="Parts of AEGIS">
            {(
              [
                ['', 'Playbook rules', rules.length],
                ['activity', 'Activity and approvals', waiting.length],
                ['safe', 'Safe devices', safe.data?.safelist.length ?? 0],
              ] as const
            ).map(([k, t, n]) => (
              <button key={k} type="button" aria-pressed={tab === k} onClick={() => go(k)}>
                {t} {n > 0 && <span className="count">{n}</span>}
              </button>
            ))}
          </div>
          <div id="bench-tools" className="tools-row bench-tools" />
        </header>
        {m.mode === 0 && tab === '' && <p className="dv-warn bench-none">AEGIS is off. None of these rules acts, simulates or asks.</p>}
        {tab === '' && <RuleList rules={rules} mode={m.mode} isAdmin={isAdmin} onActivity={(id) => go(`rule:${id}`)} />}
        {tab === 'activity' && <Activity at={at} rules={rules} isAdmin={isAdmin} onGo={onNavigate} />}
        {tab === 'safe' && <SafeList list={safe.data?.safelist} error={safe.error} isAdmin={isAdmin} />}
      </section>
    </div>
  );
}
