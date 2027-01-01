import { RotateCcw } from 'lucide-react';
import { useEffect, useState } from 'react';
import type { NavKey } from '../App';
import { ActionMenu } from '../components/ActionMenu';
import { devicesText, useConfirm } from '../components/ConfirmContext';
import { Skeleton, StateView } from '../components/State';
import { ACT, groupOf } from '../lib/aegis';
import { useDeviceActions } from '../lib/actions';
import { api } from '../lib/api';
import { formatNum } from '../lib/format';
import { useAegisEvents, useDevices } from '../lib/live';
import { readRoute } from '../lib/route';
import type { AegisModeInfo, AegisRule } from '../lib/types';
import { useLoad } from '../lib/useLoad';
import { Board } from './aegis/Board';
import { History } from './aegis/History';
import { RuleList } from './aegis/RuleList';
import { SafeList, type Safe, type Server } from './aegis/SafeList';

const MODES = [
  ['Off', 'No rule acts. WARDEN still raises its alerts.'],
  ['Simulate', 'Writes down what it would do, and does nothing.'],
  ['Ask me', 'Proposes an action and waits for your answer.'],
  ['Auto', 'Acts at once. What has an end is taken back by itself.'],
] as const;

const TABS = [['', 'Now'], ['history', 'History'], ['rules', 'Rules'], ['safe', 'Safe devices']] as const;

/** Automatic response. `#/aegis/history`, `/rules`, `/safe`; `rule:3` is the history of one rule. */
export function AegisPage({ isAdmin, onNavigate }: { isAdmin: boolean; onNavigate: (page: NavKey, param?: string) => void }) {
  const [at, setAt] = useState(() => readRoute().param);
  useEffect(() => {
    const f = () => readRoute().page === 'aegis' && setAt(readRoute().param);
    window.addEventListener('hashchange', f);
    return () => window.removeEventListener('hashchange', f);
  }, []);
  const rule = at.startsWith('rule:') ? Number(at.slice(5)) : 0, tab = rule ? 'history' : TABS.some(([k]) => k === at) ? at : '';
  const go = (x: string) => onNavigate('aegis', x);

  const live = { on: ['aegis_events'], every: 15, gap: 1 };
  const info = useLoad<AegisModeInfo>('/api/aegis/mode', live), ruleset = useLoad<{ rules: AegisRule[] }>('/api/aegis/rules', live), safe = useLoad<{ safelist: Safe[]; servers?: Server[] }>('/api/aegis/safelist');
  const events = useAegisEvents(), devices = useDevices(), act = useDeviceActions(), confirm = useConfirm();
  const m = info.data, rules = ruleset.data?.rules ?? [];
  if (!m || !ruleset.data) return info.error ?? ruleset.error ? <StateView kind="error" title="AEGIS did not load" action={<button type="button" className="btn btn-white" onClick={() => { info.reload(); ruleset.reload(); }}>Try again</button>}>{info.error ?? ruleset.error}</StateView> : <Skeleton rows={9} />;

  const waiting = events.filter((e) => e.status === 0), running = events.filter((e) => groupOf(e) === 'running');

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
          'Safe devices, the router, this computer and servers that others depend on are spared. Undo stays at the bottom of every screen.',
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

  const headline = waiting.length ? `${waiting.length} proposal${waiting.length === 1 ? ' waits' : 's wait'} for you` : running.length ? `${running.length} action${running.length === 1 ? ' runs' : 's run'}` : m.mode === 0 ? 'AEGIS is off' : 'Nothing to answer';
  const facts = [
    `${m.enabled_rules} of ${m.rule_count} rules on`,
    `Set off ${formatNum(m.total_triggers)} time${m.total_triggers === 1 ? '' : 's'}: ${formatNum(m.total_applied ?? 0)} done, ${formatNum(m.total_reverted)} undone${m.total_expired ? `, ${formatNum(m.total_expired)} ended` : ''}`,
    m.event_driven_active ? (m.event_driven_hits ? `Answers in ${(m.avg_latency_ms ?? 0).toFixed(1)} ms` : 'Answers at once') : 'Checks every few seconds',
    ...((m.webhook_queued ?? 0) > 0 ? [`${m.webhook_sent ?? 0} of ${m.webhook_queued} webhooks delivered${m.webhook_failed ? `, ${m.webhook_failed} failed` : ''}`] : []),
  ];

  const n: Record<string, number> = { '': waiting.length, rules: rules.length, safe: safe.data?.safelist.length ?? 0 };

  return (
    <div className="deck tabbed aegis">
      <section className="panel exam" aria-label="Response">
        <div className="exam-say">
          <h2>{headline}</h2>
          <p>{facts.join('. ')}.</p>
        </div>
        <nav className="seg tabs" aria-label="Parts of AEGIS">
          {TABS.map(([k, name]) => (
            <button key={k} type="button" aria-pressed={tab === k} onClick={() => go(k)}>
              {name}
              {n[k] > 0 && <span className="count">{n[k]}</span>}
            </button>
          ))}
        </nav>
        <div className="mode">
          <div className="seg" role="group" aria-label="What AEGIS may do">
            {MODES.map(([t, what], i) => (
              <button key={t} type="button" aria-pressed={m.mode === i} disabled={!isAdmin} title={what} onClick={() => void setMode(i)}>
                {t}
              </button>
            ))}
          </div>
          <small>{MODES[m.mode][1]}</small>
        </div>
        {isAdmin && (
          <div className="tools-row">
            <button type="button" className="btn btn-sm" disabled={!running.length} onClick={() => void act.undoAll(running.length)}>
              <RotateCcw size={14} aria-hidden="true" />
              Undo all
            </button>
            <ActionMenu
              label="More"
              items={[
                {
                  label: `Trust the current devices (${m.baseline_count ?? 0} known)`,
                  onClick: async () => {
                    const n = devices.list.length;
                    if (await confirm({ title: `Treat ${devicesText(n)} as known?`, effects: ['Everything on the network now counts as known. The rule for new devices stays quiet about it.', 'Check first that no stranger is among them.', 'This does not protect them: AEGIS still answers their attacks.'], confirmLabel: 'They are known' }))
                      await act.run(() => api.post('/api/aegis/safelist/trust-current'), `${devicesText(n)} count as known`);
                  },
                },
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
        )}
      </section>

      {tab === '' && <Board rules={rules} mode={m.mode} isAdmin={isAdmin} onGo={onNavigate} onRule={(id) => go(`rule:${id}`)} />}
      {tab === 'history' && <History rule={rule} rules={rules} isAdmin={isAdmin} onGo={onNavigate} onRule={(id) => go(id ? `rule:${id}` : 'history')} />}
      {tab === 'rules' && <RuleList rules={rules} mode={m.mode} isAdmin={isAdmin} onActivity={(id) => go(`rule:${id}`)} />}
      {tab === 'safe' && <SafeList list={safe.data?.safelist} servers={safe.data?.servers} error={safe.error} isAdmin={isAdmin} />}
    </div>
  );
}
