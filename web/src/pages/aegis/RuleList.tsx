import * as Switch from '@radix-ui/react-switch';
import { Plus, Search } from 'lucide-react';
import { useState } from 'react';
import { ActionMenu } from '../../components/ActionMenu';
import { useConfirm } from '../../components/ConfirmContext';
import { ACT, HARD, actionsText, lasts, lower, whenText } from '../../lib/aegis';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import { formatSince } from '../../lib/format';
import { useAegisEvents, useDevices } from '../../lib/live';
import type { AegisRule } from '../../lib/types';
import { RuleDialog } from './RuleDialog';

/** The rules, each as "when this happens, do that". */
export function RuleList({ rules, mode, isAdmin, onActivity }: { rules: AegisRule[]; mode: number; isAdmin: boolean; onActivity: (id: number) => void }) {
  const [edit, setEdit] = useState<AegisRule | 'new' | null>(null), [q, setQ] = useState('');
  const devices = useDevices(), events = useAegisEvents(), act = useDeviceActions(), confirm = useConfirm();
  const t = q.trim().toLowerCase(), shown = rules.filter((r) => !t || `${r.name} ${whenText(r)} ${actionsText(r.actions, r).join(' ')}`.toLowerCase().includes(t));

  async function toggle(r: AegisRule) {
    if (!r.enabled && mode === 3 && r.actions & (HARD | ACT.chain) &&
      !(await confirm({ title: `Switch ${r.name} on?`, effects: [`AEGIS is in Auto mode, so it acts without asking: ${actionsText(r.actions, { ...r, domain: r.action_domain }).map(lower).join(', ')}.`, `When: ${whenText(r)}.`, `It holds ${lasts(r.ttl_sec)}.`], confirmLabel: 'Switch it on', danger: true })))
      return;
    await act.run(() => api.post(`/api/aegis/rules/${r.id}`), `${r.name} is ${r.enabled ? 'off' : 'on'}`);
  }

  return (
    <section className="panel" aria-label="Rules">
      <header className="tab-head">
        <p className="secondary">Each rule watches for one thing and answers it. A switched-off rule keeps its settings.</p>
        {rules.length > 8 && (
          <label className="dash-search">
            <Search size={14} aria-hidden="true" />
            <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Find a rule" aria-label="Find a rule" spellCheck={false} />
          </label>
        )}
        {isAdmin && (
          <button type="button" className="btn btn-white" disabled={rules.length >= 64} title={rules.length >= 64 ? '64 rules is the most' : undefined} onClick={() => setEdit('new')}>
            <Plus size={14} aria-hidden="true" />
            New rule
          </button>
        )}
      </header>
      <div className="plays">
        {shown.map((r) => {
          const n = events.filter((e) => e.rule_id === r.id).length;
          return (
            <article key={r.id} className="play" data-on={r.enabled}>
              <header>
                <h3>{r.name}</h3>
                {isAdmin && (
                  <ActionMenu
                    label={`More for ${r.name}`}
                    items={[
                      { label: 'Test', title: 'Writes a practice entry into the history. Nothing happens on the network', onClick: () => void act.run(() => api.post(`/api/aegis/rules/${r.id}/test`), `${r.name}: practice entry written, nothing was done`) },
                      {
                        label: 'Delete',
                        danger: true,
                        onClick: async () => {
                          if (await confirm({ title: `Delete ${r.name}?`, effects: [`Nobody answers any more when this happens: ${whenText(r)}.`, 'What it did before stays in the history, and what runs goes on to its end.', 'This cannot be undone. Switch it off instead to keep it.'], confirmLabel: 'Delete the rule', danger: true }))
                            await act.run(() => api.del(`/api/aegis/rules/${r.id}`), `${r.name} is deleted`);
                        },
                      },
                    ]}
                  />
                )}
                <Switch.Root className="switch-root" checked={r.enabled} disabled={!isAdmin} onCheckedChange={() => void toggle(r)} aria-label={`${r.name} on`}>
                  <Switch.Thumb className="switch-thumb" />
                </Switch.Root>
              </header>
              <dl>
                <dt>When</dt>
                <dd>
                  {whenText(r)}
                  {r.target_ip && <b> (only {devices.byIp.get(r.target_ip)?.hostname || r.target_ip})</b>}
                </dd>
                <dt>Do</dt>
                <dd className="acts">
                  {actionsText(r.actions, { ...r, domain: r.action_domain }).map((a) => (
                    <span key={a} className="act">
                      {a}
                    </span>
                  ))}
                  <small>
                    {lasts(r.ttl_sec)}, then at most every {r.cooldown_sec} s for the same device
                  </small>
                </dd>
              </dl>
              <footer>
                <button type="button" className="link" disabled={!n} onClick={() => onActivity(r.id)}>
                  {r.trigger_count ? `Set off ${r.trigger_count} time${r.trigger_count === 1 ? '' : 's'}${r.last_triggered ? `, last ${formatSince(r.last_triggered)} ago` : ''}` : 'Not set off since the start'}
                </button>
                {isAdmin && (
                  <button type="button" className="btn btn-sm" onClick={() => setEdit(r)}>
                    Edit
                  </button>
                )}
              </footer>
            </article>
          );
        })}
        {!shown.length && <p className="dv-note">{rules.length ? 'No rule matches.' : 'No rule. AEGIS has nothing to answer with. Add one, or go back to the first rules in the menu above.'}</p>}
      </div>
      {edit && <RuleDialog rule={edit === 'new' ? undefined : edit} onClose={() => setEdit(null)} />}
    </section>
  );
}
