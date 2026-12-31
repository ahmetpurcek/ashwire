import { Search, X } from 'lucide-react';
import { useMemo, useState } from 'react';
import type { NavKey } from '../../App';
import { ActionMenu } from '../../components/ActionMenu';
import { useConfirm } from '../../components/ConfirmContext';
import { LongList } from '../../components/LongList';
import { Who } from '../../components/Who';
import { STATE, groupOf } from '../../lib/aegis';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import { useAegisEvents, useDevices } from '../../lib/live';
import type { AegisRule } from '../../lib/types';
import { when } from './Board';

/** Everything AEGIS did, simulated or was refused, the newest first. */
export function History({ rule, rules, isAdmin, onGo, onRule }: { rule: number; rules: AegisRule[]; isAdmin: boolean; onGo: (page: NavKey, param?: string) => void; onRule: (id: number) => void }) {
  const events = useAegisEvents(), devices = useDevices(), act = useDeviceActions(), confirm = useConfirm(), [q, setQ] = useState('');
  /* One rule shows all it did, also what still waits or runs. */
  const old = events.filter((e) => groupOf(e) === 'past').length, list = useMemo(() => {
    const t = q.trim().toLowerCase();
    return events
      .filter((e) => (rule ? e.rule_id === rule : groupOf(e) === 'past') && (!t || [e.rule_name, e.target_ip, devices.byIp.get(e.target_ip)?.hostname, e.domain, e.detail, e.outcome, STATE[e.status]].some((x) => x?.toLowerCase().includes(t))))
      .sort((a, b) => b.created_ts - a.created_ts);
  }, [events, rule, q, devices]);

  return (
    <section className="panel" aria-label="History">
      <header className="tab-head">
        <label className="dash-search">
          <Search size={15} aria-hidden="true" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Device, rule or reason" aria-label="Search the history" spellCheck={false} />
        </label>
        {rule > 0 && (
          <button type="button" className="fchip" aria-pressed="true" onClick={() => onRule(0)} aria-label="Show every rule">
            <span className="truncate">{rules.find((r) => r.id === rule)?.name ?? `Rule ${rule}`}</span> <X size={13} aria-hidden="true" />
          </button>
        )}
        <p className="secondary">
          {list.length} {list.length === 1 ? 'entry' : 'entries'}
        </p>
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
      <div className="bench-table">
        <table className="tbl roomy">
          <thead>
            <tr>
              <th>When</th>
              <th>Device</th>
              <th>Why</th>
              <th>What AEGIS did</th>
              <th>Rule</th>
            </tr>
          </thead>
          <tbody>
            <LongList items={list} colSpan={5} step={60}>
              {(e) => (
                <tr key={e.id}>
                  <td className="when">{when(e.created_ts)}</td>
                  <td>
                    <Who ip={e.target_ip} />
                  </td>
                  <td>{e.detail}</td>
                  <td>
                    <span className="state" data-s={e.status === 7 ? 'failed' : groupOf(e)}>
                      {STATE[e.status]}
                    </span>
                    <small>{e.outcome}</small>
                    {e.pcap && (
                      <button type="button" className="link" onClick={() => onGo('siphon', 'evidence')} title={e.pcap}>
                        Its recording
                      </button>
                    )}
                  </td>
                  <td>
                    <button type="button" className="link" onClick={() => onRule(e.rule_id)} disabled={!rules.some((r) => r.id === e.rule_id)} title="Show only this rule">
                      {e.rule_name}
                    </button>
                  </td>
                </tr>
              )}
            </LongList>
          </tbody>
        </table>
        {!list.length && <p className="dv-note bench-none">{q || rule ? 'Nothing matches.' : 'AEGIS has not answered anything yet.'}</p>}
      </div>
    </section>
  );
}
