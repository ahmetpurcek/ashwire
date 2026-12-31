import { ChevronRight, Search } from 'lucide-react';
import { Fragment, useMemo, useState } from 'react';
import { devicesText, useConfirm } from '../../components/ConfirmContext';
import { ActionMenu } from '../../components/ActionMenu';
import { LongList } from '../../components/LongList';
import { Who } from '../../components/Who';
import { ACT } from '../../lib/aegis';
import { useDeviceActions } from '../../lib/actions';
import { methodName } from '../../lib/arbiter';
import { api } from '../../lib/api';
import { formatNum, formatSince } from '../../lib/format';
import { useAegisEvents, useDevices } from '../../lib/live';
import type { ArbiterRule, DeviceItem } from '../../lib/types';
import type { ArbiterState } from '../ArbiterPage';
import { useBlock } from './useBlock';

/** What is blocked, for whom, and how often it was tried. */
export function Blocks({ state, chosen, isAdmin, onPause }: { state: ArbiterState; chosen: DeviceItem[]; isAdmin: boolean; onPause: () => void }) {
  const { rules } = state, devices = useDevices(), events = useAegisEvents(), act = useDeviceActions(), confirm = useConfirm(), { remove } = useBlock(rules);
  const [by, setBy] = useState<'site' | 'device'>('site'), [q, setQ] = useState(''), [only, setOnly] = useState(false), [open, setOpen] = useState<Set<string>>(new Set());

  const byAegis = useMemo(() => new Set(events.filter((e) => e.status === 2 && e.applied & ACT.site).map((e) => `${e.target_ip} ${e.domain.toLowerCase()}`)), [events]);
  const groups = useMemo(() => {
    const t = q.trim().toLowerCase(), ips = new Set(chosen.map((d) => d.ip)), m = new Map<string, ArbiterRule[]>();
    for (const r of rules) {
      if (only && ips.size && r.ip !== '*' && !ips.has(r.ip)) continue;
      if (t && !r.domain.includes(t) && !r.ip.includes(t) && !devices.byIp.get(r.ip)?.hostname?.toLowerCase().includes(t)) continue;
      const k = by === 'site' ? r.domain : r.ip;
      m.set(k, [...(m.get(k) ?? []), r]);
    }
    return [...m].map(([key, list]) => ({ key, list, hits: list.reduce((n, r) => n + r.hits, 0), last: Math.max(...list.map((r) => r.last_hit)) })).sort((a, b) => b.hits - a.hits || a.key.localeCompare(b.key));
  }, [rules, by, q, only, chosen, devices]);

  const last = (ts: number) => (ts ? `${formatSince(ts)} ago` : 'never');
  const note = (r: ArbiterRule) => (byAegis.has(`${r.ip} ${r.domain}`) ? 'by AEGIS, ends with its action' : undefined);
  const gone = (r: ArbiterRule) => void remove([r], `Allow ${r.domain} for the whole network?`, `${r.ip === '*' ? 'Everybody' : devices.byIp.get(r.ip)?.hostname || r.ip} may reach ${r.domain} again`);

  return (
    <>
      <header className="tab-head">
        <label className="dash-search">
          <Search size={15} aria-hidden="true" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Site or device" aria-label="Search the rules" spellCheck={false} />
        </label>
        <div className="seg seg-small" role="group" aria-label="Group">
          {(['site', 'device'] as const).map((k) => (
            <button key={k} type="button" aria-pressed={by === k} onClick={() => setBy(k)}>
              By {k === 'site' ? 'website' : 'device'}
            </button>
          ))}
        </div>
        {chosen.length > 0 && (
          <div className="dash-chips">
            <button type="button" className="fchip" aria-pressed={only} onClick={() => setOnly(!only)}>
              Only the chosen {chosen.length === 1 ? 'device' : `${chosen.length} devices`}
            </button>
          </div>
        )}
        {isAdmin && (
          <button type="button" className={`btn btn-sm tab-end ${state.stats.enabled ? '' : 'btn-white'}`} onClick={onPause}>
            {state.stats.enabled ? 'Pause blocking' : 'Resume blocking'}
          </button>
        )}
        {isAdmin && rules.length > 0 && (
          <ActionMenu
            label="More"
            items={[
              {
                label: 'Remove all rules',
                danger: true,
                onClick: async () => {
                  if (await confirm({ title: `Remove all ${rules.length} rules?`, effects: ['Every blocked site can be reached again at once, by every device.', 'Blocks that AEGIS set are removed too.', 'This cannot be undone. To stop them for a while, pause blocking.'], confirmLabel: 'Remove all', danger: true }))
                    await act.run(() => api.del('/api/arbiter/rules/all'), 'All site blocks were removed');
                },
              },
            ]}
          />
        )}
      </header>
      <div className="bench-table">
        <table className="tbl roomy blocks">
          <thead>
            <tr>
              <th>{by === 'site' ? 'Website' : 'Device'}</th>
              <th>{by === 'site' ? 'For' : 'May not reach'}</th>
              <th>Stopped</th>
              <th>Last</th>
              <th>Method</th>
              <th aria-label="Remove" />
            </tr>
          </thead>
          <tbody>
            <LongList items={groups} colSpan={6}>
              {(g) => {
                const one = g.list.length === 1 ? g.list[0] : null, up = open.has(g.key), head = by === 'site' ? <b className="site">{g.key}</b> : <Who ip={g.key} />;
                const other = (r: ArbiterRule) => (by === 'site' ? <Who ip={r.ip} sub={note(r)} /> : <span className="site">{r.domain}{note(r) && <small>{note(r)}</small>}</span>);
                return (
                  <Fragment key={g.key}>
                    <tr data-open={up || undefined}>
                      <td>{head}</td>
                      <td>
                        {one ? (
                          other(one)
                        ) : (
                          <button
                            type="button"
                            className="unfold"
                            aria-expanded={up}
                            onClick={() => {
                              const next = new Set(open);
                              if (!next.delete(g.key)) next.add(g.key);
                              setOpen(next);
                            }}
                          >
                            <ChevronRight size={14} aria-hidden="true" />
                            {by === 'site' ? (g.list.some((r) => r.ip === '*') ? `All devices and ${g.list.length - 1} more` : devicesText(g.list.length)) : `${g.list.length} sites`}
                          </button>
                        )}
                      </td>
                      <td>{formatNum(g.hits)}</td>
                      <td className="when">{last(g.last)}</td>
                      <td>{one ? methodName(one.mode) : ''}</td>
                      <td>
                        {isAdmin && (
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => (one ? gone(one) : void remove(g.list, by === 'site' ? `Allow ${g.key} again?` : `Remove every block for ${devices.byIp.get(g.key)?.hostname || (g.key === '*' ? 'the whole network' : g.key)}?`, `${g.list.length} rules removed`))}
                          >
                            {one ? 'Allow' : 'Allow all'}
                          </button>
                        )}
                      </td>
                    </tr>
                    {up &&
                      !one &&
                      g.list.map((r) => (
                        <tr key={`${r.ip} ${r.domain}`} className="sub">
                          <td />
                          <td>{other(r)}</td>
                          <td>{formatNum(r.hits)}</td>
                          <td className="when">{last(r.last_hit)}</td>
                          <td>{methodName(r.mode)}</td>
                          <td>
                            {isAdmin && (
                              <button type="button" className="btn btn-sm" onClick={() => gone(r)}>
                                Allow
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                  </Fragment>
                );
              }}
            </LongList>
          </tbody>
        </table>
        {!groups.length && <p className="dv-note bench-none">{rules.length ? 'No rule matches.' : 'No site is blocked.'}</p>}
      </div>
    </>
  );
}
