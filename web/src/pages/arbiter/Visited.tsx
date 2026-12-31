import { Search, X } from 'lucide-react';
import { useEffect, useState } from 'react';
import { ActionMenu } from '../../components/ActionMenu';
import { devicesText } from '../../components/ConfirmContext';
import { LongList } from '../../components/LongList';
import { Skeleton } from '../../components/State';
import { Who } from '../../components/Who';
import { nameOf } from '../../lib/device';
import { formatNum, formatSince } from '../../lib/format';
import { useDevices } from '../../lib/live';
import type { ArbiterObservation, ArbiterRule, DeviceItem } from '../../lib/types';
import { useLoad } from '../../lib/useLoad';
import { useBlock } from './useBlock';

const SEEN = ['', 'name lookup', 'encrypted page', 'plain page', 'QUIC'];

/** Which device asked for which site, newest first. */
export function Visited({ rules, chosen, isAdmin, onClear }: { rules: ArbiterRule[]; chosen: DeviceItem[]; isAdmin: boolean; onClear: () => void }) {
  const devices = useDevices(), { block, allow } = useBlock(rules);
  const [text, setText] = useState(''), [q, setQ] = useState(''), [state, setState] = useState('');
  useEffect(() => {
    const t = window.setTimeout(() => setQ(text.trim()), 250);
    return () => window.clearTimeout(t);
  }, [text]);
  /* The server takes about sixty addresses in one question; beyond that the page picks. */
  const some = chosen.length > 0 && chosen.length <= 60, ips = new Set(chosen.map((d) => d.ip));
  const load = useLoad<{ total: number; matched: number; observations: ArbiterObservation[] }>(
    `/api/arbiter/observations?${new URLSearchParams({ limit: '2000', ...(some && { ip: [...ips].sort().join() }), ...(q && { q }), ...(state && { blocked: state }) })}`,
    { every: 5 },
  );
  const r = load.data, list = (r?.observations ?? []).filter((o) => some || !ips.size || ips.has(o.ip));
  return (
    <>
      <header className="bench-head">
        <h3>{chosen.length === 1 ? `Where ${nameOf(chosen[0])} goes` : chosen.length ? `Where ${devicesText(chosen.length)} go` : 'Where the devices go'}</h3>
        <span className="count">{r ? formatNum(r.matched) : ''}</span>
      </header>
      <div className="ward-tools">
        <div className="dash-chips" role="group" aria-label="Show">
          {([['', 'All'], ['0', 'Allowed'], ['1', 'Blocked']] as const).map(([k, t]) => (
            <button key={k} type="button" className="fchip" aria-pressed={state === k} onClick={() => setState(k)}>
              {t}
            </button>
          ))}
          {chosen.length > 0 && (
            <button type="button" className="fchip" aria-pressed="true" onClick={onClear} aria-label="Show every device">
              {chosen.length === 1 ? nameOf(chosen[0]) : devicesText(chosen.length)} <X size={13} aria-hidden="true" />
            </button>
          )}
        </div>
        <label className="dash-search">
          <Search size={14} aria-hidden="true" />
          <input value={text} onChange={(e) => setText(e.target.value)} placeholder="Part of the site" aria-label="Search the sites" spellCheck={false} />
        </label>
      </div>
      {load.error && !r && <p className="dv-note bench-none" role="alert">{load.error}</p>}
      {!r && load.loading && <Skeleton rows={7} />}
      {r && (
        <div className="bench-table">
          <table className="tbl">
            <thead>
              <tr>
                <th>Device</th>
                <th>Site</th>
                <th>Times</th>
                <th>State</th>
                <th aria-label="Change" />
              </tr>
            </thead>
            <tbody>
              <LongList items={list} colSpan={5}>
                {(o) => {
                  const d = devices.byIp.get(o.ip);
                  return (
                    <tr key={`${o.ip} ${o.domain} ${o.kind}`}>
                      <td>
                        <Who ip={o.ip} />
                      </td>
                      <td>
                        <span className="site">
                          <b>{o.domain}</b>
                          <small>{SEEN[o.kind]}</small>
                        </span>
                      </td>
                      <td>
                        {formatNum(o.count)}
                        <small>{o.last_seen ? `${formatSince(o.last_seen)} ago` : ''}</small>
                      </td>
                      <td>
                        <span className="state" data-s={o.blocked ? 'running' : 'past'} title={o.blocked ? 'Blocked' : 'Allowed'}>
                          {o.blocked ? 'Blocked' : 'Allowed'}
                        </span>
                      </td>
                      <td>
                        {isAdmin && (
                          <div className="tools-row row-end">
                            {o.blocked ? (
                              <button type="button" className="btn btn-sm" onClick={() => void allow(o.ip, o.domain)}>
                                Allow
                              </button>
                            ) : (
                              <button type="button" className="btn btn-sm" disabled={!d} onClick={() => void block([o.domain], [d!])}>
                                Block
                              </button>
                            )}
                            <ActionMenu label={`More for ${o.domain}`} items={[{ label: 'Block for the whole network', onClick: () => void block([o.domain], []) }]} />
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                }}
              </LongList>
            </tbody>
          </table>
          {!list.length && <p className="dv-note bench-none">{q || state || chosen.length ? 'Nothing matches.' : 'No site seen yet. They appear when a capture runs and the traffic passes here.'}</p>}
          {r.matched > r.observations.length && <p className="dv-note bench-none">The {formatNum(r.observations.length)} newest of {formatNum(r.matched)}. Choose devices or search to see the others.</p>}
        </div>
      )}
    </>
  );
}
