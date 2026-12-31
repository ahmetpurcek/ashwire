import { Search } from 'lucide-react';
import { useState } from 'react';
import type { NavKey } from '../../App';
import { LongList } from '../../components/LongList';
import { Severity } from '../../components/Severity';
import { Skeleton } from '../../components/State';
import { Who } from '../../components/Who';
import { LEVEL, PAGE_OF, type Event } from '../../lib/dossier';
import { useDevices } from '../../lib/live';
import type { DossierSummary } from '../../lib/types';
import { useLoad } from '../../lib/useLoad';

const day = (ts: number) => {
  const d = new Date(ts * 1000);
  return d.toDateString() === new Date().toDateString() ? 'Today' : d.toLocaleDateString('en-US', { weekday: 'long', month: 'long', day: 'numeric' });
};
const time = (ts: number) => new Date(ts * 1000).toLocaleTimeString('en-GB');

export function EventRows({ list, short = false }: { list: Event[]; short?: boolean }) {
  return (
    <LongList items={list} colSpan={4} step={100}>
      {(e, i) => (
        <>
          {day(e.ts) !== (i ? day(list[i - 1].ts) : '') && (
            <tr className="day">
              <th colSpan={4} scope="rowgroup">
                {day(e.ts)}
              </th>
            </tr>
          )}
          <tr>
            <td className="when">{time(e.ts)}</td>
            {!short && (
              <td>
                <Who ip={e.host_ip} />
              </td>
            )}
            <td>
              <span className="todo-what">
                {e.severity > 0 && <Severity level={LEVEL[e.severity]} word={false} />}
                <span>
                  <b>{e.title}</b>
                  <small>{e.detail}</small>
                </span>
              </span>
            </td>
            <td>{e.source === 'INVENTORY' ? 'Inventory' : e.source}</td>
          </tr>
        </>
      )}
    </LongList>
  );
}

/** What all the tools saw and did, in one order. */
export function Timeline({ onGo }: { onGo: (page: NavKey, param?: string) => void }) {
  const r = useLoad<DossierSummary>('/api/dossier/summary?limit=1&events=1024', { every: 30 }), devices = useDevices();
  const [q, setQ] = useState(''), [from, setFrom] = useState(''), [bad, setBad] = useState(false);
  const all = r.data?.timeline ?? [], t = q.trim().toLowerCase();
  const found = all.filter((e) => (!bad || e.severity >= 3) && (!t || [e.title, e.detail, e.host_ip, devices.byIp.get(e.host_ip)?.hostname ?? ''].some((s) => s.toLowerCase().includes(t)))), sources = [...new Set(all.map((e) => e.source))].sort();
  const list = found.filter((e) => !from || e.source === from);
  return (
    <section className="panel" aria-label="Timeline">
      <header className="tab-head">
        <label className="dash-search">
          <Search size={15} aria-hidden="true" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Device or event" aria-label="Search the timeline" spellCheck={false} />
        </label>
        <div className="dash-chips" role="group" aria-label="Which tool">
          <button type="button" className="fchip" aria-pressed={!from} onClick={() => setFrom('')}>
            All <span>{found.length}</span>
          </button>
          {sources.map((s) => (
            <button key={s} type="button" className="fchip" aria-pressed={from === s} onClick={() => setFrom(from === s ? '' : s)}>
              {s === 'INVENTORY' ? 'Inventory' : s} <span>{found.filter((e) => e.source === s).length}</span>
            </button>
          ))}
          <button type="button" className="fchip" aria-pressed={bad} onClick={() => setBad(!bad)}>
            Only high and critical
          </button>
        </div>
        {from && PAGE_OF[from] && (
          <button type="button" className="btn btn-sm tab-end" onClick={() => onGo(PAGE_OF[from])}>
            Open {from}
          </button>
        )}
      </header>
      {r.error && !r.data && <p className="dv-note bench-none" role="alert">{r.error}</p>}
      {r.loading && <Skeleton rows={8} />}
      {r.data && (
        <div className="bench-table">
          <table className="tbl roomy">
            <thead>
              <tr>
                <th>When</th>
                <th>Device</th>
                <th>What happened</th>
                <th>Seen by</th>
              </tr>
            </thead>
            <tbody>
              <EventRows list={list} />
            </tbody>
          </table>
          {!list.length && <p className="dv-note bench-none">{all.length ? 'Nothing matches.' : 'Nothing has happened yet.'}</p>}
          {all.length >= 1024 && <p className="dv-note bench-none">The report keeps 1,024 events. When there are more, the least severe give way.</p>}
        </div>
      )}
    </section>
  );
}
