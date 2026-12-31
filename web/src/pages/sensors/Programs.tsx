import { Search } from 'lucide-react';
import { useState } from 'react';
import { Value } from '../../components/Copyable';
import { Who } from '../../components/Who';
import type { AgentExecItem } from '../../lib/types';

const time = (ts: number) => {
  const d = new Date(ts * 1000), t = d.toLocaleTimeString('en-GB');
  return d.toDateString() === new Date().toDateString() ? t : `${d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' })}, ${t}`;
};

/** What was started on the computers with an agent, the newest first. */
export function Programs({ events }: { events: AgentExecItem[] }) {
  const [q, setQ] = useState(''), [odd, setOdd] = useState(false), t = q.trim().toLowerCase();
  const list = events.filter((e) => (!odd || e.suspicious) && (!t || [e.hostname, e.agent_ip, e.proc, e.pproc, e.user, e.cmdline, e.exe, e.sha256].some((s) => s?.toLowerCase().includes(t))));
  return (
    <section className="panel" aria-label="Programs">
      <header className="tab-head">
        <label className="dash-search">
          <Search size={15} aria-hidden="true" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Program, computer, user, hash" aria-label="Search the programs" spellCheck={false} />
        </label>
        <div className="dash-chips" role="group" aria-label="Show">
          <button type="button" className="fchip" aria-pressed={!odd} onClick={() => setOdd(false)}>
            All <span>{events.length}</span>
          </button>
          <button type="button" className="fchip" aria-pressed={odd} onClick={() => setOdd(true)}>
            Suspicious <span>{events.filter((e) => e.suspicious).length}</span>
          </button>
        </div>
        <p className="secondary">The last 128 programs. WARDEN looks at all of them.</p>
      </header>
      <div className="bench-table">
        <table className="tbl roomy">
          <thead>
            <tr>
              <th>When</th>
              <th>Computer</th>
              <th>Program</th>
              <th>Command</th>
              <th>Hash</th>
            </tr>
          </thead>
          <tbody>
            {list.map((e, i) => (
              <tr key={i}>
                <td className="when">{time(e.ts)}</td>
                <td>
                  <Who ip={e.agent_ip} sub={e.hostname} />
                </td>
                <td>
                  <b>{e.proc}</b>
                  {e.suspicious && <span className="act act-odd">suspicious</span>}
                  <small>
                    {e.pproc ? `started by ${e.pproc}` : 'started by an unknown program'}
                    {e.user && `, as ${e.user}`}
                  </small>
                  <small>number {e.pid}{e.ppid > 0 && `, of ${e.ppid}`}</small>
                </td>
                <td className="command">{e.cmdline || e.exe}</td>
                <td>{e.sha256 && <Value text={e.sha256} what="The hash" show={`${e.sha256.slice(0, 12)}…`} />}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {!list.length && <p className="dv-note bench-none">{events.length ? 'No program matches.' : 'No program was reported yet. They come from the computers with an agent.'}</p>}
      </div>
    </section>
  );
}
