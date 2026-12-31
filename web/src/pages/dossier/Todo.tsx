import { ChevronRight, Search } from 'lucide-react';
import { Fragment, useState } from 'react';
import type { NavKey } from '../../App';
import { devicesText } from '../../components/ConfirmContext';
import { LongList } from '../../components/LongList';
import { Severity } from '../../components/Severity';
import { Who } from '../../components/Who';
import { LEVEL, PAGE_OF, type Task } from '../../lib/dossier';
import { useDevices } from '../../lib/live';

/** What closes the most with the least work, first. */
export function Todo({ tasks, onGo }: { tasks: Task[]; onGo: (page: NavKey, param?: string) => void }) {
  const devices = useDevices(), [q, setQ] = useState(''), [level, setLevel] = useState(0), [open, setOpen] = useState<Set<string>>(new Set());
  const t = q.trim().toLowerCase();
  const found = tasks.filter((x) => !t || [x.title, x.source, ...x.steps, ...x.where.flatMap((w) => [w.ip, devices.byIp.get(w.ip)?.hostname ?? '', ...w.holes.map((c) => c.cve_id)])].some((s) => s.toLowerCase().includes(t)));
  const list = found.filter((x) => !level || x.priority === level);
  return (
    <section className="panel" aria-label="What to do">
      <header className="tab-head">
        <label className="dash-search">
          <Search size={15} aria-hidden="true" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Program, device or CVE" aria-label="Search what to do" spellCheck={false} />
        </label>
        <div className="dash-chips" role="group" aria-label="How urgent">
          <button type="button" className="fchip" aria-pressed={!level} onClick={() => setLevel(0)}>
            All <span>{found.length}</span>
          </button>
          {[4, 3, 2, 1].map((l) => {
            const n = found.filter((x) => x.priority === l).length;
            return (
              n > 0 && (
                <button key={l} type="button" className="fchip" aria-pressed={level === l} onClick={() => setLevel(level === l ? 0 : l)}>
                  {LEVEL[l][0].toUpperCase() + LEVEL[l].slice(1)} <span>{n}</span>
                </button>
              )
            );
          })}
        </div>
      </header>
      <div className="bench-table">
        <table className="tbl roomy todo">
          <thead>
            <tr>
              <th>What to do</th>
              <th>Where</th>
              <th>Closes</th>
              <th>Found by</th>
            </tr>
          </thead>
          <tbody>
            <LongList items={list} colSpan={4}>
              {(x) => {
                const ips = [...new Set(x.where.map((w) => w.ip))], up = open.has(x.key), more = ips.length > 1 || x.holes > 0, page = PAGE_OF[x.source];
                return (
                  <Fragment key={x.key}>
                    <tr data-open={up || undefined}>
                      <td>
                        <span className="todo-what">
                          <Severity level={LEVEL[x.priority]} word={false} />
                          <span>
                            <b>{x.title}</b>
                            {x.used && <span className="act">used in attacks now</span>}
                            {x.steps.map((s) => (
                              <small key={s}>{s}</small>
                            ))}
                          </span>
                        </span>
                      </td>
                      <td>
                        {ips.length === 1 ? (
                          <Who ip={ips[0]} />
                        ) : (
                          <button type="button" className="unfold" aria-expanded={up} onClick={() => setOpen((o) => { const n = new Set(o); if (!n.delete(x.key)) n.add(x.key); return n; })}>
                            <ChevronRight size={14} aria-hidden="true" />
                            {devicesText(ips.length)}
                          </button>
                        )}
                      </td>
                      <td>
                        {x.holes > 0 && (
                          <>
                            {x.holes} CVE{x.holes === 1 ? '' : 's'}
                            <small>the worst rated {x.worst.toFixed(1)}</small>
                          </>
                        )}
                      </td>
                      <td>
                        <div className="tools-row row-end">
                          {more && ips.length === 1 && (
                            <button type="button" className="btn btn-sm" aria-expanded={up} onClick={() => setOpen((o) => { const n = new Set(o); if (!n.delete(x.key)) n.add(x.key); return n; })}>
                              {up ? 'Hide CVEs' : 'Show CVEs'}
                            </button>
                          )}
                          {page ? (
                            <button type="button" className="btn btn-sm" onClick={() => onGo(page, page === 'aegis' ? '' : ips.length === 1 && ips[0] !== '*' ? ips[0] : '')}>
                              {x.source}
                            </button>
                          ) : (
                            <span>{x.source === 'INVENTORY' ? 'Inventory' : x.source}</span>
                          )}
                        </div>
                      </td>
                    </tr>
                    {up &&
                      x.where.map((w) => (
                        <tr key={`${w.ip} ${w.port}`} className="sub">
                          <td>
                            {w.holes.length > 0 && (
                              <ul className="todo-holes">
                                {w.holes.map((c) => (
                                  <li key={c.cve_id}>
                                    <Severity level={c.severity} word={false} /> <b>{c.cve_id}</b> {c.cvss.toFixed(1)}
                                    <small>{c.description}</small>
                                  </li>
                                ))}
                              </ul>
                            )}
                          </td>
                          <td>
                            <Who ip={w.ip} />
                          </td>
                          <td colSpan={2}>{w.port > 0 && `${w.version ? `version ${w.version} on ` : ''}port ${w.port}`}</td>
                        </tr>
                      ))}
                  </Fragment>
                );
              }}
            </LongList>
          </tbody>
        </table>
        {!list.length && <p className="dv-note bench-none">{tasks.length ? 'Nothing matches.' : 'Nothing to do: no weakness and no attack is known. Scan the ports of the devices to be sure.'}</p>}
      </div>
    </section>
  );
}
