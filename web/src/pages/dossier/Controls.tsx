import { Check, CircleDashed, TriangleAlert, X, type LucideIcon } from 'lucide-react';
import { useState } from 'react';
import { Skeleton } from '../../components/State';
import type { DossierCheck } from '../../lib/types';
import { useLoad } from '../../lib/useLoad';

const STATES: Array<[string, string, LucideIcon]> = [['FAIL', 'Not met', X], ['WARN', 'Partly met', TriangleAlert], ['PASS', 'Met', Check], ['NOT MEASURED', 'Not measured', CircleDashed]];

/** The controls of CIS, ISO 27001, NIS2 and KVKK that a network can prove, with the proof. */
export function Controls() {
  const r = useLoad<{ checks: DossierCheck[] }>('/api/dossier/checks', { every: 60 }), [show, setShow] = useState('');
  const all = r.data?.checks ?? [], list = STATES.flatMap(([k]) => all.filter((c) => c.status === k && (!show || show === k)));
  if (!r.data) return <section className="panel">{r.error ? <p className="dv-note bench-none" role="alert">{r.error}</p> : <Skeleton rows={8} />}</section>;
  return (
    <section className="panel" aria-label="Controls">
      <header className="tab-head">
        <div className="dash-chips" role="group" aria-label="Show">
          <button type="button" className="fchip" aria-pressed={!show} onClick={() => setShow('')}>
            All <span>{all.length}</span>
          </button>
          {STATES.map(([k, name]) => {
            const n = all.filter((c) => c.status === k).length;
            return (
              n > 0 && (
                <button key={k} type="button" className="fchip" aria-pressed={show === k} onClick={() => setShow(show === k ? '' : k)}>
                  {name} <span>{n}</span>
                </button>
              )
            );
          })}
        </div>
        <p className="secondary">Measured by Ashwire itself. It proves what a network can show, not a whole audit.</p>
      </header>
      <div className="bench-table">
        <table className="tbl roomy">
          <thead>
            <tr>
              <th>Control</th>
              <th>State</th>
              <th>What Ashwire measured</th>
              <th>What to do</th>
              <th>Asked for by</th>
            </tr>
          </thead>
          <tbody>
            {list.map((c) => {
              const [k, name, Icon] = STATES.find(([x]) => x === c.status) ?? STATES[3];
              return (
                <tr key={c.index}>
                  <td>
                    <b>{c.domain}</b>
                  </td>
                  <td>
                    <span className="met" data-s={k}>
                      <Icon size={16} aria-hidden="true" />
                      {name}
                    </span>
                  </td>
                  <td>{c.evidence}</td>
                  <td>{c.status !== 'PASS' && c.remediation}</td>
                  <td className="laws">
                    <small>{c.cis_v8}</small>
                    <small>ISO 27001 {c.iso_27001}</small>
                    <small>NIS2, KVKK {c.nis2_kvkk}</small>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}
