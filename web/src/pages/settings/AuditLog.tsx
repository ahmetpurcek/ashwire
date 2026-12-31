import { Search } from 'lucide-react';
import { useEffect, useState } from 'react';
import { StateView, Skeleton } from '../../components/State';
import { api } from '../../lib/api';
import { formatNum, formatUnixTime } from '../../lib/format';
import { actionText, type AuditEntry } from '../../lib/settings';

const STEP = 200;

/** Who changed what. The newest first, older ones on request. */
export function AuditLog() {
  const [rows, setRows] = useState<AuditEntry[] | null>(null), [error, setError] = useState(''), [end, setEnd] = useState(false), [busy, setBusy] = useState(false), [q, setQ] = useState(''), [who, setWho] = useState(''), [failed, setFailed] = useState(false);

  async function load(from: number) {
    setBusy(true);
    try {
      const r = await api.get<{ items: AuditEntry[] }>(`/api/audit-log?limit=${STEP}&offset=${from}`);
      /* New entries move the older ones on: none twice. */
      setRows((was) => (from && was ? [...was, ...r.items.filter((x) => x.id < was[was.length - 1].id)] : r.items));
      setEnd(r.items.length < STEP);
      setError('');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'No answer');
    }
    setBusy(false);
  }
  useEffect(() => void load(0), []);

  if (!rows) return error ? <StateView kind="error" title="The audit log did not load" action={<button type="button" className="btn btn-white" onClick={() => void load(0)}>Try again</button>}>{error}</StateView> : <Skeleton rows={9} />;
  const t = q.trim().toLowerCase(), people = [...new Set(rows.map((r) => r.username))].filter(Boolean).sort();
  const list = rows.filter((r) => (!who || r.username === who) && (!failed || r.result_code >= 400) && (!t || `${actionText(r.action)} ${r.action} ${r.target} ${r.client_ip} ${r.username} ${r.params}`.toLowerCase().includes(t)));
  return (
    <section className="panel" aria-label="Audit log">
      <header className="tab-head">
        <label className="dash-search">
          <Search size={16} aria-hidden="true" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Action, target or address" aria-label="Search the audit log" />
        </label>
        <select className="select" value={who} onChange={(e) => setWho(e.target.value)} aria-label="User">
          <option value="">Everybody</option>
          {people.map((p) => (
            <option key={p}>{p}</option>
          ))}
        </select>
        <button type="button" className="fchip" aria-pressed={failed} onClick={() => setFailed(!failed)}>
          Refused or failed
        </button>
        <span className="tab-end secondary">
          {list.length === rows.length ? `The last ${formatNum(rows.length)}` : `${formatNum(list.length)} of the last ${formatNum(rows.length)}`}
        </span>
      </header>
      <div className="bench-table">
        <table className="tbl roomy audit">
          <thead>
            <tr>
              <th>When</th>
              <th>Who</th>
              <th>What</th>
              <th>On what</th>
              <th>Result</th>
            </tr>
          </thead>
          <tbody>
            {list.map((r) => (
              <tr key={r.id}>
                <td>{formatUnixTime(r.ts)}</td>
                <td>
                  <b>{r.username || 'nobody signed in'}</b>
                  <small>{r.client_ip}</small>
                </td>
                <td title={r.action}>{actionText(r.action)}</td>
                <td>
                  {r.target}
                  {r.params && r.params !== '{}' && <small>{r.params}</small>}
                </td>
                <td>{r.result_code <= 0 ? '' : r.result_code < 400 ? 'Done' : <span title={`Answer ${r.result_code}`}>{r.result_code === 401 || r.result_code === 403 ? 'Refused' : 'Failed'}</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {!list.length && <p className="dv-note">Nothing among the last {formatNum(rows.length)} entries.</p>}
        {!end && (
          <button type="button" className="btn btn-ghost long-list-more" disabled={busy} onClick={() => void load(rows.length)}>
            {busy ? 'Loading' : `Load ${STEP} older ones`}
          </button>
        )}
        {error && <p className="dv-note" role="alert">{error}</p>}
      </div>
    </section>
  );
}
