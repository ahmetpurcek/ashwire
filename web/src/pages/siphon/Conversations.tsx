import { useState } from 'react';
import { StateView } from '../../components/State';
import { nameOf, pictureOf } from '../../lib/device';
import { formatBytes, formatDuration, formatNum } from '../../lib/format';
import { useDevices } from '../../lib/live';
import { clock, type Conversation } from '../../lib/packets';
import { useLoad } from '../../lib/useLoad';

const SORTS = ['Most data', 'Most packets', 'Longest'];

const flip = (c: Conversation): Conversation => ({ ...c, ip_a: c.ip_b, ip_b: c.ip_a, pkts_ab: c.pkts_ba, pkts_ba: c.pkts_ab, bytes_ab: c.bytes_ba, bytes_ba: c.bytes_ab });

/** Who talks to whom, and who gives and who takes. */
export function Conversations({ target, paused, onPick }: { target: string; paused: boolean; onPick: (a: string, b: string) => void }) {
  const [sort, setSort] = useState(0), [q, setQ] = useState('');
  const r = useLoad<{ conversations: Conversation[] }>(`/api/siphon/conversations?${new URLSearchParams({ sort: String(sort), ...(target && { ip: target }) })}`, { every: paused ? 0 : 5 }), devices = useDevices();
  const name = (ip: string) => {
    const d = devices.byIp.get(ip);
    return d ? nameOf(d) : ip;
  };
  const ask = q.trim().toLowerCase(), all = r.data?.conversations ?? [];
  /* Ours on the left; between two of ours, or of others, the one that says more. */
  const turn = (c: Conversation): Conversation => {
    const a = devices.byIp.has(c.ip_a), b = devices.byIp.has(c.ip_b);
    return a === b ? (c.bytes_ab >= c.bytes_ba ? c : flip(c)) : a ? c : flip(c);
  };
  const list = (ask ? all.filter((c) => [c.ip_a, c.ip_b, name(c.ip_a), name(c.ip_b), c.top_app, c.proto, String(c.top_port)].some((t) => t.toLowerCase().includes(ask))) : all).map(turn);
  const max = Math.max(1, ...list.map((c) => c.total_bytes));
  if (r.error && !r.data) return <StateView kind="error" title="The conversations did not load">{r.error}</StateView>;
  const End = ({ ip }: { ip: string }) => {
    const d = devices.byIp.get(ip);
    return (
      <span className="talk-end">
        {d ? <img className="dev-pic" src={pictureOf(d)} alt="" width={36} height={36} /> : <span className="dev-pic inbox-net" aria-hidden="true">www</span>}
        <span className="truncate">
          {name(ip)}
          {d && <small>{ip}</small>}
        </span>
      </span>
    );
  };
  return (
    <>
      <div className="ward-tools">
        <div className="dash-chips" role="group" aria-label="Order">
          {SORTS.map((s, k) => (
            <button key={s} type="button" className="fchip" aria-pressed={sort === k} onClick={() => setSort(k)}>
              {s}
            </button>
          ))}
        </div>
        <label className="dash-search">
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Device, protocol or port" aria-label="Search the conversations" spellCheck={false} />
        </label>
      </div>
      {!list.length && r.data ? (
        <StateView kind="empty" title={all.length ? 'No conversation matches' : 'Nobody talks'}>{all.length ? '' : 'No packets are held yet.'}</StateView>
      ) : (
        <div className="talks" role="list">
          {list.map((c) => (
            <button key={`${c.ip_a}-${c.ip_b}-${c.proto}`} type="button" role="listitem" className="talk" title="Show its packets" onClick={() => onPick(c.ip_a, c.ip_b)}>
              <End ip={c.ip_a} />
              <span className="talk-flow">
                <span>
                  <b>{c.top_app || c.proto}</b> {c.top_port > 0 && `port ${c.top_port}`}
                </span>
                {/* to the right what A sends, to the left what B sends */}
                <span className="talk-bar" style={{ width: `${Math.max(12, Math.sqrt(c.total_bytes / max) * 100)}%` }}>
                  {c.bytes_ab > 0 && <i data-to="b" style={{ flexGrow: c.bytes_ab }} />}
                  {c.bytes_ba > 0 && <i data-to="a" style={{ flexGrow: c.bytes_ba }} />}
                </span>
                <small>
                  {c.bytes_ab > 0 && `${formatBytes(c.bytes_ab)} to the right`}
                  {c.bytes_ab > 0 && c.bytes_ba > 0 && ', '}
                  {c.bytes_ba > 0 && `${formatBytes(c.bytes_ba)} to the left`}
                </small>
              </span>
              <End ip={c.ip_b} />
              <span className="talk-sum">
                {formatBytes(c.total_bytes)}
                <small>{formatNum(c.total_pkts)} packets</small>
              </span>
              <span className="talk-sum">
                {c.last_ts - c.first_ts >= 1 ? formatDuration(Math.round(c.last_ts - c.first_ts)) : 'A moment'}
                <small>last {clock(c.last_ts, false)}</small>
              </span>
            </button>
          ))}
          {all.length >= 1024 && <p className="dv-note">The first 1,024. Others exist.</p>}
        </div>
      )}
    </>
  );
}
