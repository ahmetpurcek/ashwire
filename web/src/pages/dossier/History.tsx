import { useLayoutEffect, useRef, useState } from 'react';
import { Skeleton } from '../../components/State';
import { useLoad } from '../../lib/useLoad';

interface Point {
  ts: number;
  grade: string;
  avg_score: number;
  crit_cves: number;
  active_alerts: number;
  host_count: number;
}
const LINES: Array<[keyof Point & ('avg_score' | 'crit_cves' | 'active_alerts'), string, string, number]> = [
  ['avg_score', 'Average risk', 'of 100, lower is better', 100],
  ['crit_cves', 'Critical CVEs', 'open on all devices', 0],
  ['active_alerts', 'Open alerts', 'nobody has closed yet', 0],
];
const date = (ts: number, long = false) => new Date(ts * 1000).toLocaleDateString('en-US', long ? { month: 'long', day: 'numeric', year: 'numeric' } : { month: 'short', day: 'numeric' });
const L = 34, R = 14, T = 12, B = 24, H = 190;

/** Three measures of different size, so three charts with one time axis. */
export function History() {
  const r = useLoad<{ points: Point[] }>('/api/dossier/trend', { every: 300 }), p = [...(r.data?.points ?? [])].sort((a, b) => a.ts - b.ts);
  const [at, setAt] = useState(-1), [w, setW] = useState(400), box = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    if (!box.current) return;
    const ro = new ResizeObserver(([e]) => setW(e.contentRect.width));
    ro.observe(box.current);
    return () => ro.disconnect();
  }, [p.length > 1]);
  if (!r.data) return <section className="panel">{r.error ? <p className="dv-note bench-none" role="alert">{r.error}</p> : <Skeleton rows={8} />}</section>;
  const t0 = p[0]?.ts ?? 0, span = Math.max(1, (p[p.length - 1]?.ts ?? 1) - t0), X = (i: number) => L + ((p[i].ts - t0) / span) * (w - L - R), now = p[at < 0 ? p.length - 1 : at];
  const near = (x: number) => p.reduce((b, _, i) => (Math.abs(X(i) - x) < Math.abs(X(b) - x) ? i : b), 0);
  return (
    <section className="panel" aria-label="History">
      {p.length > 1 && (
        <div className="trends">
          {LINES.map(([k, name, what, cap], n) => {
            const max = cap || Math.max(4, Math.ceil(Math.max(...p.map((x) => x[k])) / 4) * 4), Y = (v: number) => T + (H - T - B) * (1 - v / max), was = p[0][k], d = now[k] - was;
            return (
              <figure key={k}>
                <figcaption>
                  <b>{name}</b>
                  <strong>{Number(now[k].toFixed(k === 'avg_score' ? 1 : 0))}</strong>
                  <small>{at < 0 ? (d === 0 ? `the same as on ${date(p[0].ts)}` : `${Number(Math.abs(d).toFixed(1))} ${d < 0 ? 'less' : 'more'} than on ${date(p[0].ts)}`) : `on ${date(now.ts, true)}`}</small>
                </figcaption>
                <div ref={n ? undefined : box}>
                  <svg width={w} height={H} role="img" aria-label={`${name}, ${what}, from ${was} on ${date(p[0].ts)} to ${p[p.length - 1][k]} on ${date(p[p.length - 1].ts)}`} onMouseMove={(e) => setAt(near(e.clientX - e.currentTarget.getBoundingClientRect().left))} onMouseLeave={() => setAt(-1)}>
                    {[0, 0.5, 1].map((f) => (
                      <g key={f}>
                        <path d={`M${L} ${Y(max * f)}H${w - R}`} className="gr-grid" />
                        <text x={L - 8} y={Y(max * f) + 4} textAnchor="end">
                          {max * f}
                        </text>
                      </g>
                    ))}
                    <text x={L} y={H - 6}>
                      {date(p[0].ts)}
                    </text>
                    <text x={w - R} y={H - 6} textAnchor="end">
                      {date(p[p.length - 1].ts)}
                    </text>
                    {at >= 0 && <path d={`M${X(at)} ${T}V${H - B}`} className="gr-at" />}
                    <path d={p.map((x, i) => `${i ? 'L' : 'M'}${X(i).toFixed(1)} ${Y(x[k]).toFixed(1)}`).join('')} className="gr-line" data-k="pkts" />
                    {p.map((x, i) => (i === at || i === p.length - 1) && <circle key={i} cx={X(i)} cy={Y(x[k])} r={4.5} />)}
                  </svg>
                </div>
                <small>{what}</small>
              </figure>
            );
          })}
        </div>
      )}
      <div className="bench-table">
        <table className="tbl roomy">
          <thead>
            <tr>
              <th>Day</th>
              <th>Grade</th>
              <th>Average risk</th>
              <th>Critical CVEs</th>
              <th>Open alerts</th>
              <th>Devices</th>
            </tr>
          </thead>
          <tbody>
            {[...p].reverse().map((x) => (
              <tr key={x.ts} data-open={x === p[at] || undefined}>
                <td>
                  {date(x.ts, true)}
                  {p.filter((y) => date(y.ts, true) === date(x.ts, true)).length > 1 && `, ${new Date(x.ts * 1000).toLocaleTimeString('en-GB').slice(0, 5)}`}
                </td>
                <td>
                  <b>{x.grade}</b>
                </td>
                <td>{x.avg_score.toFixed(1)}</td>
                <td>{x.crit_cves}</td>
                <td>{x.active_alerts}</td>
                <td>{x.host_count}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {p.length < 2 && <p className="dv-note bench-none">Ashwire writes down the state of the network every hour. The lines appear when there are two entries.</p>}
      </div>
    </section>
  );
}
