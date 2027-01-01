import { useLayoutEffect, useRef, useState } from 'react';
import { StateView } from '../../components/State';
import { formatBytes, formatNum } from '../../lib/format';
import { clock, type Bucket } from '../../lib/packets';
import { useLoad } from '../../lib/useLoad';

const SERIES = [['pkts', 'All'], ['tcp', 'TCP'], ['udp', 'UDP'], ['web', 'Web'], ['dns', 'DNS']] as const;
type Key = (typeof SERIES)[number][0];
const L = 58, R = 60, T = 14, B = 28;

/** Traffic over time. A click shows the packets of that moment. */
export function Graph({ paused, onJump }: { paused: boolean; onJump: (t: number) => void }) {
  const r = useLoad<{ bucket_sec: number; total_pkts: number; total_bytes: number; buckets: Bucket[] }>('/api/siphon/iograph', { every: paused ? 0 : 4 });
  const [bytes, setBytes] = useState(false), [off, setOff] = useState<Set<Key>>(new Set()), [at, setAt] = useState(-1), [size, setSize] = useState({ w: 900, h: 360 });
  const box = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const ro = new ResizeObserver(([e]) => setSize({ w: e.contentRect.width, h: e.contentRect.height }));
    ro.observe(box.current!);
    return () => ro.disconnect();
  }, []);
  const b = r.data?.buckets ?? [], step = r.data?.bucket_sec ?? 1, { w, h } = size, pw = w - L - R, ph = h - T - B;
  /* a bucket holds a sum; the axis is per second, so the numbers stay comparable */
  const val = (x: Bucket, k: Key) => (bytes ? x.bytes : x[k]) / step, shown: Key[] = bytes ? ['pkts'] : SERIES.map(([k]) => k).filter((k) => !off.has(k));
  const peak = Math.max(bytes ? 1024 : 1, ...b.flatMap((x) => shown.map((k) => val(x, k)))), unit = 10 ** Math.floor(Math.log10(peak / 4));
  /* four steps that read well: 1, 2, 2.5 or 5 times a power of ten */
  const max = bytes ? peak : 4 * ([1, 2, 2.5, 5, 10].map((m) => m * unit).find((m) => m * 4 >= peak) ?? peak), X = (i: number) => L + (b.length < 2 ? 0 : (i / (b.length - 1)) * pw), Y = (v: number) => T + ph - (v / max) * ph;
  const path = (k: Key) => b.map((x, i) => `${i ? 'L' : 'M'}${X(i).toFixed(1)} ${Y(val(x, k)).toFixed(1)}`).join('');
  const fmt = (v: number) => (bytes ? `${formatBytes(Math.round(v))}/s` : v < 10 ? String(Number(v.toFixed(2))) : formatNum(Math.round(v)));
  /* names at the line ends, pushed apart where they would touch */
  const ends = shown.map((k) => ({ k, y: b.length ? Y(val(b[b.length - 1], k)) : 0 })).sort((p, q) => p.y - q.y);
  for (let i = 1; i < ends.length; i++) ends[i].y = Math.max(ends[i].y, ends[i - 1].y + 15);
  const x = b[at];
  return (
    <>
      <div className="ward-tools">
        <div className="dash-chips" role="group" aria-label="Lines">
          {SERIES.map(([k, name]) => (
            <button
              key={k}
              type="button"
              className="fchip"
              disabled={bytes}
              aria-pressed={!bytes && !off.has(k)}
              onClick={() => {
                const next = new Set(off);
                if (!next.delete(k)) next.add(k);
                setOff(next);
              }}
            >
              <svg width="20" height="8" aria-hidden="true">
                <path d="M0 4H20" className="gr-line" data-k={k} />
              </svg>
              {name}
            </button>
          ))}
        </div>
        <div className="seg seg-small" role="group" aria-label="Unit">
          <button type="button" aria-pressed={!bytes} onClick={() => setBytes(false)}>
            Packets/s
          </button>
          <button type="button" aria-pressed={bytes} onClick={() => setBytes(true)}>
            Bytes/s
          </button>
        </div>
        <p className="gr-now">
          {x ? (
            <>
              <b>{clock(x.t, false)}</b> {formatNum(x.pkts)} packets, {formatBytes(x.bytes)}
              <span>TCP {x.tcp}, UDP {x.udp}, web {x.web}, DNS {x.dns}</span>
            </>
          ) : (
            r.data && (
              <>
                {formatNum(r.data.total_pkts)} packets, {formatBytes(r.data.total_bytes)}
                <span>one point is {Number(step.toFixed(1))} s</span>
              </>
            )
          )}
        </p>
      </div>
      <div ref={box} className="gr">
        {r.error && !r.data && <StateView kind="error" title="The graph did not load">{r.error}</StateView>}
        {r.data && b.length < 2 && <StateView kind="empty" title="Not enough traffic yet">The graph needs a few seconds of packets.</StateView>}
        {b.length > 1 && h > 0 && (
          <svg
            width={w}
            height={h}
            role="img"
            aria-label={`Traffic from ${clock(b[0].t, false)} to ${clock(b[b.length - 1].t, false)}`}
            onMouseMove={(e) => setAt(Math.max(0, Math.min(b.length - 1, Math.round(((e.clientX - e.currentTarget.getBoundingClientRect().left - L) / pw) * (b.length - 1)))))}
            onMouseLeave={() => setAt(-1)}
            onClick={() => x && onJump(x.t)}
          >
            {[0, 0.25, 0.5, 0.75, 1].map((f) => (
              <g key={f}>
                <path d={`M${L} ${Y(max * f)}H${w - R}`} className="gr-grid" />
                <text x={L - 9} y={Y(max * f) + 4} textAnchor="end">{fmt(max * f)}</text>
              </g>
            ))}
            {[0, 0.5, 1].map((f) => (
              <text key={f} x={L + pw * f} y={h - 8} textAnchor={f === 0 ? 'start' : f === 1 ? 'end' : 'middle'}>
                {clock(b[Math.round((b.length - 1) * f)].t, false)}
              </text>
            ))}
            {shown.map((k) => (
              <g key={k}>
                {k === 'pkts' && <path d={`${path(k)}L${X(b.length - 1)} ${T + ph}L${L} ${T + ph}Z`} className="gr-area" />}
                <path d={path(k)} className="gr-line" data-k={k} />
              </g>
            ))}
            {ends.map(({ k, y }) => (
              <text key={k} x={w - R + 9} y={y + 4}>{bytes ? 'Bytes' : SERIES.find(([s]) => s === k)![1]}</text>
            ))}
            {x && (
              <g>
                <path d={`M${X(at)} ${T}V${T + ph}`} className="gr-at" />
                {shown.map((k) => <circle key={k} cx={X(at)} cy={Y(val(x, k))} r={4} />)}
              </g>
            )}
          </svg>
        )}
      </div>
    </>
  );
}
