import { useLayoutEffect, useRef, useState } from 'react';
import { formatBytes, formatNum } from '../../lib/format';
import { clock, type Bucket } from '../../lib/packets';

const H = 64;
const SHARES = [['web', 'Web'], ['dns', 'DNS']] as const;

/** All held packets over time. A click shows the packets of that moment. */
export function Timeline({ buckets, bucketSec, shown, at, onJump }: { buckets: Bucket[]; bucketSec: number; shown: [from: number, to: number] | null; at: number; onJump: (t: number) => void }) {
  const box = useRef<HTMLDivElement>(null);
  const [w, setW] = useState(900);
  const [unit, setUnit] = useState<'pkts' | 'bytes'>('pkts');
  const [part, setPart] = useState<'' | 'tcp' | 'udp' | 'web' | 'dns'>('');
  const [over, setOver] = useState(-1);
  useLayoutEffect(() => {
    const ro = new ResizeObserver(([e]) => setW(e.contentRect.width));
    ro.observe(box.current!);
    return () => ro.disconnect();
  }, []);
  if (!buckets.length) return <div ref={box} />;
  const max = Math.max(1, ...buckets.map((b) => b[unit])), step = w / buckets.length, bar = Math.min(26, step - 2), x = (i: number) => i * step + (step - bar) / 2;
  const h = (v: number) => (v ? Math.max(2, (v / max) * (H - 4)) : 0), t0 = buckets[0].t, px = (t: number) => ((t - t0) / (bucketSec * buckets.length)) * w;
  const b = buckets[over];
  return (
    <section className="tl" aria-label="Traffic over time">
      <header>
        <p>
          {b ? (
            <>
              <b>{clock(b.t, false)}</b> {formatNum(b.pkts)} packets, {formatBytes(b.bytes)}: TCP {b.tcp}, UDP {b.udp}, web {b.web}, DNS {b.dns}
            </>
          ) : (
            <span className="secondary">
              One bar is {bucketSec < 60 ? `${Number(bucketSec.toFixed(1))} s` : `${Math.round(bucketSec / 60)} min`}, the highest {unit === 'pkts' ? `${formatNum(max)} packets` : formatBytes(max)}
            </span>
          )}
        </p>
        <div className="tl-parts" role="group" aria-label="Highlight">
          {([['tcp', 'TCP'], ['udp', 'UDP'], ...SHARES] as const).map(([k, name]) => (
            <button key={k} type="button" aria-pressed={part === k} disabled={unit === 'bytes'} title={unit === 'bytes' ? 'Only for packets' : undefined} onClick={() => setPart(part === k ? '' : k)}>
              {name}
            </button>
          ))}
        </div>
        <div className="seg seg-small" role="group" aria-label="Unit">
          <button type="button" aria-pressed={unit === 'pkts'} onClick={() => setUnit('pkts')}>
            Packets
          </button>
          <button type="button" aria-pressed={unit === 'bytes'} onClick={() => setUnit('bytes')}>
            Bytes
          </button>
        </div>
      </header>
      <div ref={box} className="tl-plot" onMouseLeave={() => setOver(-1)}>
        <svg width={w} height={H + 18} role="img" aria-label={`${formatNum(buckets.reduce((n, y) => n + y.pkts, 0))} packets between ${clock(t0, false)} and ${clock(t0 + bucketSec * buckets.length, false)}`}>
          {shown && <rect className="tl-shown" x={px(shown[0])} width={Math.max(3, px(shown[1]) - px(shown[0]))} y={0} height={H} rx={5} />}
          {buckets.map((y, i) => {
            const all = h(y[unit]), some = part && unit === 'pkts' ? h(y[part]) : 0;
            return (
              <g key={i} data-on={over === i} onMouseEnter={() => setOver(i)} onClick={() => onJump(y.t)}>
                <rect className="tl-hit" x={i * step} width={step} y={0} height={H} />
                <rect className="tl-bar" data-dim={part !== '' && unit === 'pkts'} x={x(i)} width={bar} y={H - all} height={all} rx={Math.min(3, bar / 3)} />
                {some > 0 && <rect className="tl-bar" x={x(i)} width={bar} y={H - some} height={some} rx={Math.min(3, bar / 3)} />}
              </g>
            );
          })}
          {at > 0 && <path className="tl-at" d={`M${px(at)} 0V${H}`} />}
          <text x={0} y={H + 14}>{clock(t0, false)}</text>
          <text x={w} y={H + 14} textAnchor="end">{clock(t0 + bucketSec * buckets.length, false)}</text>
        </svg>
      </div>
    </section>
  );
}
