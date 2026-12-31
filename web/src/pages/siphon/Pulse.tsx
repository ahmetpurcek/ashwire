import { Network } from 'lucide-react';
import { useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { ATTACKING, SUSPICIOUS, nameOf, pictureOf, trafficOf } from '../../lib/device';
import { formatBytes, formatNum, formatRate } from '../../lib/format';
import { useDevices } from '../../lib/live';
import { clock, type Bucket, type Conversation } from '../../lib/packets';
import { useLoad } from '../../lib/useLoad';
import { Strip } from './Strip';

/** The whole capture as one line over time. A click shows the packets of that moment. */
export function Pulse({ paused, onJump, onGraph, children }: { paused: boolean; onJump: (t: number) => void; onGraph: () => void; children?: ReactNode }) {
  const r = useLoad<{ bucket_sec: number; buckets: Bucket[] }>('/api/siphon/iograph', { every: paused ? 0 : 4 }), b = r.data?.buckets ?? [];
  const box = useRef<HTMLDivElement>(null), [w, setW] = useState(800), [at, setAt] = useState(-1), h = 34;
  useLayoutEffect(() => {
    const ro = new ResizeObserver(([e]) => setW(e.contentRect.width));
    ro.observe(box.current!);
    return () => ro.disconnect();
  }, []);
  const max = Math.max(1, ...b.map((x) => x.pkts)), one = w / Math.max(1, b.length), x = b[at];
  return (
    <div className="pulse">
      <button type="button" className="pulse-text" onClick={onGraph} title="Open the graph">
        {b.length > 1 ? `${clock(b[0].t, false)} to ${clock(b[b.length - 1].t, false)}` : 'No traffic yet'}
      </button>
      <div ref={box} className="pulse-bars">
        {b.length > 1 && (
          <svg width={w} height={h} role="img" aria-label="Packets over time" onMouseMove={(e) => setAt(Math.max(0, Math.min(b.length - 1, Math.floor((e.clientX - e.currentTarget.getBoundingClientRect().left) / one))))} onMouseLeave={() => setAt(-1)} onClick={() => x && onJump(x.t)}>
            {b.map((k, i) => {
              const y = (k.pkts / max) * (h - 4);
              return <rect key={k.t} data-on={i === at} x={i * one} y={h - y} width={Math.max(1, one - 1.5)} height={y} rx={Math.min(2, one / 3)} />;
            })}
          </svg>
        )}
        {/* Above the bars, not beside them: a text that grows would push the bars away from the pointer. */}
        {x && (
          <span className="pulse-tip" style={{ left: `clamp(92px, ${(at + 0.5) * one}px, calc(100% - 92px))` }}>
            <b>{clock(x.t, false)}</b> {formatNum(x.pkts)} packets, {formatBytes(x.bytes)}
          </span>
        )}
      </div>
      {children}
    </div>
  );
}

/** What there is to read before a packet is chosen: the connections that carry the most. */
export function Busiest({ list, target, site, onPick, onAll }: { list: Conversation[]; target: string; site: (ip: string) => string | undefined; onPick: (a: string, b: string) => void; onAll: () => void }) {
  const devices = useDevices(), mine = list.filter((c) => !target || c.ip_a === target || c.ip_b === target).slice(0, 40), max = Math.max(1, ...mine.map((c) => c.total_bytes));
  const name = (ip: string) => {
    const d = devices.byIp.get(ip);
    return d ? nameOf(d) : site(ip) ?? ip;
  };
  return (
    <>
      <header className="bench-head">
        <h3>Busiest connections</h3>
        <p className="secondary">choose one, or a packet in the list</p>
        <button type="button" className="btn btn-sm" onClick={onAll}>
          All
        </button>
      </header>
      <div className="busiest">
        {mine.map((c) => {
          const turned = !devices.byIp.has(c.ip_a) && devices.byIp.has(c.ip_b), a = turned ? c.ip_b : c.ip_a, b = turned ? c.ip_a : c.ip_b, d = devices.byIp.get(a);
          return (
            <button key={`${c.ip_a} ${c.ip_b} ${c.proto}`} type="button" onClick={() => onPick(c.ip_a, c.ip_b)}>
              {d ? <img className="dev-pic" src={pictureOf(d)} alt="" width={34} height={34} loading="lazy" /> : <span className="dev-pic inbox-net" aria-hidden="true">www</span>}
              <span>
                <b className="truncate">
                  {name(a)} <i>to</i> {name(b)}
                </b>
                <span className="busy-bar">
                  <i style={{ width: `${Math.max(3, Math.sqrt(c.total_bytes / max) * 100)}%` }} />
                </span>
              </span>
              <small>
                {c.top_app || c.proto}
                <br />
                {formatBytes(c.total_bytes)}
              </small>
            </button>
          );
        })}
        {!mine.length && <p className="dv-note bench-none">Nobody talks yet.</p>}
      </div>
    </>
  );
}

/** All devices, and those that say the most, as buttons. Every single one is in the list on the left. */
export function Talkers({ target, talks, onChoose, all }: { target: string; talks: Conversation[] | null; onChoose: (ip: string) => void; all: ReactNode }) {
  const devices = useDevices(), was = useRef<string[]>([]);
  const list = useMemo(() => {
    const of = new Map<string, number>();
    if (talks) for (const c of talks) for (const [ip, n] of [[c.ip_a, c.bytes_ab], [c.ip_b, c.bytes_ba]] as const) of.set(ip, (of.get(ip) ?? 0) + n);
    const load = (ip: string) => (talks ? of.get(ip) ?? 0 : trafficOf(devices.byIp.get(ip)!)), score = (ip: string) => ((devices.byIp.get(ip)!.attack_score ?? 0) >= SUSPICIOUS && !talks ? 1e9 : 0) + load(ip);
    const best = devices.list.map((d) => d.ip).filter((ip) => load(ip) > 0 || ip === target).sort((a, b) => Number(b === target) - Number(a === target) || score(b) - score(a)).slice(0, 14);
    /* who stays keeps its place, so that a button does not run away from the pointer */
    was.current = [...was.current.filter((ip) => best.includes(ip)), ...best.filter((ip) => !was.current.includes(ip))];
    return was.current.map((ip) => ({ d: devices.byIp.get(ip)!, load: load(ip) }));
  }, [devices, talks, target]);
  const max = Math.max(1, ...list.map((x) => x.load));
  return (
    <div className="talkers" role="group" aria-label="Whose traffic">
      {all}
      <Strip first={target}>
        <button type="button" className="strip-everybody" aria-pressed={!target} onClick={() => target && onChoose(target)} title="The packets of all devices">
          <Network size={22} strokeWidth={1.6} aria-hidden="true" />
          <span>
            <b className="truncate">All devices</b>
            <small>{formatNum(devices.list.length)} in total</small>
          </span>
        </button>
        {list.map(({ d, load }) => (
          <button key={d.ip} type="button" aria-pressed={d.ip === target} data-hot={(d.attack_score ?? 0) >= ATTACKING || undefined} onClick={() => onChoose(d.ip)} title={`${nameOf(d)}, ${d.ip}`}>
            <img className="dev-pic" src={pictureOf(d)} alt="" width={32} height={32} loading="lazy" />
            <span>
              <b className="truncate">{nameOf(d)}</b>
              <small>{talks ? formatBytes(load) : load ? `${formatRate(load)}/s` : 'quiet'}</small>
              <i style={{ width: `${Math.max(4, Math.sqrt(load / max) * 100)}%` }} />
            </span>
          </button>
        ))}
      </Strip>
    </div>
  );
}
