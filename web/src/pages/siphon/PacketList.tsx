import { ArrowDown } from 'lucide-react';
import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { clock } from '../../lib/packets';
import type { SiphonPacketSummary } from '../../lib/types';

const ROW = 30;
const TIMES = [['clock', 'Time'], ['rel', 'Since start'], ['delta', 'Gap']] as const;

/**
 * The packets, the newest at the bottom. While the end is in view the list follows the
 * traffic. Scrolling up holds it, so that nothing runs away under the mouse.
 */
export function PacketList({
  packets,
  held,
  fresh,
  chosen,
  name,
  older,
  jump,
  onHold,
  onOlder,
  onChoose,
}: {
  packets: SiphonPacketSummary[];
  held: boolean;
  /** packets that came since the list is held */
  fresh: number;
  chosen: number;
  name: (ip: string) => string;
  /** earlier packets than the first one exist */
  older: boolean;
  /** scroll to the first packet at or after this time */
  jump: { t: number } | null;
  onHold: (held: boolean) => void;
  onOlder: () => void;
  onChoose: (num: number) => void;
}) {
  const box = useRef<HTMLDivElement>(null);
  const [view, setView] = useState({ top: 0, height: 700 });
  const [time, setTime] = useState(0);
  const first = useRef(0), self = useRef(false);

  useLayoutEffect(() => {
    const el = box.current!;
    const see = () => {
      setView({ top: el.scrollTop, height: el.clientHeight });
      if (self.current) return void (self.current = false);   /* it was the list that moved, not a person */
      const end = el.scrollHeight - el.scrollTop - el.clientHeight < ROW;
      onHold(!end);
    };
    const ro = new ResizeObserver(() => setView({ top: el.scrollTop, height: el.clientHeight }));
    ro.observe(el);
    el.addEventListener('scroll', see, { passive: true });
    return () => {
      ro.disconnect();
      el.removeEventListener('scroll', see);
    };
  }, [onHold]);

  const move = (top: number) => {
    const el = box.current!, before = el.scrollTop;
    self.current = true;
    el.scrollTop = top;
    if (el.scrollTop === before) self.current = false;
  };
  useLayoutEffect(() => {
    const el = box.current!, was = first.current, now = packets[0]?.num ?? 0;
    first.current = now;
    if (!held) move(el.scrollHeight);
    else if (was && now < was) move(el.scrollTop + packets.findIndex((p) => p.num === was) * ROW);   /* older ones came in above */
  }, [packets, held]);
  useEffect(() => {
    if (!jump) return;
    const i = packets.findIndex((p) => p.ts >= jump.t);
    move(Math.max(0, (i < 0 ? packets.length : i) * ROW - 40));
  }, [jump]);   // eslint-disable-line react-hooks/exhaustive-deps

  const step = (d: number) => {
    const i = packets.findIndex((p) => p.num === chosen), to = Math.max(0, Math.min(packets.length - 1, i < 0 ? packets.length - 1 : i + d)), el = box.current!;
    if (!packets[to]) return;
    onHold(true);
    onChoose(packets[to].num);
    if (to * ROW < el.scrollTop) el.scrollTop = to * ROW;
    else if ((to + 1) * ROW > el.scrollTop + el.clientHeight) el.scrollTop = (to + 1) * ROW - el.clientHeight;
  };
  const from = Math.max(0, Math.floor(view.top / ROW) - 12), to = Math.min(packets.length, Math.ceil((view.top + view.height) / ROW) + 12);
  const when = (p: SiphonPacketSummary, i: number) =>
    TIMES[time][0] === 'clock' ? clock(p.ts) : TIMES[time][0] === 'rel' ? `${(p.ts - packets[0].ts).toFixed(3)} s` : `+${(p.ts - (packets[i - 1]?.ts ?? p.ts)).toFixed(3)} s`;

  return (
    <div className="pk" role="table" aria-label="Packets" aria-rowcount={packets.length}>
      <div className="pk-row pk-head" role="row">
        <span role="columnheader">Number</span>
        <button type="button" role="columnheader" onClick={() => setTime((time + 1) % 3)} title="Change how the time is shown">
          {TIMES[time][1]}
        </button>
        <span role="columnheader">From</span>
        <span role="columnheader">To</span>
        <span role="columnheader">Protocol</span>
        <span role="columnheader">Bytes</span>
        <span role="columnheader">What it says</span>
      </div>
      <div
        ref={box}
        className="pk-body"
        tabIndex={0}
        role="rowgroup"
        aria-label="Up and down choose a packet"
        onKeyDown={(e) => {
          const d = { ArrowDown: 1, ArrowUp: -1, PageDown: 20, PageUp: -20 }[e.key];
          if (!d) return;
          e.preventDefault();
          step(d);
        }}
      >
        {held && older && view.top < 200 && (
          <button type="button" className="btn btn-sm pk-older" onClick={onOlder}>
            Load earlier packets
          </button>
        )}
        <div style={{ height: packets.length * ROW, position: 'relative' }}>
          {packets.slice(from, to).map((p, k) => (
            <div key={p.num} role="row" className="pk-row" data-chosen={chosen === p.num} style={{ top: (from + k) * ROW, height: ROW }} onClick={() => onChoose(p.num)}>
              <span role="cell">{p.num}</span>
              <time role="cell">{when(p, from + k)}</time>
              <span role="cell" className="truncate" title={p.src_ip}>
                {name(p.src_ip)}
                {p.src_port && <i>:{p.src_port}</i>}
              </span>
              <span role="cell" className="truncate" title={p.dst_ip}>
                {name(p.dst_ip)}
                {p.dst_port && <i>:{p.dst_port}</i>}
              </span>
              <b role="cell">{p.protocol}</b>
              <span role="cell">{p.length}</span>
              <span role="cell" className="truncate" title={p.info}>
                {p.info}
                {p.domain && !p.info.includes(p.domain) && ` ${p.domain}`}
              </span>
            </div>
          ))}
        </div>
      </div>
      {held && (
        <button type="button" className="btn btn-white pk-follow" onClick={() => onHold(false)}>
          <ArrowDown size={15} aria-hidden="true" />
          {fresh > 0 ? `${fresh} new, follow again` : 'Follow the traffic'}
        </button>
      )}
    </div>
  );
}
