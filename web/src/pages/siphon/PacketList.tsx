import { ArrowDown } from 'lucide-react';
import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { clock } from '../../lib/packets';
import type { SiphonPacketSummary } from '../../lib/types';

const ROW = 30;

/**
 * The packets, the newest at the bottom. While the end is in view the list follows the
 * traffic. Scrolling up holds it, so that nothing runs away under the mouse.
 */
export function PacketList({
  packets,
  held,
  fresh,
  chosen,
  time,
  name,
  older,
  jump,
  onHold,
  onFollow,
  onOlder,
  onChoose,
}: {
  packets: SiphonPacketSummary[];
  held: boolean;
  /** packets that came since the list is held */
  fresh: number;
  chosen: number;
  time: 'clock' | 'rel' | 'delta';
  /** what a device is called, '' for unknown addresses */
  name: (ip: string) => string;
  /** earlier packets than the first one exist */
  older: boolean;
  /** scroll to the first packet at or after this time */
  jump: { t: number } | null;
  /** scrolled away from the newest, or back to it */
  onHold: (held: boolean) => void;
  onFollow: () => void;
  onOlder: () => void;
  onChoose: (num: number) => void;
}) {
  const box = useRef<HTMLDivElement>(null);
  const [view, setView] = useState({ top: 0, height: 700 });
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

  /* The packet opens below and the list gets shorter: the chosen row must not be behind it. */
  useLayoutEffect(() => {
    const el = box.current!, i = packets.findIndex((p) => p.num === chosen);
    if (!held || i < 0) return;
    if (i * ROW < el.scrollTop) move(i * ROW);
    else if ((i + 1) * ROW > el.scrollTop + el.clientHeight) move((i + 1) * ROW - el.clientHeight);
  }, [chosen, view.height]);   // eslint-disable-line react-hooks/exhaustive-deps
  /* Who opens a packet reads it: the list waits, the capture goes on. */
  const choose = (num: number) => {
    onHold(true);
    onChoose(num);
  };
  const step = (d: number) => {
    const i = packets.findIndex((p) => p.num === chosen), to = Math.max(0, Math.min(packets.length - 1, i < 0 ? packets.length - 1 : i + d));
    if (packets[to]) choose(packets[to].num);
  };
  const from = Math.max(0, Math.floor(view.top / ROW) - 12), to = Math.min(packets.length, Math.ceil((view.top + view.height) / ROW) + 12);
  const when = (p: SiphonPacketSummary, i: number) =>
    time === 'clock' ? clock(p.ts) : time === 'rel' ? `${(p.ts - packets[0].ts).toFixed(3)} s` : `+${(p.ts - (packets[i - 1]?.ts ?? p.ts)).toFixed(3)} s`;

  return (
    <div className="pk" role="table" aria-label="Packets" aria-rowcount={packets.length}>
      <div className="pk-row pk-head" role="row">
        <span role="columnheader">No.</span>
        <span role="columnheader">Time</span>
        <span role="columnheader">Source</span>
        <span role="columnheader">Destination</span>
        <span role="columnheader">Protocol</span>
        <span role="columnheader">Length</span>
        <span role="columnheader">Info</span>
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
            <div key={p.num} role="row" className="pk-row" data-chosen={chosen === p.num} style={{ top: (from + k) * ROW, height: ROW }} onClick={() => choose(p.num)}>
              <span role="cell">{p.num}</span>
              <time role="cell">{when(p, from + k)}</time>
              <span role="cell" className="truncate" title={`${p.src_ip}${p.src_port && `, port ${p.src_port}`}`}>
                {p.src_ip} <i>{name(p.src_ip)}</i>
              </span>
              <span role="cell" className="truncate" title={`${p.dst_ip}${p.dst_port && `, port ${p.dst_port}`}`}>
                {p.dst_ip} <i>{name(p.dst_ip)}</i>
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
        <button type="button" className="btn btn-white pk-follow" onClick={onFollow}>
          <ArrowDown size={15} aria-hidden="true" />
          {fresh > 0 ? `${fresh} new packets` : 'To the newest'}
        </button>
      )}
    </div>
  );
}
