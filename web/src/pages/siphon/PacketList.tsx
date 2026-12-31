import { ArrowDown, ArrowRight, Database, DoorOpen, Lock, LockOpen, Network, Reply, Search, Unplug, type LucideIcon } from 'lucide-react';
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { nameOf, pictureOf } from '../../lib/device';
import { formatBytes } from '../../lib/format';
import { useDevices } from '../../lib/live';
import { rowsOf, type Deed } from '../../lib/plain';
import { clock } from '../../lib/packets';
import type { SiphonPacketSummary } from '../../lib/types';

export const DEED: Record<Deed, LucideIcon> = { ask: Search, answer: Reply, open: DoorOpen, end: Unplug, locked: Lock, clear: LockOpen, data: Database, net: Network };

/**
 * The packets, the newest at the bottom. While the end is in view the list follows the
 * traffic. Scrolling up holds it, so that nothing runs away under the mouse.
 */
export function PacketList({
  packets,
  easy,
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
  /** as sentences, with what repeats in one row */
  easy: boolean;
  held: boolean;
  /** packets that came since the list is held */
  fresh: number;
  chosen: number;
  time: 'clock' | 'rel' | 'delta';
  /** what an address is called, '' for unknown ones */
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
  const box = useRef<HTMLDivElement>(null), devices = useDevices(), ROW = easy ? 46 : 32;
  const say = (ip: string) => name(ip) || ip, rows = useMemo(() => rowsOf(packets, easy, say), [packets, easy, name]);   // eslint-disable-line react-hooks/exhaustive-deps
  const find = (num: number) => rows.findIndex((r) => r.p.num === num || (r.all.length > 1 && r.all.some((p) => p.num === num)));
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
  }, [onHold, ROW]);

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
    else if (was && now < was) move(el.scrollTop + find(was) * ROW);   /* older ones came in above */
  }, [rows, held]);
  useEffect(() => {
    if (!jump) return;
    const i = rows.findIndex((r) => r.p.ts >= jump.t);
    move(Math.max(0, (i < 0 ? rows.length : i) * ROW - 40));
  }, [jump]);   // eslint-disable-line react-hooks/exhaustive-deps

  /* The packet opens below and the list gets shorter: the chosen row must not be behind it. */
  useLayoutEffect(() => {
    const el = box.current!, i = find(chosen);
    if (!held || i < 0) return;
    if (i * ROW < el.scrollTop) move(i * ROW);
    else if ((i + 1) * ROW > el.scrollTop + el.clientHeight) move((i + 1) * ROW - el.clientHeight);
  }, [chosen, view.height, easy]);   // eslint-disable-line react-hooks/exhaustive-deps
  /* Who opens a packet reads it: the list waits, the capture goes on. */
  const choose = (num: number) => {
    onHold(true);
    onChoose(num);
  };
  const step = (d: number) => {
    const i = find(chosen), to = Math.max(0, Math.min(rows.length - 1, i < 0 ? rows.length - 1 : i + d));
    if (rows[to]) choose(rows[to].p.num);
  };
  const from = Math.max(0, Math.floor(view.top / ROW) - 12), to = Math.min(rows.length, Math.ceil((view.top + view.height) / ROW) + 12), at = find(chosen);
  const when = (p: SiphonPacketSummary, i: number) =>
    time === 'clock' ? clock(p.ts, !easy) : time === 'rel' ? `${(p.ts - rows[0].p.ts).toFixed(3)} s` : `+${(p.ts - (rows[i - 1]?.p.ts ?? p.ts)).toFixed(3)} s`;

  const end = (ip: string, p: string) => {
    const d = devices.byIp.get(ip), n = d ? nameOf(d) : name(ip) || ip;
    return (
      <span role="cell" className="pk-end" title={`${n}, ${ip}${p && `, port ${p}`}`}>
        {d ? <img className="dev-pic" src={pictureOf(d)} alt="" width={30} height={30} loading="lazy" /> : <span className="dev-pic inbox-net" aria-hidden="true">www</span>}
        <span>
          <b className="truncate">{n}</b>
          {n !== ip && <small>{ip}</small>}
        </span>
      </span>
    );
  };

  return (
    <div className="pk" role="table" aria-label="Packets" aria-rowcount={rows.length} data-easy={easy}>
      <div className="pk-row pk-head" role="row">
        {(easy ? ['Time', 'From', '', 'To', 'What it does', 'Size'] : ['No.', 'Time', 'Source', 'Destination', 'Protocol', 'Length', 'Info']).map((t, i) => (
          <span key={i} role="columnheader">
            {t}
          </span>
        ))}
      </div>
      {held && older && view.top < 200 && (
        <button type="button" className="btn btn-sm pk-older" onClick={onOlder}>
          Load earlier packets
        </button>
      )}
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
        <div style={{ height: rows.length * ROW, position: 'relative' }}>
          {rows.slice(from, to).map(({ p, all, size, said }, k) => {
            const Icon = said && DEED[said.deed], place = { top: (from + k) * ROW, height: ROW };
            return said && Icon ? (
              <div key={p.num} role="row" className="pk-row" data-chosen={at === from + k} data-deed={said.deed} style={place} onClick={() => choose(p.num)}>
                <time role="cell">{when(p, from + k)}</time>
                {end(p.src_ip, p.src_port)}
                <ArrowRight size={14} aria-hidden="true" />
                {end(p.dst_ip, p.dst_port)}
                <span role="cell" className="pk-say" title={p.info}>
                  <Icon size={16} aria-hidden="true" />
                  <span>{said.text}</span>
                  {all.length > 1 && <small>{all.length} packets</small>}
                </span>
                <span role="cell">
                  {formatBytes(size)}
                  <small>{p.protocol}</small>
                </span>
              </div>
            ) : (
              <div key={p.num} role="row" className="pk-row" data-chosen={chosen === p.num} style={place} onClick={() => choose(p.num)}>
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
            );
          })}
        </div>
      </div>
      {held && (
        <button type="button" className="btn btn-white pk-follow" onClick={onFollow}>
          <ArrowDown size={15} aria-hidden="true" />
          {fresh > 0 ? `${fresh} new packet${fresh === 1 ? '' : 's'}` : 'To the newest'}
        </button>
      )}
    </div>
  );
}
