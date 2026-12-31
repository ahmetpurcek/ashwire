import { ArrowDown, ChevronRight, ListFilter, MoveDown, MoveUp } from 'lucide-react';
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent as Key, type PointerEvent as Pointer } from 'react';
import { atByte, dissect } from '../../lib/dissect';
import { ATTACKING } from '../../lib/device';
import { formatNum } from '../../lib/format';
import { useDevices } from '../../lib/live';
import { clock, streamParam } from '../../lib/packets';
import type { SiphonPacketDetail, SiphonPacketSummary } from '../../lib/types';
import { useLoad } from '../../lib/useLoad';
import { HexDump } from './HexDump';

const ROW = 25, COLUMNS = [['num', 'No.'], ['ts', 'Time'], ['src', 'Source'], ['dst', 'Destination'], ['protocol', 'Protocol'], ['length', 'Length'], ['info', 'Info']] as const;
type Column = (typeof COLUMNS)[number][0];
const HELPERS = new Set(['DNS', 'mDNS', 'LLMNR', 'ARP', 'DHCP', 'ICMP', 'ICMPv6', 'NTP', 'SSDP', 'NetBIOS']);
const ends = (p: SiphonPacketSummary) => [`${p.src_ip} ${p.src_port}`, `${p.dst_ip} ${p.dst_port}`].sort().join();
const byName = new Intl.Collator('en', { numeric: true }).compare;

/** What a colour in the list means. */
function tone(p: SiphonPacketSummary): 'bad' | 'edge' | 'help' | undefined {
  if (/RST/.test(p.flags) || /^(Destination Unreachable|Time Exceeded)/.test(p.info) || /^Response .* R=0$/.test(p.info)) return 'bad';
  if (p.protocol === 'TCP' && /SYN|FIN/.test(p.flags)) return 'edge';
  return HELPERS.has(p.protocol) ? 'help' : undefined;
}

const SPLIT = 'ashwire.wire', START = { list: 54, tree: 54 };
const readSplit = (): typeof START => {
  try {
    return { ...START, ...JSON.parse(localStorage.getItem(SPLIT) ?? '{}') };
  } catch {
    return START;
  }
};

/** The line between two panes: drag it, or move it with the arrow keys. A double click puts it back. */
function Divider({ across, value, label, onMove }: { across: boolean; value: number; label: string; onMove: (percent: number, done: boolean) => void }) {
  const set = (e: Pointer<HTMLDivElement>, done: boolean) => {
    const r = e.currentTarget.parentElement!.getBoundingClientRect();
    onMove(across ? ((e.clientY - r.top) / r.height) * 100 : ((e.clientX - r.left) / r.width) * 100, done);
  };
  return (
    <div
      className="wire-split"
      data-across={across}
      role="separator"
      tabIndex={0}
      aria-label={label}
      aria-orientation={across ? 'horizontal' : 'vertical'}
      aria-valuenow={Math.round(value)}
      aria-valuemin={20}
      aria-valuemax={80}
      onPointerDown={(e) => e.currentTarget.setPointerCapture(e.pointerId)}
      onPointerMove={(e) => e.currentTarget.hasPointerCapture(e.pointerId) && set(e, false)}
      onPointerUp={(e) => set(e, true)}
      onDoubleClick={() => onMove(across ? START.list : START.tree, true)}
      onKeyDown={(e) => {
        const d = { ArrowUp: -4, ArrowLeft: -4, ArrowDown: 4, ArrowRight: 4 }[e.key];
        if (!d) return;
        e.preventDefault();
        onMove(value + d, true);
      }}
    />
  );
}

/** Three panes as in Wireshark: every packet in one line, the fields of the chosen one, and its bytes. */
export function Wire({ packets, matched, total, held, fresh, chosen, time, name, older, jump, onHold, onFollow, onOlder, onChoose, onFilter, onStream, onConnection }: {
  packets: SiphonPacketSummary[];
  matched: number;
  total: number;
  held: boolean;
  fresh: number;
  chosen: number;
  time: 'clock' | 'rel' | 'delta';
  name: (ip: string) => string;
  older: boolean;
  jump: { t: number } | null;
  onHold: (held: boolean) => void;
  onFollow: () => void;
  onOlder: () => void;
  onChoose: (num: number) => void;
  onFilter: (filter: string) => void;
  onStream: (param: string) => void;
  onConnection: (a: string, b: string) => void;
}) {
  const devices = useDevices(), box = useRef<HTMLDivElement>(null), tree = useRef<HTMLDivElement>(null), self = useRef(false), first = useRef(0);
  const [view, setView] = useState({ top: 0, height: 400 }), [sort, setSort] = useState<{ by: Column; down: boolean } | null>(null), [split, setSplit] = useState(readSplit), [colours, setColours] = useState(() => localStorage.getItem('ashwire.wire.colours') !== 'off');

  const rows = useMemo(() => {
    if (!sort) return packets;
    const v = (p: SiphonPacketSummary): string | number => (sort.by === 'src' ? p.src_ip : sort.by === 'dst' ? p.dst_ip : p[sort.by]), s = sort.down ? -1 : 1;
    return [...packets].sort((a, b) => {
      const x = v(a), y = v(b);
      return s * (typeof x === 'number' ? x - (y as number) : byName(x, y as string)) || a.num - b.num;
    });
  }, [packets, sort]);
  const place = useMemo(() => new Map(rows.map((p, i) => [p.num, i])), [rows]), at = place.get(chosen) ?? -1;

  /* The conversation of the chosen packet, drawn as a line beside the numbers. */
  const talk = useMemo(() => {
    if (at < 0 || sort) return [];
    const key = ends(rows[at]);
    return rows.flatMap((p, i) => (ends(p) === key ? [i] : []));
  }, [rows, at, sort]);

  /* ---- the list ---- */
  useLayoutEffect(() => {
    const el = box.current!, see = () => {
      setView({ top: el.scrollTop, height: el.clientHeight });
      if (self.current) return void (self.current = false);   /* moved by the list, not by a person */
      onHold(el.scrollHeight - el.scrollTop - el.clientHeight >= ROW);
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
    const was = first.current, now = packets[0]?.num ?? 0;
    first.current = now;
    if (!held) {
      setSort(null);   /* the newest is at the bottom only in the order of arrival */
      move(box.current!.scrollHeight);
    } else if (was && now < was && !sort) move(box.current!.scrollTop + (place.get(was) ?? 0) * ROW);
  }, [packets, held]);   // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    if (!jump) return;
    setSort(null);
    const i = packets.findIndex((p) => p.ts >= jump.t);
    move(Math.max(0, (i < 0 ? packets.length : i) * ROW - 40));
  }, [jump]);   // eslint-disable-line react-hooks/exhaustive-deps
  useLayoutEffect(() => {
    const el = box.current!;
    if (!held || at < 0) return;
    if (at * ROW < el.scrollTop) move(at * ROW);
    else if ((at + 1) * ROW > el.scrollTop + el.clientHeight) move((at + 1) * ROW - el.clientHeight);
  }, [at, view.height]);   // eslint-disable-line react-hooks/exhaustive-deps

  const choose = useCallback((num: number) => {
    onHold(true);
    onChoose(num);
  }, [onHold, onChoose]);
  const step = useCallback((to: number) => {
    const p = rows[Math.max(0, Math.min(rows.length - 1, to))];
    if (p) choose(p.num);
  }, [rows, choose]);
  const from = at < 0 ? rows.length : at;

  /* From anywhere, as in Wireshark: F7 and F8, Ctrl with the arrows, Ctrl with . and , in the conversation. */
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (document.querySelector('[role="dialog"], [role="alertdialog"]')) return;
      const ctrl = (e.ctrlKey || e.metaKey) && !e.altKey, back = e.key === 'F7' || (ctrl && e.key === 'ArrowUp'), on = e.key === 'F8' || (ctrl && e.key === 'ArrowDown'), k = talk.indexOf(at);
      const next = back ? from - 1 : on ? (at < 0 ? rows.length - 1 : from + 1) : ctrl && k >= 0 && (e.key === '.' || e.key === ',') ? talk[k + (e.key === '.' ? 1 : -1)] : undefined;
      if (next === undefined) return;
      e.preventDefault();
      step(next);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [rows, at, from, talk, step]);

  function order(by: Column) {
    onHold(true);
    setSort((s) => (s?.by !== by ? { by, down: false } : s.down ? null : { by, down: true }));
  }

  /* ---- the chosen packet ---- */
  const load = useLoad<SiphonPacketDetail>(chosen ? `/api/siphon/packets/${chosen}` : ''), [p, setP] = useState<SiphonPacketDetail | null>(null);
  useEffect(() => {
    if (load.data) setP(load.data);   /* what was opened stays, also when the buffer moved on */
  }, [load.data]);
  useEffect(() => {
    if (!chosen) setP(null);
  }, [chosen]);
  const layers = useMemo(() => (p ? dissect(p) : []), [p]), [open, setOpen] = useState<Set<string>>(new Set()), [pin, setPin] = useState<[number, number] | null>(null), [over, setOver] = useState<[number, number] | null>(null);
  useEffect(() => {
    setOver(null);
    setPin((x) => (x && layers[x[0]] && (x[1] < 0 || layers[x[0]].fields[x[1]]) ? x : null));   /* the same field in the next packet */
  }, [layers]);
  const mark = over ?? pin, part = mark && layers[mark[0]], field = part && mark[1] >= 0 ? part.fields[mark[1]] : null;
  const lit = field ? (field.at === undefined ? null : { at: field.at, len: field.len ?? 1 }) : part && mark[0] > 0 ? { at: part.at, len: part.len } : null;
  const toggle = (id: string, want?: boolean) => setOpen((o) => {
    const n = new Set(o);
    if (want ?? !n.has(id)) n.add(id);
    else n.delete(id);
    return n;
  });

  function treeKey(e: Key<HTMLDivElement>) {
    const all = [...tree.current!.querySelectorAll<HTMLElement>('[data-node]')], i = all.indexOf(document.activeElement as HTMLElement);
    if (i < 0) return;
    const [l, f] = all[i].dataset.node!.split(' ').map(Number), id = layers[l].id;
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') all[i + (e.key === 'ArrowDown' ? 1 : -1)]?.focus();
    else if (e.key === 'ArrowRight' && f < 0) toggle(id, true);
    else if (e.key === 'ArrowLeft') {
      if (f < 0) toggle(id, false);
      else all.find((x) => x.dataset.node === `${l} -1`)?.focus();
    } else return;
    e.preventDefault();
  }

  const sized = (list: number, tree: number, done: boolean) => {
    const s = { list: Math.max(20, Math.min(80, list)), tree: Math.max(20, Math.min(80, tree)) };
    setSplit(s);
    if (done) localStorage.setItem(SPLIT, JSON.stringify(s));
  };
  const top = Math.max(0, Math.floor(view.top / ROW) - 14), end = Math.min(rows.length, Math.ceil((view.top + view.height) / ROW) + 14);
  const when = (x: SiphonPacketSummary, i: number) => (time === 'clock' ? clock(x.ts) : time === 'rel' ? (x.ts - (packets[0]?.ts ?? x.ts)).toFixed(6) : (i ? x.ts - rows[i - 1].ts : 0).toFixed(6));
  const who = (ip: string, port: string) => (
    <span role="cell" className="truncate" title={`${name(ip) ? `${name(ip)}, ` : ''}${ip}${port && `, port ${port}`}`}>
      {ip} <i>{name(ip) !== ip && name(ip)}</i>
    </span>
  );
  const attacker = (ip: string) => (devices.byIp.get(ip)?.attack_score ?? 0) >= ATTACKING;
  const stream = p?.src_port && p.dst_port && p.layers.some((l) => l.name.startsWith('Transmission'));

  return (
    <div className="wire" data-colours={colours} style={{ gridTemplateRows: `minmax(0, ${split.list}fr) auto minmax(0, ${100 - split.list}fr) auto` }}>
      <div className="wire-list" role="table" aria-label="Packets" aria-rowcount={rows.length}>
        <div className="wire-row wire-head" role="row">
          {COLUMNS.map(([k, t]) => (
            <button key={k} type="button" role="columnheader" aria-sort={sort?.by === k ? (sort.down ? 'descending' : 'ascending') : 'none'} title={sort?.by === k && sort.down ? 'Back to the order of arrival' : `Sort by ${t.toLowerCase()}`} onClick={() => order(k)}>
              {t}
              {sort?.by === k && (sort.down ? <MoveDown size={12} aria-hidden="true" /> : <MoveUp size={12} aria-hidden="true" />)}
            </button>
          ))}
        </div>
        {held && older && !sort && view.top < 150 && (
          <button type="button" className="btn btn-sm wire-older" onClick={onOlder}>
            Load earlier packets
          </button>
        )}
        <div
          ref={box}
          className="wire-body"
          tabIndex={0}
          role="rowgroup"
          aria-label="Up and down choose a packet"
          onKeyDown={(e) => {
            if (e.ctrlKey || e.metaKey) return;
            const page = Math.max(1, Math.floor(view.height / ROW) - 1), to = { ArrowDown: at < 0 ? rows.length - 1 : at + 1, ArrowUp: from - 1, PageDown: from + page, PageUp: from - page, Home: 0, End: rows.length - 1 }[e.key];
            if (to === undefined) return;
            e.preventDefault();
            step(to);
          }}
        >
          <div style={{ height: rows.length * ROW, position: 'relative' }}>
            {talk.length > 1 && <span className="wire-talk" aria-hidden="true" style={{ top: talk[0] * ROW + ROW / 2, height: (talk[talk.length - 1] - talk[0]) * ROW }} />}
            {rows.slice(top, end).map((x, k) => {
              const i = top + k;
              return (
                <div key={x.num} role="row" className="wire-row" data-chosen={i === at || undefined} data-tone={tone(x)} data-hot={attacker(x.src_ip) || undefined} data-odd={i % 2 || undefined} style={{ top: i * ROW, height: ROW }} onClick={() => choose(x.num)}>
                  <span role="cell">
                    {talk.length > 1 && talk.includes(i) && <u aria-hidden="true" />}
                    {x.num}
                  </span>
                  <time role="cell">{when(x, i)}</time>
                  {who(x.src_ip, x.src_port)}
                  {who(x.dst_ip, x.dst_port)}
                  <span role="cell">{x.protocol}</span>
                  <span role="cell">{x.length}</span>
                  <span role="cell" className="truncate" title={x.info}>
                    {x.info}
                    {x.domain && !x.info.includes(x.domain) && ` ${x.domain}`}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
        {held && (
          <button type="button" className="btn btn-sm btn-white wire-follow" onClick={onFollow}>
            <ArrowDown size={14} aria-hidden="true" />
            {fresh > 0 ? `${formatNum(fresh)} new packet${fresh === 1 ? '' : 's'}` : 'To the newest'}
          </button>
        )}
      </div>

      <Divider across value={split.list} label="Height of the packet list" onMove={(v, done) => sized(v, split.tree, done)} />

      <div className="wire-low" style={{ gridTemplateColumns: `minmax(0, ${split.tree}fr) auto minmax(0, ${100 - split.tree}fr)` }}>
        <div className="wire-tree" ref={tree} role="tree" aria-label="Fields of the packet" onKeyDown={treeKey} onPointerLeave={() => setOver(null)}>
          {load.error && p?.num !== chosen && <p className="dv-note" role="alert">{load.status === 404 ? 'This packet is no longer held. Newer ones took its place.' : load.error}</p>}
          {!p && !load.error && <p className="wire-hint">Choose a packet to see its fields and bytes. The arrow keys walk through the list, F7 and F8 also from anywhere else.</p>}
          {layers.map((l, i) => (
            <div key={i} role="none">
              <button type="button" role="treeitem" aria-expanded={open.has(l.id)} aria-selected={mark?.[0] === i && mark[1] < 0} data-node={`${i} -1`} tabIndex={i ? -1 : 0} onPointerEnter={() => setOver([i, -1])} onFocus={() => setPin([i, -1])} onClick={() => toggle(l.id)}>
                <ChevronRight size={14} aria-hidden="true" />
                <span className="truncate" title={l.title}>{l.title}</span>
              </button>
              {open.has(l.id) && l.fields.map((f, k) => (
                <div key={k} role="none" className="wire-field" data-sub={f.sub || undefined} data-on={(mark?.[0] === i && mark[1] === k) || undefined} onPointerEnter={() => setOver([i, k])}>
                  <button type="button" role="treeitem" aria-selected={mark?.[0] === i && mark[1] === k} data-node={`${i} ${k}`} tabIndex={-1} onFocus={() => setPin([i, k])} onClick={() => setPin([i, k])}>
                    {f.label}
                    {f.value && <>: <b>{f.value}</b></>}
                  </button>
                  {f.filter && (
                    <button type="button" className="wire-filter" tabIndex={-1} title={`Show only ${f.filter}`} aria-label={`Show only ${f.filter}`} onClick={() => onFilter(f.filter!)}>
                      <ListFilter size={13} aria-hidden="true" />
                    </button>
                  )}
                </div>
              ))}
            </div>
          ))}
        </div>
        <Divider across={false} value={split.tree} label="Width of the fields" onMove={(v, done) => sized(split.list, v, done)} />
        <div className="wire-bytes">
          {p && (
            <HexDump
              hex={p.raw_hex}
              from={lit?.at ?? -1}
              length={lit?.len ?? 0}
              onByte={(x) => {
                const hit = atByte(layers, x);
                if (!hit) return;
                toggle(layers[hit[0]].id, true);
                setOver(null);
                setPin(hit);
                requestAnimationFrame(() => tree.current?.querySelector(`[data-node="${hit[0]} ${hit[1]}"]`)?.scrollIntoView({ block: 'nearest' }));
              }}
            />
          )}
        </div>
      </div>

      <footer className="wire-foot">
        <span className="truncate">{field ? `${field.label}${lit ? `, ${lit.len} byte${lit.len === 1 ? '' : 's'} from ${lit.at}` : ''}` : lit && part ? `${part.id}, ${part.len} bytes from ${part.at}` : p ? `Packet ${p.num}` : 'No packet chosen'}</span>
        {p && (
          <span className="tools-row">
            {stream && (
              <button type="button" className="btn btn-sm" onClick={() => onStream(streamParam({ ip_a: p.src_ip, port_a: p.src_port, ip_b: p.dst_ip, port_b: p.dst_port }))}>
                Follow the stream
              </button>
            )}
            <button type="button" className="btn btn-sm" onClick={() => onConnection(p.src_ip, p.dst_ip)}>
              Only these two
            </button>
          </span>
        )}
        <span className="wire-count">
          {formatNum(total)} packets, {formatNum(matched)} shown{total > 0 && ` (${((matched / total) * 100).toFixed(1)}%)`}
        </span>
        {colours && (
          <span className="wire-legend" aria-label="What the colours mean">
            <i data-tone="bad" />refused or no answer
            <i data-tone="edge" />opens or ends
            <i data-tone="help" />name and address service
            <i data-hot />from an attacker
          </span>
        )}
        <button
          type="button"
          className="fchip"
          aria-pressed={colours}
          onClick={() => {
            localStorage.setItem('ashwire.wire.colours', colours ? 'off' : 'on');
            setColours(!colours);
          }}
        >
          Colours
        </button>
      </footer>
    </div>
  );
}
