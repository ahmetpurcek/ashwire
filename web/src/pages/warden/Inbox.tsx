import { ChevronDown, ChevronRight } from 'lucide-react';
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { minutesLeft } from '../../components/NeedsNow';
import { Severity } from '../../components/Severity';
import { nameOf, pictureOf } from '../../lib/device';
import { STATUS, isClosed, levelOf, type Incident } from '../../lib/incidents';
import { useAegisEvents, useDevices, useInterventions } from '../../lib/live';
import type { WardenAlert } from '../../lib/types';

type Row = { h: number; key: string } & ({ what: 'incident'; item: Incident } | { what: 'alert'; item: Incident; alert: WardenAlert } | { what: 'more'; item: Incident; left: number } | { what: 'title'; text: string });

const FIRST = 4;   /* alerts shown under an open incident before "more" */

export function stateOf(i: Incident, cut: string, asks: boolean): string {
  if (cut) return cut;
  if (asks) return 'Waits for you';
  if (i.alerts.every(isClosed)) return i.alerts.every((a) => a.status === 3) ? 'False alarm' : 'Resolved';
  return STATUS[Math.min(...i.alerts.filter((a) => !isClosed(a)).map((a) => a.status))];
}

/** The work list. Only the rows on the screen exist, so thousands of alerts scroll like ten. */
export function Inbox({
  items,
  chosen,
  opened,
  onOpened,
  onChoose,
}: {
  items: Incident[];
  chosen: string;
  /** incidents whose alerts are unfolded */
  opened: Set<string>;
  onOpened: (s: Set<string>) => void;
  onChoose: (i: Incident, a?: WardenAlert) => void;
}) {
  const devices = useDevices(), running = useInterventions(), events = useAegisEvents();
  const [all, setAll] = useState<Set<string>>(new Set());
  const box = useRef<HTMLDivElement>(null);
  const [view, setView] = useState({ top: 0, height: 800 });
  const name = (ip: string) => {
    const d = devices.byIp.get(ip);
    return d ? nameOf(d) : ip;
  };

  const { rows, tops, height } = useMemo(() => {
    const rows: Row[] = [], quiet = items.filter((i) => i.kind === 'cause');
    for (const i of items) {
      if (i === quiet[0]) rows.push({ what: 'title', h: 40, key: 'title', text: `${quiet.reduce((n, x) => n + x.alerts.length, 0)} quieter alerts, grouped by cause` });
      rows.push({ what: 'incident', item: i, h: 60, key: i.key });
      if (!opened.has(i.key)) continue;
      const show = all.has(i.key) ? i.alerts : i.alerts.slice(0, FIRST);
      for (const a of show) rows.push({ what: 'alert', item: i, alert: a, h: 36, key: `${i.key}-${a.seq}-${a.index}` });
      if (show.length < i.alerts.length) rows.push({ what: 'more', item: i, left: i.alerts.length - show.length, h: 36, key: `${i.key}-more` });
    }
    let y = 0;
    const tops = rows.map((r) => (y += r.h) - r.h);
    return { rows, tops, height: y };
  }, [items, opened, all]);

  useLayoutEffect(() => {
    const el = box.current!, see = () => setView({ top: el.scrollTop, height: el.clientHeight }), ro = new ResizeObserver(see);
    ro.observe(el);
    el.addEventListener('scroll', see, { passive: true });
    return () => {
      ro.disconnect();
      el.removeEventListener('scroll', see);
    };
  }, []);

  /* what the keyboard chose must be on the screen */
  useEffect(() => {
    const i = rows.findIndex((r) => r.key === chosen), el = box.current!;
    if (i < 0) return;
    if (tops[i] < el.scrollTop) el.scrollTop = tops[i] - 8;
    else if (tops[i] + rows[i].h > el.scrollTop + el.clientHeight) el.scrollTop = tops[i] + rows[i].h - el.clientHeight + 8;
  }, [chosen]);   // eslint-disable-line react-hooks/exhaustive-deps

  const fold = (key: string) => {
    const next = new Set(opened);
    if (!next.delete(key)) next.add(key);
    onOpened(next);
  };

  return (
    <div className="inbox" ref={box} role="list" aria-label="Incidents">
      <div style={{ height, position: 'relative' }}>
        {rows.map((r, k) => {
          if (tops[k] + r.h < view.top - 300 || tops[k] > view.top + view.height + 300) return null;
          const at = { top: tops[k], height: r.h };
          if (r.what === 'title')
            return (
              <p key={r.key} className="inbox-title" style={at}>
                {r.text}
              </p>
            );
          const i = r.item;
          if (r.what === 'more')
            return (
              <button key={r.key} type="button" className="inbox-more" style={at} onClick={() => setAll(new Set(all).add(i.key))}>
                {r.left} more alert{r.left === 1 ? '' : 's'}
              </button>
            );
          if (r.what === 'alert')
            return (
              <button key={r.key} type="button" className="inbox-row inbox-alert" role="listitem" data-chosen={chosen === r.key} style={at} onClick={() => onChoose(i, r.alert)}>
                <span />
                <Severity level={levelOf(r.alert)} word={false} />
                <span className="truncate">{r.alert.sig_name}</span>
                <span className="truncate">{i.kind === 'device' ? `to ${name(r.alert.dst_ip)}` : name(r.alert.src_ip)}</span>
                <span className="inbox-state">{STATUS[r.alert.status]}</span>
                <time>{r.alert.timestamp}</time>
              </button>
            );
          const d = i.kind === 'device' ? devices.byIp.get(i.id) : undefined, cut = i.kind === 'device' ? running.find((x) => x.ip === i.id && x.cut) : undefined;
          const state = stateOf(i, cut ? (cut.until ? `Cut off, ${minutesLeft(cut.until).replace('about a', '1').replace(' left', '').replace(/minutes?/, 'min')}` : 'Cut off') : '', i.kind === 'device' && events.some((e) => e.status === 0 && e.target_ip === i.id));
          return (
            <div key={r.key} className="inbox-row" role="listitem" data-chosen={chosen === r.key} data-closed={i.alerts.every(isClosed)} style={at} onClick={(e) => !(e.target as HTMLElement).closest('button') && onChoose(i)}>
              {i.alerts.length > 1 ? (
                <button type="button" className="inbox-fold" aria-expanded={opened.has(i.key)} aria-label={`${opened.has(i.key) ? 'Hide' : 'Show'} the ${i.alerts.length} alerts`} onClick={() => fold(i.key)}>
                  {opened.has(i.key) ? <ChevronDown size={16} aria-hidden="true" /> : <ChevronRight size={16} aria-hidden="true" />}
                </button>
              ) : (
                <span />
              )}
              <Severity level={i.level} word={false} />
              {i.kind === 'device' ? d ? <img className="dev-pic" src={pictureOf(d)} alt="" width={42} height={42} /> : <span className="dev-pic inbox-net" aria-hidden="true">www</span> : null}
              <span className="inbox-what" data-wide={i.kind === 'cause'}>
                <button type="button" className="dt-name" onClick={() => onChoose(i)}>
                  {i.title}
                </button>
                <small>
                  {i.kind === 'device' && <span className="inbox-who">{name(i.id)}: </span>}
                  {i.sub}
                </small>
              </span>
              <span className="truncate">{i.kind === 'device' ? name(i.id) : i.others.length === 1 ? name(i.others[0]) : `${i.others.length} devices, ${i.alerts.length} alerts`}</span>
              <span className="inbox-state" data-ask={state === 'Waits for you'}>
                {state}
              </span>
              <time>{i.alerts.reduce((a, b) => (b.seq > a.seq ? b : a)).timestamp}</time>
            </div>
          );
        })}
      </div>
    </div>
  );
}
