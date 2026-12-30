import { Eye, EyeOff, Unlink } from 'lucide-react';
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { ATTACKING, KIND_NAME, isFixed, kindOf, measured, nameOf, pictureOf, trafficOf } from '../lib/device';
import { formatRate } from '../lib/format';
import type { DeviceItem } from '../lib/types';
import { ActionMenu, type MenuAction } from './ActionMenu';
import { Severity } from './Severity';

const ROW = 54, SPARE = 6;

export type SortKey = 'urgency' | 'name' | 'address' | 'risk' | 'traffic';

/** What it did (light) and what is open on it (dark), of 100. */
export function RiskBar({ d }: { d: DeviceItem }) {
  return (
    <span className="risk-bar" aria-hidden="true">
      <i style={{ width: `${d.risk_warden ?? d.risk}%` }} />
      <i style={{ width: `${d.risk_sonar ?? 0}%` }} />
    </span>
  );
}

export const riskLevel = (risk: number) => (risk >= 80 ? 'critical' : risk >= 60 ? 'high' : risk >= 35 ? 'medium' : '');

/**
 * The devices, however many. Only the rows on the screen exist, so a network of
 * thousands scrolls like one of ten. Arrow keys move between the rows.
 */
export function DeviceTable({
  items,
  sort,
  onSort,
  selected,
  onSelected,
  current,
  isAdmin,
  placeName,
  place,
  onOpen,
  onWatch,
  menu,
}: {
  items: DeviceItem[];
  sort: SortKey;
  onSort: (s: SortKey) => void;
  selected: Set<string>;
  onSelected: (s: Set<string>) => void;
  current: string;
  isAdmin: boolean;
  placeName: string;
  place: (d: DeviceItem) => string;
  onOpen: (d: DeviceItem) => void;
  onWatch: (d: DeviceItem) => void;
  menu: (d: DeviceItem) => MenuAction[];
}) {
  const box = useRef<HTMLDivElement>(null);
  const [view, setView] = useState({ top: 0, height: 800 });
  const [focus, setFocus] = useState(-1);
  const last = useRef(-1), wanted = useRef(-1);

  useLayoutEffect(() => {
    const el = box.current!;
    const see = () => setView((v) => (v.top === el.scrollTop && v.height === el.clientHeight ? v : { top: el.scrollTop, height: el.clientHeight }));
    const ro = new ResizeObserver(see);
    ro.observe(el);
    el.addEventListener('scroll', see, { passive: true });
    see();
    return () => {
      ro.disconnect();
      el.removeEventListener('scroll', see);
    };
  }, []);

  const rows = useMemo(() => {
    const a = Math.max(0, Math.floor(view.top / ROW) - SPARE), b = Math.min(items.length, Math.ceil((view.top + view.height) / ROW) + SPARE);
    const out = Array.from({ length: Math.max(0, b - a) }, (_, i) => a + i);
    /* The row with the focus stays, or the keyboard would lose its place. */
    if (focus >= 0 && focus < items.length && (focus < a || focus >= b)) out.push(focus);
    return out.sort((x, y) => x - y);
  }, [view, items.length, focus]);

  useEffect(() => {
    if (wanted.current < 0) return;
    const el = box.current!.querySelector<HTMLElement>(`[data-row="${wanted.current}"] .dt-name`);
    if (el) {
      wanted.current = -1;
      el.focus({ preventScroll: true });
    }
  });

  function move(to: number) {
    const i = Math.max(0, Math.min(items.length - 1, to)), el = box.current!;
    wanted.current = i;
    setFocus(i);
    if (i * ROW < el.scrollTop) el.scrollTop = i * ROW;
    else if ((i + 1) * ROW > el.scrollTop + el.clientHeight) el.scrollTop = (i + 1) * ROW - el.clientHeight;
  }

  function pick(i: number, range: boolean) {
    const next = new Set(selected), on = !next.has(items[i].ip);
    const from = range && last.current >= 0 ? last.current : i;
    for (let k = Math.min(from, i); k <= Math.max(from, i) && k < items.length; k++) on ? next.add(items[k].ip) : next.delete(items[k].ip);
    last.current = i;
    onSelected(next);
  }

  const chosen = items.filter((d) => selected.has(d.ip)).length;
  const head = (key: SortKey, label: string) => (
    <span role="columnheader" className={`dt-${key}`} aria-sort={sort === key ? (key === 'risk' || key === 'traffic' ? 'descending' : 'ascending') : 'none'}>
      <button type="button" data-active={sort === key} onClick={() => onSort(sort === key ? 'urgency' : key)} title={sort === key ? 'Back to: what is urgent first' : `Sort by ${label.toLowerCase()}`}>
        {label}
      </button>
    </span>
  );

  return (
    <div className="dt" role="table" aria-label="Devices" aria-rowcount={items.length + 1}>
      <div className="dt-row dt-head" role="row" aria-rowindex={1}>
        <span role="columnheader">
          {isAdmin && (
            <input
              type="checkbox"
              className="tick"
              aria-label="Select all devices in this list"
              checked={chosen > 0 && chosen === items.length}
              ref={(e) => {
                if (e) e.indeterminate = chosen > 0 && chosen < items.length;
              }}
              onChange={() => onSelected(chosen === items.length ? new Set() : new Set(items.map((d) => d.ip)))}
            />
          )}
        </span>
        <span role="columnheader" aria-label="Picture" />
        {head('name', 'Name')}
        {head('address', 'Address')}
        <span role="columnheader" className="dt-place">
          {placeName}
        </span>
        {head('risk', 'Risk')}
        {head('traffic', 'Traffic')}
        <span role="columnheader" aria-label="Watched" />
        <span role="columnheader" aria-label="Actions" />
      </div>
      <div className="dt-body" role="rowgroup" ref={box}>
        <div style={{ height: items.length * ROW, position: 'relative' }}>
          {rows.map((i) => {
            const d = items[i], attack = (d.attack_score ?? 0) >= ATTACKING, level = riskLevel(d.risk);
            return (
              <div
                key={d.ip}
                role="row"
                aria-rowindex={i + 2}
                data-row={i}
                className="dt-row"
                data-selected={selected.has(d.ip)}
                data-current={current === d.ip}
                style={{ top: i * ROW }}
                onClick={(e) => !(e.target as HTMLElement).closest('button, input, .action-menu') && onOpen(d)}
                onFocus={() => setFocus(i)}
                onKeyDown={(e) => {
                  const step = { ArrowDown: 1, ArrowUp: -1, PageDown: 10, PageUp: -10, Home: -1e9, End: 1e9 }[e.key];
                  if (!step || !(e.target as HTMLElement).matches('.dt-name, .tick')) return;
                  e.preventDefault();
                  move(i + step);
                }}
              >
                <span role="cell">
                  {isAdmin && (
                    <input type="checkbox" className="tick" aria-label={`Select ${nameOf(d)}`} checked={selected.has(d.ip)} onClick={(e) => pick(i, e.shiftKey)} onChange={() => {}} />
                  )}
                </span>
                <span role="cell">
                  <img className="dev-pic" src={pictureOf(d)} alt="" width={40} height={40} />
                </span>
                <span role="cell" className="dt-name-cell">
                  <button type="button" className="dt-name" onClick={() => onOpen(d)}>
                    {nameOf(d)}
                  </button>
                  <small>
                    {d.arp_blocked ? (
                      <b className="dt-state">
                        <Unlink size={12} aria-hidden="true" /> Cut off
                      </b>
                    ) : attack ? (
                      <b className="dt-state">Attacking now</b>
                    ) : d.is_gateway ? (
                      'The router'
                    ) : d.is_local ? (
                      'This computer'
                    ) : (
                      d.vendor || KIND_NAME[kindOf(d)]
                    )}
                  </small>
                </span>
                <span role="cell" className="dt-address">
                  {d.ip}
                </span>
                <span role="cell" className="dt-place truncate" title={place(d)}>
                  {place(d)}
                </span>
                <span role="cell" className="dt-risk">
                  {measured(d) ? (
                    <>
                      <span className="dt-level">{level && <Severity level={level} word={false} />}</span>
                      <b>{d.risk}</b>
                      <RiskBar d={d} />
                    </>
                  ) : (
                    <span className="dt-none">Not measured</span>
                  )}
                </span>
                <span role="cell" className="dt-traffic">
                  {formatRate(trafficOf(d))}
                </span>
                <span role="cell">
                  {isAdmin && !isFixed(d) ? (
                    <button type="button" className="btn btn-ghost btn-icon" aria-pressed={d.watched} aria-label={`Watch ${nameOf(d)}`} title={d.watched ? 'Watched by WARDEN. Click to stop' : 'Not watched. Click to watch'} onClick={() => onWatch(d)}>
                      {d.watched ? <Eye size={16} strokeWidth={1.7} aria-hidden="true" /> : <EyeOff size={16} strokeWidth={1.7} className="dim" aria-hidden="true" />}
                    </button>
                  ) : (
                    <span className="dt-eye" title={d.watched ? 'Watched by WARDEN' : 'Not watched'}>
                      {d.watched && <Eye size={16} strokeWidth={1.7} aria-label="Watched" />}
                    </span>
                  )}
                </span>
                <span role="cell">
                  <ActionMenu label={`Actions for ${nameOf(d)}`} items={menu(d)} />
                </span>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
