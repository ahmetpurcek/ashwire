import { Search } from 'lucide-react';
import { useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { KIND_NAME, kindOf, nameOf, pictureOf } from '../lib/device';
import { placeOf, useDevices, useZones } from '../lib/live';
import type { DeviceItem } from '../lib/types';

const ROW = 54;

/**
 * The list of devices at the side of a tool. One is chosen, or many with a tick.
 * Only the rows on the screen exist, so thousands of devices scroll like ten.
 */
export function DevicePicker({ chosen, many = false, first, note, onChoose, onShown }: {
  chosen: Set<string>;
  many?: boolean;
  /** a row above all devices */
  first?: ReactNode;
  note?: (d: DeviceItem) => ReactNode;
  onChoose: (d: DeviceItem) => void;
  /** what search and floor leave over, for "All" */
  onShown?: (list: DeviceItem[]) => void;
}) {
  const devices = useDevices(), zones = useZones();
  const [q, setQ] = useState(''), [zone, setZone] = useState(0), [view, setView] = useState({ top: 0, height: 300 });
  const box = useRef<HTMLDivElement>(null);
  const list = useMemo(() => {
    const t = q.trim().toLowerCase();
    return devices.list
      .filter((d) => (!zone || d.zone_id === zone) && (!t || [d.ip, d.hostname, d.vendor, d.mac, KIND_NAME[kindOf(d)]].some((x) => x?.toLowerCase().includes(t))))
      .sort((a, b) => a.ip.localeCompare(b.ip, 'en', { numeric: true }));
  }, [devices, q, zone]);
  useLayoutEffect(() => onShown?.(list), [list]);   // eslint-disable-line react-hooks/exhaustive-deps
  useLayoutEffect(() => {
    const el = box.current!, see = () => {
      /* whole rows only: a scroll inside one row draws nothing anew */
      const top = Math.floor(el.scrollTop / ROW) * ROW, height = el.clientHeight + ROW;
      setView((v) => (v.top === top && v.height === height ? v : { top, height }));
    }, ro = new ResizeObserver(see);
    ro.observe(el);
    el.addEventListener('scroll', see, { passive: true });
    return () => {
      ro.disconnect();
      el.removeEventListener('scroll', see);
    };
  }, []);
  /* a device chosen elsewhere, by a link, comes into view */
  const one = many ? '' : [...chosen][0] ?? '', at = one ? list.findIndex((d) => d.ip === one) : -1;
  useLayoutEffect(() => {
    const el = box.current!;
    if (at < 0) return;
    const top = el.scrollHeight - list.length * ROW + at * ROW;
    if (top < el.scrollTop || top + ROW > el.scrollTop + el.clientHeight) el.scrollTop = top - el.clientHeight / 2;
  }, [one, at]);
  const from = Math.max(0, Math.floor(view.top / ROW) - 6), to = Math.min(list.length, Math.ceil((view.top + view.height) / ROW) + 6);
  return (
    <div className="picker">
      <div className="picker-find">
        <label className="dash-search">
          <Search size={14} aria-hidden="true" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Name, IP, type" aria-label="Search the devices" spellCheck={false} />
        </label>
        {zones.length > 0 && (
          <select className="select" aria-label="Floor" value={zone} onChange={(e) => setZone(Number(e.target.value))}>
            <option value={0}>Every floor</option>
            {zones.map((z) => (
              <option key={z.id} value={z.id}>
                {placeOf(z)}
              </option>
            ))}
          </select>
        )}
      </div>
      <div ref={box} className="picker-list" role={many ? 'group' : 'listbox'} aria-label="Devices">
        {!q && !zone && first}
        <div style={{ height: list.length * ROW, position: 'relative' }}>
          {list.slice(from, to).map((d, i) => (
            <button
              key={d.ip}
              type="button"
              role={many ? 'checkbox' : 'option'}
              aria-checked={many ? chosen.has(d.ip) : undefined}
              aria-selected={many ? undefined : chosen.has(d.ip)}
              className="picker-row"
              style={{ position: 'absolute', top: (from + i) * ROW }}
              onClick={() => onChoose(d)}
            >
              {many && <i className="picker-tick" aria-hidden="true" />}
              <img className="dev-pic" src={pictureOf(d)} alt="" width={38} height={38} loading="lazy" />
              <span>
                <b className="truncate">{nameOf(d)}</b>
                <small className="truncate">{[d.hostname && d.ip, d.vendor, !d.vendor && KIND_NAME[kindOf(d)]].filter(Boolean).join(', ')}</small>
              </span>
              {note?.(d)}
            </button>
          ))}
        </div>
        {!list.length && <p className="dv-note">No device matches.</p>}
      </div>
    </div>
  );
}
