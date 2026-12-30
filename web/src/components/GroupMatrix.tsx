import { memo, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { measured, nameOf } from '../lib/device';
import { RISK_HIGH, RISK_MEDIUM } from '../lib/risk';
import type { DeviceItem } from '../lib/types';

export interface DeviceGroup {
  key: string;
  name: string;
  devices: DeviceItem[];
}

const levelOf = (d: DeviceItem) => (!measured(d) ? 'none' : d.risk >= RISK_HIGH ? 'high' : d.risk >= RISK_MEDIUM ? 'medium' : 'low');

/** Every device is one square, so a floor or a type that is in trouble stands out before anything is read. */
export const GroupMatrix = memo(function GroupMatrix({
  groups,
  active,
  marked,
  onGroup,
  onOpen,
}: {
  groups: DeviceGroup[];
  active: string;
  marked: Set<string>;
  onGroup: (key: string) => void;
  onOpen: (ip: string) => void;
}) {
  const box = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(900);
  useLayoutEffect(() => {
    const ro = new ResizeObserver(([e]) => setWidth(e.contentRect.width));
    ro.observe(box.current!);
    return () => ro.disconnect();
  }, []);

  /* The largest square with which all groups fit without scrolling. */
  const shape = useMemo(() => {
    const cols = groups.map((g) => Math.min(Math.max(8, Math.ceil(g.devices.length / 7)), g.devices.length));
    for (const [size, gap] of [[13, 3], [11, 3], [9, 2], [7, 2]]) {
      let x = 0, high = 0, line = 0;
      groups.forEach((g, i) => {
        const w = Math.max(130, cols[i] * (size + gap)) + 20, h = 41 + Math.ceil(g.devices.length / cols[i]) * (size + gap);
        if (x && x + w > width + 20) {
          high += line;
          x = line = 0;
        }
        x += w;
        line = Math.max(line, h);
      });
      if (high + line <= 226) return { size, gap, cols };
    }
    return { size: 5, gap: 1, cols };
  }, [groups, width]);

  return (
    <div className="mx" ref={box} style={{ '--cell': `${shape.size}px`, '--cell-gap': `${shape.gap}px` } as React.CSSProperties}>
      {groups.map((g, i) => {
        const high = g.devices.filter((d) => levelOf(d) === 'high').length;
        return (
          <section key={g.key} data-dim={active !== '' && active !== g.key}>
            <button type="button" className="mx-name" aria-pressed={active === g.key} onClick={() => onGroup(active === g.key ? '' : g.key)} title={active === g.key ? 'Show all' : `Show only: ${g.name}`}>
              <b className="truncate">{g.name}</b>
              <span>
                {g.devices.length}
                {high > 0 && `, ${high} high`}
              </span>
            </button>
            {/* For the mouse. By keyboard the same devices are in the list below. */}
            <div
              className="mx-cells"
              aria-hidden="true"
              style={{ gridTemplateColumns: `repeat(${shape.cols[i]}, var(--cell))` }}
              onClick={(e) => {
                const ip = (e.target as HTMLElement).dataset.ip;
                if (ip) onOpen(ip);
              }}
            >
              {g.devices.map((d) => (
                <i key={d.ip} data-ip={d.ip} data-level={levelOf(d)} data-marked={marked.has(d.ip) || undefined} title={`${nameOf(d)}, ${measured(d) ? `risk ${d.risk}` : 'not measured'}`} />
              ))}
            </div>
          </section>
        );
      })}
    </div>
  );
});
