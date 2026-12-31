import { X } from 'lucide-react';
import { useState } from 'react';
import { devicesText } from '../../components/ConfirmContext';
import { DevicePicker } from '../../components/DevicePicker';
import { nameOf } from '../../lib/device';
import type { ArbiterRateLimit, ArbiterRule, DeviceItem } from '../../lib/types';

const short = (k: number) => (k >= 1000 ? `${Number((k / 1000).toFixed(1))} Mbit/s` : `${k} kbit/s`);

export interface Choice {
  picked: Set<string>;
  setPicked: (f: (p: Set<string>) => Set<string>) => void;
  chosen: DeviceItem[];
  rules: ArbiterRule[];
  limits: ArbiterRateLimit[];
}

/** The same list in every tab: what stands beside it is about the chosen devices, or about all. */
export function ChooseDevices({ picked, setPicked, rules, limits }: Choice) {
  const [shown, setShown] = useState<DeviceItem[]>([]), count = new Map<string, number>(), slow = new Map(limits.map((l) => [l.ip, l]));
  for (const r of rules) count.set(r.ip, (count.get(r.ip) ?? 0) + 1);
  return (
    <section className="panel choose" aria-label="Devices">
      <h3>Devices</h3>
      <DevicePicker
        many
        chosen={picked}
        onShown={setShown}
        onChoose={(d) =>
          setPicked((p) => {
            const next = new Set(p);
            if (!next.delete(d.ip)) next.add(d.ip);
            return next;
          })
        }
        note={(d) => {
          const n = count.get(d.ip), l = slow.get(d.ip), text = [n && `${n} blocked`, l && short(l.down_kbps || l.up_kbps)].filter(Boolean).join(', ');
          return text ? <small className="picker-note">{text}</small> : null;
        }}
      />
      <div className="tools-row choose-all">
        <button type="button" className="btn btn-sm" onClick={() => setPicked((p) => new Set([...p, ...shown.map((d) => d.ip)]))}>
          Choose all {shown.length}
        </button>
        <button type="button" className="btn btn-sm" disabled={!picked.size} onClick={() => setPicked(() => new Set())}>
          Clear
        </button>
        <span className="secondary">{picked.size ? `${picked.size} chosen` : 'none chosen: all'}</span>
      </div>
    </section>
  );
}

/** Says that the list beside it shows only the chosen devices, and ends that. */
export function OnlyChosen({ chosen, onClear }: { chosen: DeviceItem[]; onClear: () => void }) {
  if (!chosen.length) return null;
  return (
    <button type="button" className="fchip" aria-pressed="true" onClick={onClear} aria-label="Show every device">
      {chosen.length === 1 ? nameOf(chosen[0]) : devicesText(chosen.length)} <X size={13} aria-hidden="true" />
    </button>
  );
}
