import * as Dialog from '@radix-ui/react-dialog';
import { Bell, ChevronRight, LayoutPanelTop, Search, type LucideIcon } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import type { NavKey } from '../App';
import { api } from '../lib/api';
import { useDevices } from '../lib/live';
import { useOpenDevice } from '../lib/openDevice';
import { riskText } from '../lib/risk';
import type { DeviceItem, WardenAlert, WardenAlertsResponse } from '../lib/types';
import { PAGES } from './pages';

export interface Command {
  id: string;
  label: string;
  hint?: string;
  keys?: string;
  icon?: LucideIcon;
  /** further words it is found by */
  also?: string;
  /** stays open and shows what can be done with this device */
  device?: DeviceItem;
  disabled?: string;
  run?: () => void;
}

const MAX = 8;

/** 0 = begins with it, 1 = a word begins with it, 2 = contains it, -1 = no */
function match(q: string, ...texts: Array<string | undefined>): number {
  let best = -1;
  for (const t of texts) {
    const at = t ? t.toLowerCase().indexOf(q) : -1;
    if (at < 0) continue;
    const r = at === 0 ? 0 : /[\s\-_./]/.test(t![at - 1]) ? 1 : 2;
    if (best < 0 || r < best) best = r;
  }
  return best;
}

export function Palette({
  open,
  onOpenChange,
  commands,
  onGo,
  onBlock,
  onUnblock,
  isAdmin,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  commands: Command[];
  onGo: (page: NavKey, param?: string) => void;
  onBlock: (d: DeviceItem) => void;
  onUnblock: (d: DeviceItem) => void;
  isAdmin: boolean;
}) {
  const devices = useDevices();
  const openDevice = useOpenDevice();
  const [query, setQuery] = useState('');
  const [device, setDevice] = useState<DeviceItem | null>(null);
  const [alerts, setAlerts] = useState<WardenAlert[]>([]);
  const [at, setAt] = useState(0);
  const list = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    setQuery('');
    setDevice(null);
    setAt(0);
    api
      .get<WardenAlertsResponse>('/api/warden/alerts?limit=200&sort=urgency')
      .then((r) => setAlerts((r.alerts ?? []).filter((a) => a.status < 3)))
      .catch(() => {});
  }, [open]);

  const sections = useMemo(() => {
    const q = query.trim().toLowerCase();
    const out: Array<[string, Command[]]> = [];
    const pick = (all: Command[], max = 99) =>
      all
        .map((c) => [q ? match(q, c.label, c.hint, c.also) : 0, c] as const)
        .filter(([r]) => r >= 0)
        .sort((a, b) => a[0] - b[0])
        .slice(0, max)
        .map(([, c]) => c);

    if (device) {
      const d = device, name = d.hostname || d.ip, fixed = d.is_gateway || d.is_local;
      const acts: Command[] = [
        { id: 'open', label: 'Open', hint: 'Risk, traffic and place', icon: LayoutPanelTop, run: () => openDevice(d.ip) },
        { id: 'alerts', label: 'Show its alerts', icon: PAGES.warden.icon, run: () => openDevice(d.ip, 'alerts') },
        { id: 'packets', label: 'Show its packets', icon: PAGES.siphon.icon, run: () => openDevice(d.ip, 'packets') },
        { id: 'ports', label: 'Show its ports', icon: PAGES.sonar.icon, run: () => openDevice(d.ip, 'ports') },
        { id: 'report', label: 'Open its report', icon: PAGES.dossier.icon, run: () => onGo('dossier', d.ip) },
      ];
      if (isAdmin)
        acts.push(
          d.arp_blocked
            ? { id: 'unblock', label: `Put ${name} back on the network`, icon: PAGES.aegis.icon, run: () => onUnblock(d) }
            : {
                id: 'block',
                label: `Block ${name}`,
                hint: 'Asks first',
                icon: PAGES.aegis.icon,
                disabled: fixed ? (d.is_gateway ? 'The router cannot be blocked' : 'This is the computer Ashwire runs on') : undefined,
                run: () => onBlock(d),
              },
        );
      return [[`${name}, ${d.ip}`, pick(acts)]] as Array<[string, Command[]]>;
    }

    const devs = pick(
      (q ? devices.list : [...devices.list].sort((a, b) => (b.attack_score ?? 0) - (a.attack_score ?? 0) || b.risk - a.risk)).map((d) => ({
        id: `d-${d.ip}`,
        label: d.hostname || d.ip,
        hint: [d.hostname && d.ip, d.vendor].filter(Boolean).join(', '),
        also: [d.mac, d.type, d.model, ...(d.ipv6 ?? [])].join(' '),
        keys: d.arp_blocked ? 'Blocked' : `Risk ${riskText(d.risk, d.risk_label)}`,
        device: d,
      })),
      q ? MAX : 4,
    );
    const al = q
      ? pick(
          alerts.map((a) => ({
            id: `a-${a.seq}`, label: a.sig_name, hint: `${a.src_ip} to ${a.dst_ip}`, keys: a.severity[0] + a.severity.slice(1).toLowerCase(),
            icon: Bell, run: () => onGo('warden', String(a.seq)),
          })),
          5,
        )
      : [];
    const pages = pick(
      (Object.keys(PAGES) as NavKey[]).map((k) => ({
        id: `p-${k}`, label: PAGES[k].name, hint: PAGES[k].about, icon: PAGES[k].icon, keys: `G ${PAGES[k].key.toUpperCase()}`, run: () => onGo(k),
      })),
    );
    if (devs.length) out.push([q ? 'Devices' : 'Devices to look at', devs]);
    if (al.length) out.push(['Alerts', al]);
    const cmds = pick(commands);
    if (cmds.length) out.push(['Actions', cmds]);
    if (pages.length) out.push(['Go to', pages]);
    return out;
  }, [query, device, devices, alerts, commands, isAdmin, onGo, onBlock, onUnblock, openDevice]);

  const flat = sections.flatMap(([, c]) => c);
  const current = Math.min(at, flat.length - 1);

  useEffect(() => {
    list.current?.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: 'nearest' });
  }, [current, query, device]);

  function choose(c?: Command) {
    if (!c || c.disabled) return;
    if (c.device) {
      setDevice(c.device);
      setQuery('');
      setAt(0);
      return;
    }
    onOpenChange(false);
    c.run?.();
  }

  function back() {
    setDevice(null);
    setQuery('');
    setAt(0);
  }

  let n = -1;
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="dialog-overlay" />
        <Dialog.Content
          className="dialog-content palette"
          aria-describedby={undefined}
          onEscapeKeyDown={(e) => {
            if (!device) return;
            e.preventDefault();
            back();
          }}
        >
          <Dialog.Title className="sr-only">Find a device, alert or action</Dialog.Title>
          <div className="palette-input">
            <Search size={18} strokeWidth={1.7} aria-hidden="true" />
            {device && (
              <button type="button" className="palette-crumb" onClick={back} title="Back to everything">
                {device.hostname || device.ip}
              </button>
            )}
            <input
              autoFocus
              value={query}
              role="combobox"
              aria-expanded="true"
              aria-controls="palette-list"
              aria-activedescendant={flat[current] ? `cmd-${flat[current].id}` : undefined}
              aria-label={device ? 'What to do with this device' : 'Name, address, alert or action'}
              placeholder={device ? 'What to do' : 'Name, address, alert or action'}
              spellCheck={false}
              onChange={(e) => {
                setQuery(e.target.value);
                setAt(0);
              }}
              onKeyDown={(e) => {
                if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
                  e.preventDefault();
                  if (flat.length) setAt((current + (e.key === 'ArrowDown' ? 1 : flat.length - 1)) % flat.length);
                } else if (e.key === 'Enter' && !e.nativeEvent.isComposing) {
                  e.preventDefault();
                  choose(flat[current]);
                } else if (e.key === 'Backspace' && !query && device) back();
              }}
            />
            <kbd>Esc</kbd>
          </div>
          <div id="palette-list" role="listbox" aria-label="Results" className="palette-list" ref={list}>
            {sections.map(([title, items]) => (
              <div key={title} role="group" aria-label={title}>
                <span className="palette-group" aria-hidden="true">
                  {title}
                </span>
                {items.map((c) => {
                  const i = ++n, Icon = c.icon;
                  return (
                    <div
                      key={c.id}
                      id={`cmd-${c.id}`}
                      role="option"
                      aria-selected={i === current}
                      aria-disabled={c.disabled ? true : undefined}
                      className="palette-item"
                      onPointerMove={() => i !== current && setAt(i)}
                      onClick={() => choose(c)}
                    >
                      {Icon ? <Icon size={16} strokeWidth={1.7} aria-hidden="true" /> : <span className="palette-dot" data-attack={(c.device?.attack_score ?? 0) >= 80 || undefined} />}
                      <span className="palette-label truncate">{c.label}</span>
                      <span className="palette-hint truncate">{c.disabled || c.hint}</span>
                      {c.keys && <span className="palette-keys">{c.keys}</span>}
                      {c.device && <ChevronRight size={14} aria-hidden="true" />}
                    </div>
                  );
                })}
              </div>
            ))}
            {flat.length === 0 && (
              <p className="palette-none">
                Nothing matches “{query}”.{!device && ' Try part of a name, an IP or MAC address, or a vendor.'}
              </p>
            )}
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
