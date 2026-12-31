import * as Dialog from '@radix-ui/react-dialog';
import { Search, X } from 'lucide-react';
import { useMemo, useState } from 'react';
import { devicesText } from '../../components/ConfirmContext';
import { LongList } from '../../components/LongList';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import { KIND_NAME, kindOf, nameOf, pictureOf } from '../../lib/device';
import { placeOf, useDevices, useZones } from '../../lib/live';

const PORTS = [['top100', 'The 100 most used'], ['range', 'From … to'], ['custom', 'A list'], ['all', 'All 65,535']] as const;
const WAYS: Array<[number, string, string]> = [
  [1, 'TCP SYN', 'Quick and reliable. Needs root.'],
  [0, 'TCP connect', 'Full connections. Works without root, shows up in logs.'],
  [8, 'UDP', 'Finds DNS, SNMP and the like. Slow.'],
  [5, 'TCP ACK', 'Shows what a firewall lets through, not what is open.'],
  [6, 'TCP Window', 'Like ACK, but can tell open ports on some systems.'],
  [2, 'TCP FIN', 'Gets past simple firewalls. Not on Windows.'],
  [3, 'TCP NULL', 'Gets past simple firewalls. Not on Windows.'],
  [4, 'TCP Xmas', 'Gets past simple firewalls. Not on Windows.'],
  [7, 'TCP Maimon', 'For old BSD systems.'],
  [9, 'IP protocols', 'Which protocols the device speaks at all.'],
];
const PACE = ['T0, hidden: one packet every 5 minutes', 'T1, quiet: one every 15 seconds', 'T2, polite', 'T3, normal', 'T4, fast', 'T5, as fast as possible'];

/** Whom to scan, for what, and how. It says what the choice means before it starts. */
export function ScanDialog({ first, scanned, demo, onClose }: { first: string[]; scanned: Set<string>; demo: boolean; onClose: () => void }) {
  const devices = useDevices(), zones = useZones(), { run } = useDeviceActions();
  const [picked, setPicked] = useState<Set<string>>(new Set(first)), [q, setQ] = useState(''), [extra, setExtra] = useState('');
  const [ports, setPorts] = useState<(typeof PORTS)[number][0]>('top100'), [range, setRange] = useState(['1', '1024']), [list, setList] = useState('22,80,443,445,3306,5432,6379,8080');
  const [audit, setAudit] = useState(true), [versions, setVersions] = useState(true);
  const [way, setWay] = useState(1), [pace, setPace] = useState(3), [oneByOne, setOneByOne] = useState(false);
  const [n, setN] = useState({ min_rate: '', max_rate: '', jitter: '', retransmits: '', ttl_min: '48', ttl_max: '128', decoys: '0' });
  const [mac, setMac] = useState(false), [frag, setFrag] = useState(false), [adapt, setAdapt] = useState(true), [busy, setBusy] = useState(false);

  const fresh = devices.list.filter((d) => !scanned.has(d.ip));
  const shown = useMemo(() => {
    const t = q.trim().toLowerCase();
    return devices.list.filter((d) => !t || [d.ip, d.hostname, d.vendor, KIND_NAME[kindOf(d)]].some((x) => x?.toLowerCase().includes(t)));
  }, [devices, q]);
  const others = extra.split(/[\s,;]+/).filter(Boolean), count = ports === 'top100' ? 100 : ports === 'all' ? 65535 : ports === 'range' ? Math.max(1, Number(range[1]) - Number(range[0]) + 1) : list.split(',').filter(Boolean).length;
  const add = (ips: string[]) => setPicked(new Set([...picked, ...ips]));

  const facts = [
    `${picked.size ? devicesText(picked.size) : ''}${picked.size && others.length ? ' and ' : ''}${others.length ? `${others.length} other target${others.length === 1 ? '' : 's'}` : ''}${!picked.size && !others.length ? 'No target chosen' : ` asked for ${ports === 'custom' && list.includes('-') ? 'a list of' : count.toLocaleString('en')} port${count === 1 ? '' : 's'} each`}.`,
    'Printers, cameras and old devices can react badly to a scan.',
    ports === 'all' && picked.size > 5 && 'All ports of many devices take hours.',
    pace > 3 && 'At this pace weak devices and Wi-Fi can fail, and answers get lost.',
    (Number(n.decoys) > 0 || mac || frag) && 'False addresses and split packets look like an attack to other security tools, and to WARDEN.',
  ].filter((x): x is string => Boolean(x));

  async function start() {
    setBusy(true);
    const num = Object.fromEntries((['min_rate', 'max_rate', 'jitter', 'retransmits'] as const).filter((k) => n[k].trim()).map((k) => [k, Number(n[k])]));
    const ok = await run(
      () =>
        api.post('/api/sonar/scan', {
          targets: [...picked, ...others].join(','),
          ports: ports === 'top100' ? 'top100' : ports === 'all' ? '1-65535' : ports === 'range' ? range.join('-') : list.trim(),
          type: way, audit, service_detect: versions, timing: pace, sequential: oneByOne, mac_spoof: mac, fragment_ip: frag, adaptive_timeout: adapt,
          ttl_min: Number(n.ttl_min) || 48, ttl_max: Number(n.ttl_max) || 128, decoys: Number(n.decoys) || 0, ...num,
        }),
      'The scan runs',
    );
    setBusy(false);
    if (ok) onClose();
  }

  const check = (label: string, why: string, on: boolean, set: (b: boolean) => void) => (
    <label className="choice">
      <input type="checkbox" checked={on} onChange={(e) => set(e.target.checked)} />
      <span>
        {label}
        <small>{why}</small>
      </span>
    </label>
  );
  const number = (k: keyof typeof n, label: string, hint: string, max = 100000) => (
    <label className="policy-field">
      {label}
      <input className="input" type="number" min={0} max={max} value={n[k]} placeholder={hint} onChange={(e) => setN({ ...n, [k]: e.target.value })} />
    </label>
  );

  return (
    <Dialog.Root open onOpenChange={(o) => !o && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="dialog-overlay" />
        <Dialog.Content className="dialog-content dialog-wide scan-dialog" aria-describedby={undefined}>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void start();
            }}
          >
            <div className="dialog-header">
              <Dialog.Title asChild>
                <h2>New scan</h2>
              </Dialog.Title>
              <Dialog.Close asChild>
                <button type="button" className="btn btn-ghost btn-icon" aria-label="Close">
                  <X size={15} aria-hidden="true" />
                </button>
              </Dialog.Close>
            </div>
            <div className="scan-cols">
              <section>
                <div className="scan-pick">
                  <h3>Devices, {picked.size} chosen</h3>
                  <label className="dash-search">
                    <Search size={15} aria-hidden="true" />
                    <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search" aria-label="Search the devices" spellCheck={false} />
                  </label>
                </div>
                <div className="dash-chips">
                  <button type="button" className="fchip" onClick={() => add(shown.map((d) => d.ip))}>
                    {q ? 'Add these' : 'All'} <span>{shown.length}</span>
                  </button>
                  {fresh.length > 0 && fresh.length < devices.list.length && (
                    <button type="button" className="fchip" onClick={() => add(fresh.map((d) => d.ip))}>
                      Never scanned <span>{fresh.length}</span>
                    </button>
                  )}
                  {zones.length > 0 && (
                    <select className="select" aria-label="Add a floor" value="" onChange={(e) => add(devices.list.filter((d) => d.zone_id === Number(e.target.value)).map((d) => d.ip))}>
                      <option value="" disabled>
                        Add a floor
                      </option>
                      {zones.map((z) => (
                        <option key={z.id} value={z.id}>
                          {placeOf(z)}
                        </option>
                      ))}
                    </select>
                  )}
                  {picked.size > 0 && (
                    <button type="button" className="fchip" onClick={() => setPicked(new Set())}>
                      None
                    </button>
                  )}
                </div>
                <div className="scan-list">
                  <LongList items={shown} step={120}>
                    {(d) => (
                      <label key={d.ip}>
                        <input
                          type="checkbox"
                          checked={picked.has(d.ip)}
                          onChange={() => {
                            const next = new Set(picked);
                            if (!next.delete(d.ip)) next.add(d.ip);
                            setPicked(next);
                          }}
                        />
                        <img className="dev-pic" src={pictureOf(d)} alt="" width={30} height={30} loading="lazy" />
                        <span className="truncate">{nameOf(d)}</span>
                        <small>{d.ip}</small>
                      </label>
                    )}
                  </LongList>
                </div>
                <label className="policy-field">
                  Other addresses or networks
                  <input className="input" value={extra} onChange={(e) => setExtra(e.target.value)} placeholder="10.0.0.5, 10.0.2.0/24" spellCheck={false} />
                  <small>Scan only what belongs to you or what you were asked to scan.</small>
                </label>
              </section>
              <section>
                <h3>Ports</h3>
                <div className="dash-chips" role="group" aria-label="Ports">
                  {PORTS.map(([k, t]) => (
                    <button key={k} type="button" className="fchip" aria-pressed={ports === k} onClick={() => setPorts(k)}>
                      {t}
                    </button>
                  ))}
                </div>
                {ports === 'range' && (
                  <div className="policy-pair">
                    {['First port', 'Last port'].map((t, i) => (
                      <label key={t} className="policy-field">
                        {t}
                        <input className="input" type="number" required min={1} max={65535} value={range[i]} onChange={(e) => setRange(range.map((x, k) => (k === i ? e.target.value : x)))} />
                      </label>
                    ))}
                  </div>
                )}
                {ports === 'custom' && <input className="input" required value={list} onChange={(e) => setList(e.target.value)} placeholder="22,80,443,8000-8100" aria-label="List of ports" spellCheck={false} />}
                {check('Find out what runs there', 'Name and version of each program. Without it no weakness can be found.', versions, setVersions)}
                {check('Look for bad settings', 'Open databases, unsigned SMB, expired certificates and more.', audit, setAudit)}
                <details className="scan-more">
                  <summary>How it scans: {WAYS.find(([k]) => k === way)![1]}, T{pace}</summary>
                  <label className="policy-field">
                    Way
                    <select className="select" value={way} onChange={(e) => setWay(Number(e.target.value))}>
                      {WAYS.map(([k, t]) => (
                        <option key={k} value={k}>
                          {t}
                        </option>
                      ))}
                    </select>
                    <small>{WAYS.find(([k]) => k === way)![2]}</small>
                  </label>
                  <label className="policy-field">
                    Pace
                    <select className="select" value={pace} onChange={(e) => setPace(Number(e.target.value))}>
                      {PACE.map((t, k) => (
                        <option key={t} value={k}>
                          {t}
                        </option>
                      ))}
                    </select>
                  </label>
                  <div className="scan-nums">
                    {number('min_rate', 'Packets/s, least', 'auto')}
                    {number('max_rate', 'Packets/s, most', 'auto')}
                    {number('jitter', 'Irregular by %', 'auto', 100)}
                    {number('retransmits', 'Repeats', 'auto', 20)}
                    {number('ttl_min', 'TTL from', '48', 255)}
                    {number('ttl_max', 'TTL to', '128', 255)}
                    {number('decoys', 'Decoys, up to 16', '0', 16)}
                  </div>
                  {check('One device after the other', 'Slower, but easier on the network.', oneByOne, setOneByOne)}
                  {check('Wait as long as the device needs', 'Adapts the waiting time to its answers.', adapt, setAdapt)}
                  {check('False MAC address', 'Only in the same network.', mac, setMac)}
                  {check('Split the packets', 'Some firewalls let pieces through. Some devices crash.', frag, setFrag)}
                </details>
              </section>
            </div>
            <ul className="dialog-effects">
              {facts.map((f) => (
                <li key={f}>{f}</li>
              ))}
              {demo && <li>This is the demo network: its devices do not exist, so nothing can be scanned.</li>}
            </ul>
            <div className="dialog-footer">
              <button type="submit" className="btn btn-white" disabled={busy || demo || (!picked.size && !others.length)}>
                {busy ? 'Starting' : 'Start the scan'}
              </button>
              <Dialog.Close asChild>
                <button type="button" className="btn">
                  Cancel
                </button>
              </Dialog.Close>
            </div>
          </form>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
