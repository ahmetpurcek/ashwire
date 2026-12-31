import { ChevronDown } from 'lucide-react';
import { useEffect, useState } from 'react';
import { devicesText, useConfirm } from '../../components/ConfirmContext';
import { DevicePicker } from '../../components/DevicePicker';
import { Pop } from '../../components/Pop';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import { formatNum } from '../../lib/format';
import type { Progress } from '../../lib/scans';
import { nameOf } from '../../lib/device';
import { useDevices } from '../../lib/live';
import type { DeviceItem } from '../../lib/types';

const PORTS = [['top100', 'Top 100'], ['range', 'Range'], ['custom', 'List'], ['all', 'All']] as const;
const WAYS: Array<[number, string, string]> = [
  [0, 'TCP Connect', 'Full connections. Works without root, shows up in logs.'],
  [1, 'TCP SYN', 'Quick and reliable. Needs root.'],
  [2, 'TCP FIN', 'Gets past simple firewalls. Not on Windows.'],
  [3, 'TCP NULL', 'Gets past simple firewalls. Not on Windows.'],
  [4, 'TCP Xmas', 'Gets past simple firewalls. Not on Windows.'],
  [5, 'TCP ACK', 'Shows what a firewall lets through, not what is open.'],
  [6, 'TCP Window', 'Like ACK, but tells open ports on some systems.'],
  [7, 'TCP Maimon', 'For old BSD systems.'],
  [8, 'UDP', 'Finds DNS, SNMP and the like. Slow.'],
  [9, 'IP protocols', 'Which protocols the device speaks at all.'],
];

/** A scan as one sentence: whom, which ports, how, and go. */
export function ScanBar({ first, scanned, running, progress, isAdmin, demo }: { first: string[]; /** what the last scan of a device found, in a few words */
  scanned: Map<string, string>; running: boolean; progress: Progress | null; isAdmin: boolean; demo: boolean }) {
  const { run } = useDeviceActions(), confirm = useConfirm(), devices = useDevices();
  const [picked, setPicked] = useState<Set<string>>(new Set(first)), [shown, setShown] = useState<DeviceItem[]>([]), [extra, setExtra] = useState('');
  const [ports, setPorts] = useState<(typeof PORTS)[number][0]>('top100'), [range, setRange] = useState(['1', '1024']), [list, setList] = useState('22,80,443,445,3306,5432,6379,8080');
  const [audit, setAudit] = useState(true), [versions, setVersions] = useState(true), [way, setWay] = useState(1), [pace, setPace] = useState(3), [oneByOne, setOneByOne] = useState(false);
  const [n, setN] = useState({ min_rate: '', max_rate: '', jitter: '', retransmits: '', ttl_min: '48', ttl_max: '128', decoys: '0' });
  const [mac, setMac] = useState(false), [frag, setFrag] = useState(false), [adapt, setAdapt] = useState(true), [busy, setBusy] = useState(false);
  const key = first.join();
  useEffect(() => {
    if (key) setPicked(new Set(key.split(',')));
  }, [key]);

  const others = extra.split(/[\s,;]+/).filter(Boolean), total = picked.size + others.length, fresh = shown.filter((d) => !scanned.has(d.ip));
  const loud = Number(n.decoys) > 0 || mac || frag || pace > 3;

  async function start() {
    /* An ordinary scan starts at once. One that leaves traces or can break something asks first. */
    const effects = [
      ports === 'all' && total > 5 && `All 65,535 ports of ${total} targets take hours.`,
      pace > 3 && `T${pace} is hard on weak devices and Wi-Fi, and answers get lost.`,
      (Number(n.decoys) > 0 || mac || frag) && 'False addresses and split packets look like an attack to other security tools, and to WARDEN.',
      frag && 'Some old devices crash on split packets.',
    ].filter((x): x is string => Boolean(x));
    if (effects.length && !(await confirm({ title: `Scan ${total} target${total === 1 ? '' : 's'} this way?`, effects, confirmLabel: 'Start scan', danger: true }))) return;
    setBusy(true);
    const num = Object.fromEntries((['min_rate', 'max_rate', 'jitter', 'retransmits'] as const).filter((k) => n[k].trim()).map((k) => [k, Number(n[k])]));
    await run(
      () =>
        api.post('/api/sonar/scan', {
          targets: [...picked, ...others].join(','),
          ports: ports === 'top100' ? 'top100' : ports === 'all' ? '1-65535' : ports === 'range' ? range.join('-') : list.trim(),
          type: way, audit, service_detect: versions, timing: pace, sequential: oneByOne, mac_spoof: mac, fragment_ip: frag, adaptive_timeout: adapt,
          ttl_min: Number(n.ttl_min) || 48, ttl_max: Number(n.ttl_max) || 128, decoys: Math.min(16, Number(n.decoys) || 0), ...num,
        }),
      `Scanning ${total} target${total === 1 ? '' : 's'}`,
    );
    setBusy(false);
  }

  const check = (label: string, on: boolean, set: (b: boolean) => void, title?: string) => (
    <label className="rail-check" title={title}>
      <input type="checkbox" checked={on} onChange={(e) => set(e.target.checked)} />
      {label}
    </label>
  );
  const number = (k: keyof typeof n, label: string, hint: string, max = 100000) => (
    <label>
      {label}
      <input className="input" type="number" min={0} max={max} value={n[k]} placeholder={hint} onChange={(e) => setN({ ...n, [k]: e.target.value })} />
    </label>
  );

  const one = picked.size === 1 && !others.length ? devices.byIp.get([...picked][0]) : undefined, portText = ports === 'top100' ? 'Top 100 ports' : ports === 'all' ? 'All ports' : ports === 'range' ? `Ports ${range.join(' to ')}` : `${list.split(',').filter(Boolean).length} ports`;
  const down = <ChevronDown size={14} aria-hidden="true" />;

  return (
    <form
      className="scan-bar"
      aria-label="New scan"
      onSubmit={(e) => {
        e.preventDefault();
        void start();
      }}
    >
      <Pop
        title="Whom to scan"
        wide={560}
        label={
          <>
            {one ? nameOf(one) : total ? `${total} targets` : 'Choose devices'} {down}
          </>
        }
      >
        {() => (
          <div className="pop-picker tall">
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
              note={(d) => <small className="picker-note" data-dim={!scanned.has(d.ip) || undefined}>{scanned.get(d.ip) ?? 'never scanned'}</small>}
            />
            <div className="tools-row">
              <button type="button" className="btn btn-sm" onClick={() => setPicked(new Set([...picked, ...shown.map((d) => d.ip)]))}>
                All {shown.length}
              </button>
              {fresh.length > 0 && fresh.length < shown.length && (
                <button type="button" className="btn btn-sm" onClick={() => setPicked(new Set(fresh.map((d) => d.ip)))}>
                  Never scanned {fresh.length}
                </button>
              )}
              <button type="button" className="btn btn-sm" disabled={!picked.size} onClick={() => setPicked(new Set())}>
                Clear
              </button>
            </div>
            <input className="input" value={extra} onChange={(e) => setExtra(e.target.value)} placeholder="Extra: 10.0.0.5, 10.0.0.0/24, 10.0.0.10-20" aria-label="Extra targets" title="Scan only what belongs to you or what you were asked to scan" spellCheck={false} />
          </div>
        )}
      </Pop>
      <Pop
        title="Ports and checks"
        label={
          <>
            {portText} {down}
          </>
        }
      >
        {() => (
          <div className="pop-body">
            <section>
              <div className="seg seg-small" role="group" aria-label="Ports">
                {PORTS.map(([k, t]) => (
                  <button key={k} type="button" aria-pressed={ports === k} onClick={() => setPorts(k)}>
                    {t}
                  </button>
                ))}
              </div>
              {ports === 'range' && (
                <div className="tools-row">
                  {['First port', 'Last port'].map((t, i) => (
                    <input key={t} className="input" type="number" min={1} max={65535} value={range[i]} aria-label={t} onChange={(e) => setRange(range.map((x, k) => (k === i ? e.target.value : x)))} />
                  ))}
                </div>
              )}
              {ports === 'custom' && <input className="input" value={list} onChange={(e) => setList(e.target.value)} placeholder="22,80,443,8000-8100" aria-label="List of ports" spellCheck={false} />}
              {check('Services and versions', versions, setVersions, 'Without it no CVE can be found')}
              {check('Misconfigurations (SMB, TLS, Redis)', audit, setAudit)}
            </section>
          </div>
        )}
      </Pop>
      <Pop
        title="How to scan"
        wide={390}
        label={
          <>
            {WAYS.find(([k]) => k === way)![1]}, T{pace} {down}
          </>
        }
      >
        {() => (
          <div className="pop-body">
            <section>
              <select className="select" value={way} aria-label="Scan technique" onChange={(e) => setWay(Number(e.target.value))}>
                {WAYS.map(([k, t]) => (
                  <option key={k} value={k}>
                    {t}
                  </option>
                ))}
              </select>
              <small>{WAYS.find(([k]) => k === way)![2]}</small>
              <div className="seg seg-small" role="group" aria-label="Timing, T0 is the slowest">
                {[0, 1, 2, 3, 4, 5].map((t) => (
                  <button key={t} type="button" aria-pressed={pace === t} onClick={() => setPace(t)}>
                    T{t}
                  </button>
                ))}
              </div>
              <div className="seg seg-small" role="group" aria-label="Order">
                <button type="button" aria-pressed={!oneByOne} onClick={() => setOneByOne(false)}>
                  Parallel
                </button>
                <button type="button" aria-pressed={oneByOne} onClick={() => setOneByOne(true)}>
                  One by one
                </button>
              </div>
              <div className="rail-nums">
                {number('min_rate', 'Min packets/s', 'auto')}
                {number('max_rate', 'Max packets/s', 'auto')}
                {number('jitter', 'Jitter %', 'auto', 100)}
                {number('retransmits', 'Retransmits', 'auto', 20)}
                {number('ttl_min', 'TTL min', '48', 255)}
                {number('ttl_max', 'TTL max', '128', 255)}
                {number('decoys', 'Decoys, 0–16', '0', 16)}
              </div>
              {check('Adaptive timeout', adapt, setAdapt)}
              {check('Spoof the MAC address', mac, setMac)}
              {check('Fragment IP packets', frag, setFrag)}
            </section>
          </div>
        )}
      </Pop>
      {isAdmin && (
        <>
          <button type="submit" className="btn btn-sm btn-white scan-go" disabled={running || busy || demo || !total} title={demo ? 'The demo devices do not exist, so nothing can be scanned' : undefined}>
            {running ? 'Scanning' : `Scan${loud ? '…' : ''}`}
          </button>
          {running && (
            <button type="button" className="btn btn-sm" onClick={() => void run(() => api.del('/api/sonar/scan'), 'Scan stopped. What it found stays')}>
              Stop
            </button>
          )}
        </>
      )}
      {running && progress && (
        <span className="scan-now" role="status">
          {devicesText(progress.targets)}, {formatNum(progress.scanned)} of {formatNum(progress.total)} ports, {formatNum(progress.open)} open
          <span className="risk-bar">
            <i style={{ width: `${(progress.scanned / Math.max(1, progress.total)) * 100}%` }} />
          </span>
        </span>
      )}
      {demo && <span className="scan-now">Scans are off in the demo</span>}
    </form>
  );
}
