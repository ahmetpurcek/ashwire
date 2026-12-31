import { Search } from 'lucide-react';
import { useMemo, useState, type ReactNode } from 'react';
import { LongList } from '../../components/LongList';
import { Severity } from '../../components/Severity';
import { KIND_NAME, kindOf, nameOf, pictureOf } from '../../lib/device';
import { placeOf, useDevices, useZones } from '../../lib/live';
import { levelOf, type ScanState } from '../../lib/scans';
import type { DeviceItem } from '../../lib/types';

type Target = ScanState['targets'][number];
const SHOW = [['', 'All'], ['done', 'Scanned'], ['never', 'Never scanned']] as const;

/**
 * Every device in one list. The box in front chooses it for the next scan, a click on the
 * device opens what the last scan found.
 */
export function Network({ targets, open, onOpen, picked, setPicked, extra, setExtra, isAdmin, children }: {
  targets: Map<string, Target>;
  /** the device whose ports are shown */
  open: string;
  onOpen: (ip: string) => void;
  picked: Set<string>;
  setPicked: (f: (p: Set<string>) => Set<string>) => void;
  extra: string;
  setExtra: (s: string) => void;
  isAdmin: boolean;
  children?: ReactNode;
}) {
  const devices = useDevices(), zones = useZones(), [q, setQ] = useState(''), [zone, setZone] = useState(0), [show, setShow] = useState('');
  const all = useMemo(() => {
    const rows: Array<{ ip: string; d?: DeviceItem; t?: Target }> = devices.list.map((d) => ({ ip: d.ip, d, t: targets.get(d.ip) }));
    for (const [ip, t] of targets) if (!devices.byIp.has(ip)) rows.push({ ip, t });
    return rows.sort(({ ip: x, t: a }, { ip: y, t: b }) =>
      Number(Boolean(b)) - Number(Boolean(a)) ||
      (a && b ? Number(b.is_scanning) - Number(a.is_scanning) || b.crit_vulns - a.crit_vulns || b.max_cvss - a.max_cvss || b.total_vulns - a.total_vulns || b.open_count - a.open_count : 0) ||
      x.localeCompare(y, 'en', { numeric: true }));
  }, [devices, targets]);
  const text = q.trim().toLowerCase(), found = all.filter(({ ip, d }) => (!zone || d?.zone_id === zone) && (!text || [ip, d?.hostname, d?.vendor, d?.mac, d && KIND_NAME[kindOf(d)]].some((x) => x?.toLowerCase().includes(text))));
  const list = found.filter(({ t }) => !show || (show === 'done') === Boolean(t)), count = (k: string) => (!k ? found.length : found.filter(({ t }) => (k === 'done') === Boolean(t)).length);
  const toggle = (ip: string) =>
    setPicked((p) => {
      const next = new Set(p);
      if (!next.delete(ip)) next.add(ip);
      return next;
    });

  return (
    <section className="panel network" aria-label="Devices">
      <header className="bench-head">
        <h3>Network</h3>
        <p className="secondary">{isAdmin ? 'tick what to scan, click to see its ports' : 'click a device to see its ports'}</p>
      </header>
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
      <div className="dash-chips" role="group" aria-label="Show">
        {SHOW.map(([k, t]) => (
          <button key={k} type="button" className="fchip" aria-pressed={show === k} onClick={() => setShow(k)}>
            {t} <span>{count(k)}</span>
          </button>
        ))}
      </div>
      <div className="targets" role="group" aria-label="Devices to scan and their results">
        <LongList items={list}>
          {({ ip, d, t }) => {
            const done = t ? (t.total_scanned / Math.max(1, t.total_target_ports)) * 100 : 0, on = picked.has(ip), n = d ? nameOf(d) : ip;
            return (
              <div className="target" data-open={ip === open || undefined} data-new={!t || undefined}>
                {isAdmin && <button type="button" className="target-tick" role="checkbox" aria-checked={on} aria-label={`Scan ${n}`} title="Choose it for the scan" onClick={() => toggle(ip)} />}
                <button type="button" className="target-open" aria-current={ip === open || undefined} disabled={!t && !isAdmin} title={t ? 'Show its ports' : 'Never scanned. Choose it for the scan'} onClick={() => (t ? onOpen(ip) : toggle(ip))}>
                  {d ? <img className="dev-pic" src={pictureOf(d)} alt="" width={38} height={38} loading="lazy" /> : <span className="dev-pic inbox-net" aria-hidden="true">IP</span>}
                  <span className="target-name">
                    <b className="truncate">{n}</b>
                    <small className="truncate">{[n !== ip && ip, d?.vendor || (d && KIND_NAME[kindOf(d)])].filter(Boolean).join(', ')}</small>
                  </span>
                  <span className="target-cve">
                    {!t ? (
                      <small>never scanned</small>
                    ) : (
                      <>
                        {t.total_vulns > 0 && <Severity level={levelOf(t.max_cvss)} word={false} />}
                        <span>
                          <b>{t.total_vulns > 0 ? `${t.total_vulns} CVE` : t.is_scanning ? `${Math.round(done)}%` : 'clean'}</b>
                          <small title={`${t.scan_type}${t.crit_vulns ? `, ${t.crit_vulns} critical` : ''}${t.total_vulns ? `, the worst rated ${t.max_cvss.toFixed(1)}` : ''}`}>
                            {t.open_count} open{t.is_scanning ? ', scanning' : t.cancelled ? ', stopped early' : t.limits.length || t.results_overflow ? ', limited' : ''}
                          </small>
                        </span>
                      </>
                    )}
                  </span>
                </button>
                {t?.is_scanning && (
                  <span className="risk-bar">
                    <i style={{ width: `${done}%` }} />
                  </span>
                )}
              </div>
            );
          }}
        </LongList>
        {!list.length && <p className="dv-note bench-none">{all.length ? 'No device matches.' : 'No device found yet.'}</p>}
      </div>
      {isAdmin && (
        <div className="network-pick">
          <div className="tools-row choose-all">
            <button type="button" className="btn btn-sm" disabled={!list.length} onClick={() => setPicked((p) => new Set([...p, ...list.map((x) => x.ip)]))}>
              Choose all {list.length}
            </button>
            <button type="button" className="btn btn-sm" disabled={!picked.size} onClick={() => setPicked(() => new Set())}>
              Clear
            </button>
            <span className="secondary">{picked.size ? `${picked.size} chosen` : 'none chosen'}</span>
          </div>
          <input className="input" value={extra} onChange={(e) => setExtra(e.target.value)} placeholder="Also: 10.0.0.5, 10.0.0.0/24, 10.0.0.10-20" aria-label="Extra targets" title="Scan only what belongs to you or what you were asked to scan" spellCheck={false} />
        </div>
      )}
      {children}
    </section>
  );
}
