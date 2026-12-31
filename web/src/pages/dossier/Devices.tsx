import { Search } from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { LongList } from '../../components/LongList';
import { nameOf, pictureOf } from '../../lib/device';
import { useDevices, useZones, placeOf } from '../../lib/live';
import { RISK_HIGH, RISK_MEDIUM } from '../../lib/risk';
import type { DossierHostItem } from '../../lib/types';

const SORTS = [['risk', 'Risk'], ['alerts', 'Alerts'], ['ports', 'Ports'], ['ip', 'IP']] as const;
type Sort = (typeof SORTS)[number][0];
const by: Record<Sort, (a: DossierHostItem, b: DossierHostItem) => number> = {
  risk: (a, b) => Number(b.measured !== false) - Number(a.measured !== false) || b.risk_total - a.risk_total,
  alerts: (a, b) => b.alert_total - a.alert_total,
  ports: (a, b) => b.open_ports - a.open_ports,
  ip: () => 0,
};

/** Every device with its risk. The one that is chosen has its file beside it. */
export function Devices({ hosts, open, onOpen, children }: { hosts: DossierHostItem[]; open: string; onOpen: (ip: string) => void; children: ReactNode }) {
  const devices = useDevices(), zones = useZones(), [q, setQ] = useState(''), [zone, setZone] = useState(0), [sort, setSort] = useState<Sort>('risk');
  const t = q.trim().toLowerCase();
  const list = hosts
    .filter((h) => (!zone || devices.byIp.get(h.ip)?.zone_id === zone) && (!t || [h.ip, h.hostname, h.vendor, h.mac, h.analyst_tag, h.analyst_note, h.os_guess ?? ''].some((s) => s.toLowerCase().includes(t))))
    .sort((a, b) => by[sort](a, b) || a.ip.localeCompare(b.ip, 'en', { numeric: true }));
  const said = (h: DossierHostItem) => (sort === 'alerts' ? `${h.alert_total} alert${h.alert_total === 1 ? '' : 's'}` : sort === 'ports' ? (h.port_scanned ? `${h.open_ports} open` : 'not scanned') : h.is_arp_blocked ? 'cut off' : h.vuln_total ? `${h.vuln_total} CVEs` : h.alert_total ? `${h.alert_total} alert${h.alert_total === 1 ? '' : 's'}` : '');
  return (
    <div className="with-devices files">
      <section className="panel network" aria-label="Devices">
        <header className="bench-head">
          <h3>Devices</h3>
          <p className="secondary">
            {list.length} of {hosts.length}
          </p>
        </header>
        <div className="picker-find">
          <label className="dash-search">
            <Search size={14} aria-hidden="true" />
            <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Name, IP, label, note" aria-label="Search the devices" spellCheck={false} />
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
        <div className="dash-chips" role="group" aria-label="Order">
          {SORTS.map(([k, name]) => (
            <button key={k} type="button" className="fchip" aria-pressed={sort === k} onClick={() => setSort(k)}>
              {name}
            </button>
          ))}
        </div>
        <div className="targets" role="group" aria-label="Device files">
          <LongList items={list}>
            {(h) => {
              const d = devices.byIp.get(h.ip), n = d ? nameOf(d) : h.hostname || h.ip;
              return (
                <div className="target" data-open={h.ip === open || undefined}>
                  <button type="button" className="target-open" aria-current={h.ip === open || undefined} onClick={() => onOpen(h.ip)}>
                    {d ? <img className="dev-pic" src={pictureOf(d)} alt="" width={38} height={38} loading="lazy" /> : <span className="dev-pic inbox-net" aria-hidden="true">IP</span>}
                    <span className="target-name">
                      <b className="truncate">{n}</b>
                      <small className="truncate">{[n !== h.ip && h.ip, h.analyst_tag || (h.is_gateway ? 'the router' : h.is_local ? 'this computer' : h.vendor)].filter(Boolean).join(', ')}</small>
                    </span>
                    <span className="target-cve">
                      <span>
                        <b className="risk-num" data-l={h.measured === false ? 'none' : h.risk_total >= RISK_HIGH ? 'high' : h.risk_total >= RISK_MEDIUM ? 'medium' : 'low'}>
                          {h.measured === false ? 'not measured' : h.risk_total}
                        </b>
                        <small>{said(h)}</small>
                      </span>
                    </span>
                  </button>
                </div>
              );
            }}
          </LongList>
          {!list.length && <p className="dv-note bench-none">{hosts.length ? 'No device matches.' : 'No device found yet.'}</p>}
        </div>
      </section>
      {children}
    </div>
  );
}
