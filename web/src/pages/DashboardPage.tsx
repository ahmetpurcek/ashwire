import { RefreshCw, Search, SlidersHorizontal, X } from 'lucide-react';
import { useMemo, useState } from 'react';
import type { NavKey } from '../App';
import type { MenuAction } from '../components/ActionMenu';
import { devicesText, useConfirm } from '../components/ConfirmContext';
import { DeviceTable, type SortKey } from '../components/DeviceTable';
import { GroupMatrix, type DeviceGroup } from '../components/GroupMatrix';
import { NeedsNow } from '../components/NeedsNow';
import { PlacesDialog } from '../components/PlacesDialog';
import { PolicyDialog } from '../components/PolicyDialog';
import { ScanDialog, type ScanOptions } from '../components/ScanDialog';
import { Skeleton, StateView } from '../components/State';
import { useToast } from '../components/ToastContext';
import { useDeviceActions } from '../lib/actions';
import { api } from '../lib/api';
import { ATTACKING, KIND_GROUPS, KIND_NAME, SEEN_BY, byUrgency, isFixed, isOwn, kindOf, measured, nameOf, trafficOf, whyFixed } from '../lib/device';
import { devicesError, placeOf, refreshDevices, useDevices, useZones, zonesKnown } from '../lib/live';
import { useOpenDevice } from '../lib/openDevice';
import { RISK_HIGH, RISK_MEDIUM } from '../lib/risk';
import type { DeviceItem, DevicesResponse, SystemStatus, VisibilitySummary, WardenAlertsResponse, WardenRulesInfo } from '../lib/types';
import { useLoad } from '../lib/useLoad';

const FILTERS: Array<[key: string, label: string, test: (d: DeviceItem) => boolean]> = [
  ['all', 'All', (d) => d.visibility !== 'absent'],
  ['high', 'High risk', (d) => measured(d) && d.risk >= RISK_HIGH],
  ['medium', 'Medium', (d) => measured(d) && d.risk >= RISK_MEDIUM && d.risk < RISK_HIGH],
  ['none', 'Not measured', (d) => !measured(d) && d.visibility !== 'absent'],
  ['watched', 'Watched', (d) => d.watched],
  ['blocked', 'Cut off', (d) => d.arp_blocked],
];

/** Blocked or watched, but not on the network now. It has to stay reachable all the same. */
const absent = (ip: string, mac: string, more: Partial<DeviceItem>): DeviceItem => ({
  ip, mac, hostname: '', vendor: 'Not on the network now', type: '', is_gateway: false, is_local: false, risk: 0, risk_label: 'NOT MEASURED',
  watched: false, arp_blocked: false, visibility: 'absent', scope_mode: '', ...more,
});

const SORT: Record<SortKey, (a: DeviceItem, b: DeviceItem) => number> = {
  urgency: byUrgency,
  name: (a, b) => nameOf(a).localeCompare(nameOf(b), 'en', { numeric: true }),
  address: (a, b) => a.ip.localeCompare(b.ip, 'en', { numeric: true }),
  risk: (a, b) => b.risk - a.risk,
  traffic: (a, b) => trafficOf(b) - trafficOf(a),
};

function headline(list: DeviceItem[], status: SystemStatus | null): string {
  if (list.length <= 1) return 'No other device known yet';
  const bad = list.filter((d) => (d.attack_score ?? 0) >= ATTACKING), free = bad.filter((d) => !d.arp_blocked);
  if (free.length === 1) return `${nameOf(free[0])} is attacking`;
  if (free.length) return `${free.length} devices are attacking`;
  if (bad.length === 1) return `${nameOf(bad[0])} attacked and is cut off`;
  if (bad.length) return `${bad.length} attackers, all cut off`;
  if (status && status.capture_mode === 0 && !status.demo_mode) return 'Nobody is watching the traffic';
  const high = list.filter((d) => measured(d) && d.risk >= RISK_HIGH).length;
  return high ? `No attack now, ${devicesText(high)} at high risk` : 'No attack now';
}

export function DashboardPage({ status, isAdmin, current, onGo }: { status: SystemStatus | null; isAdmin: boolean; current: string; onGo: (page: NavKey, param?: string) => void }) {
  const devices = useDevices(), zones = useZones();
  const open = useOpenDevice();
  const { push } = useToast();
  const confirm = useConfirm();
  const act = useDeviceActions();
  const watchlist = useLoad<{ ips: string[] }>('/api/scope/watchlist', { on: ['devices_updated'] });
  const alerts = useLoad<WardenAlertsResponse>('/api/warden/alerts?limit=200&sort=urgency', { on: ['alerts_updated'], every: 20 });
  const coverage = useLoad<VisibilitySummary>('/api/visibility/summary', { on: ['devices_updated'], every: 30 });
  const rules = useLoad<WardenRulesInfo>('/api/warden/rules', { every: 120 });

  const [filter, setFilter] = useState('all');
  const [group, setGroup] = useState('');
  const [by, setBy] = useState<'type' | 'place' | ''>('');
  const [query, setQuery] = useState('');
  const [sort, setSort] = useState<SortKey>('urgency');
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [dialog, setDialog] = useState<'' | 'scan' | 'site' | 'limit' | 'places'>('');
  const [target, setTarget] = useState<DeviceItem[]>([]);
  const [scanning, setScanning] = useState(false);
  const [hint, setHint] = useState(() => localStorage.getItem('ashwire.floors') !== 'no');

  const all = useMemo(() => {
    const extra = new Map<string, DeviceItem>();
    for (const ip of watchlist.data?.ips ?? []) if (!devices.byIp.has(ip)) extra.set(ip, absent(ip, '', { watched: true }));
    for (const b of devices.blocked) if (!devices.byIp.has(b.ip)) extra.set(b.ip, absent(b.ip, b.mac, { arp_blocked: true, watched: extra.has(b.ip) }));
    return [...devices.list, ...extra.values()];
  }, [devices, watchlist.data]);
  const byIp = useMemo(() => new Map(all.map((d) => [d.ip, d])), [all]);

  /* Floors are the better groups, once somebody has set them up. */
  const placed = zones.length > 0 && devices.list.some((d) => d.zone_id);
  const mode = by || (placed ? 'place' : 'type');
  const groups = useMemo<DeviceGroup[]>(() => {
    const list = [...devices.list].sort((a, b) => Number(measured(b)) - Number(measured(a)) || b.risk - a.risk);
    const out =
      mode === 'place'
        ? [
            ...[...zones].sort((a, b) => a.building.localeCompare(b.building) || b.level - a.level).map((z) => ({ key: `z${z.id}`, name: placeOf(z), devices: list.filter((d) => d.zone_id === z.id) })),
            { key: 'z0', name: 'No place yet', devices: list.filter((d) => !d.zone_id) },
          ]
        : KIND_GROUPS.map(([name, kinds]) => ({ key: name, name, devices: list.filter((d) => kinds.includes(kindOf(d))) }));
    return out.filter((g) => g.devices.length);
  }, [devices, zones, mode]);
  const zoneName = useMemo(() => new Map(zones.map((z) => [z.id, placeOf(z)])), [zones]);
  const place = (d: DeviceItem) => (mode === 'place' ? zoneName.get(d.zone_id ?? 0) ?? 'None' : d.visibility === 'absent' ? '' : KIND_NAME[kindOf(d)]);

  const shown = useMemo(() => {
    const q = query.trim().toLowerCase(), g = groups.find((x) => x.key === group);
    const inside = g && new Set(g.devices.map((d) => d.ip));
    const test = FILTERS.find(([k]) => k === filter)![2];
    return all
      .filter((d) => test(d) && (!inside || inside.has(d.ip)) && (!q || [d.hostname, d.ip, d.mac, d.vendor, d.model, KIND_NAME[kindOf(d)], ...(d.ipv6 ?? [])].some((t) => t?.toLowerCase().includes(q))))
      .sort(SORT[sort]);
  }, [all, groups, group, filter, query, sort]);

  const picked = useMemo(() => [...selected].map((ip) => byIp.get(ip)).filter((d): d is DeviceItem => Boolean(d)), [selected, byIp]);
  const marked = useMemo(() => (selected.size ? selected : new Set(current ? [current] : [])), [selected, current]);

  async function scan(o: ScanOptions = {}) {
    setScanning(true);
    try {
      const r = await api.post<DevicesResponse>('/api/devices/scan', o), s = r.scan_stats;
      if (s?.last_error && r.devices.length <= 1) push(`The scan found nothing: ${s.last_error}`, 'error');
      else push(`${devicesText(r.devices.length)} found${s?.used_fallback ? '. Only those this computer already talked to: direct requests were not possible' : ''}`);
      setDialog('');
    } catch (err) {
      push(err instanceof Error ? err.message : 'The scan did not work', 'error');
    } finally {
      setScanning(false);
    }
  }

  async function scanPorts(list: DeviceItem[]) {
    const many = list.length > 1;
    if (
      !(await confirm({
        title: `Scan the ports of ${many ? devicesText(list.length) : nameOf(list[0])}?`,
        effects: ['SONAR asks for the 100 most used ports, finds out what runs there and compares it with known weaknesses.', 'Printers and old devices can react badly to a scan.'],
        confirmLabel: 'Scan the ports',
      }))
    )
      return;
    await act.run(() => api.post('/api/sonar/scan', { targets: list.map((d) => d.ip).join(','), ports: 'top100', audit: true, service_detect: true }), 'The scan runs. Results appear in SONAR and with each device');
  }

  const ask = (what: 'site' | 'limit', list: DeviceItem[]) => {
    const ok = list.filter((d) => !d.is_local && !d.is_gateway);
    if (!ok.length) return push('This does not work for the router or this computer', 'error');
    setTarget(ok);
    setDialog(what);
  };

  const menu = (d: DeviceItem): MenuAction[] => {
    const fixed = isFixed(d);
    const why = whyFixed(d);
    const look: MenuAction[] = [
      { label: 'Open', onClick: () => open(d.ip) },
      { label: 'Show its alerts', onClick: () => open(d.ip, 'alerts') },
      { label: 'Show its packets', onClick: () => open(d.ip, 'packets') },
    ];
    if (!isAdmin) return look;
    return [
      ...look,
      { label: 'Scan its ports', disabled: d.hands_off, title: d.hands_off ? why : undefined, onClick: () => void scanPorts([d]) },
      { label: d.watched ? 'Stop watching' : 'Watch', onClick: () => void act.watch([d], !d.watched, status) },
      { label: 'Limit its speed', disabled: fixed, title: fixed ? why : undefined, onClick: () => ask('limit', [d]) },
      { label: 'Block a site for it', disabled: fixed, title: fixed ? why : undefined, onClick: () => ask('site', [d]) },
      d.redirected && !fixed
        ? { label: 'Stop redirecting', onClick: () => void act.redirect(d, false) }
        : { label: 'Redirect its traffic', disabled: fixed, title: fixed ? why : undefined, onClick: () => void act.redirect(d, true) },
      d.arp_blocked
        ? { label: 'Put it back on the network', onClick: () => void act.unblock(d.ip, d.mac, nameOf(d)) }
        : { label: 'Block', disabled: fixed, title: fixed ? why : undefined, onClick: () => void act.block(d) },
      d.port_closed
        ? { label: 'Open its switch port', onClick: () => void act.openPort(d.ip, nameOf(d)) }
        : { label: 'Close its switch port', disabled: fixed, title: fixed ? why : undefined, onClick: () => void act.closePort(d) },
      ...(isOwn(d) ? [] : [{ label: d.hands_off ? 'Allow actions again' : 'Never touch this device', onClick: () => void act.handsOff(d, !d.hands_off) }]),
    ];
  };

  if (!devices.loaded) {
    if (devicesError()) return <StateView kind="error" title="The devices did not load" action={<button type="button" className="btn btn-white" onClick={refreshDevices}>Try again</button>}>{devicesError()}</StateView>;
    return <Skeleton rows={9} />;
  }

  const alone = devices.list.length <= 1;
  const done = () => setSelected(new Set());
  const cut = picked.filter((d) => !isFixed(d) && !d.arp_blocked).length;
  const c = coverage.data;

  return (
    <div className="dash" data-panel={current !== ''}>
      <section className="panel dash-main" aria-label="Devices">
        <header className="dash-head">
          <h2>{headline(devices.list, status)}</h2>
          {!alone && (
            <label className="dash-search">
              <Search size={15} aria-hidden="true" />
              <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search this list" aria-label="Search this list by name, address or vendor" spellCheck={false} />
            </label>
          )}
          <div className="dash-scan">
            {isAdmin && (
              <button type="button" className="btn" disabled={scanning} onClick={() => void scan()}>
                <RefreshCw size={14} className={scanning ? 'dash-icon-spin' : undefined} aria-hidden="true" />
                {scanning ? 'Scanning' : 'Scan'}
              </button>
            )}
            <button type="button" className="btn btn-icon" onClick={() => setDialog('scan')} aria-label="Scan options and last scan" title="Scan options and last scan">
              <SlidersHorizontal size={15} aria-hidden="true" />
            </button>
          </div>
        </header>

        {alone ? (
          <StateView
            kind="empty"
            title="Find the devices on this network"
            action={
              isAdmin && (
                <button type="button" className="btn btn-white" disabled={scanning} onClick={() => void scan()}>
                  {scanning ? 'Scanning' : 'Scan the network'}
                </button>
              )
            }
          >
            Only this computer is known yet. A scan of {devices.range || 'the local network'} takes a few seconds.
          </StateView>
        ) : (
          <>
            <GroupMatrix groups={groups} active={group} marked={marked} onGroup={setGroup} onOpen={open} />
            <div className="dash-tools">
              <div className="dash-chips" role="group" aria-label="Show">
                {FILTERS.map(([key, label, test]) => {
                  const n = all.filter(test).length;
                  return (
                    /* A choice that shows nothing, or everything, is none. */
                    ((n > 0 && n < devices.list.length) || key === 'all' || key === filter) && (
                      <button key={key} type="button" className="fchip" aria-pressed={filter === key} onClick={() => setFilter(key)}>
                        {label} <span>{n}</span>
                      </button>
                    )
                  );
                })}
              </div>
              {placed && (
                <button
                  type="button"
                  className="fchip dash-by"
                  title="Changes the groups above and the column in the list"
                  onClick={() => {
                    setBy(mode === 'place' ? 'type' : 'place');
                    setGroup('');
                  }}
                >
                  Group by {mode === 'place' ? 'type' : 'floor'}
                </button>
              )}
            </div>
            {shown.length ? (
              <DeviceTable
                items={shown}
                sort={sort}
                onSort={setSort}
                selected={selected}
                onSelected={setSelected}
                current={current}
                isAdmin={isAdmin}
                placeName={mode === 'place' ? 'Place' : 'Type'}
                place={place}
                onOpen={(d) => open(d.ip)}
                onWatch={(d) => void act.watch([d], !d.watched, status)}
                menu={menu}
              />
            ) : (
              <StateView
                kind="empty"
                title="No device matches"
                action={
                  <button
                    type="button"
                    className="btn"
                    onClick={() => {
                      setFilter('all');
                      setGroup('');
                      setQuery('');
                    }}
                  >
                    Show all devices
                  </button>
                }
              >
                {query ? `Nothing here contains “${query}”.` : 'There is none of this kind now.'}
              </StateView>
            )}
          </>
        )}

        {picked.length > 0 && (
          <div className="bulk glass" role="toolbar" aria-label="Selected devices">
            <button type="button" className="btn btn-ghost btn-icon" onClick={done} aria-label="Clear the selection" title="Clear the selection">
              <X size={15} aria-hidden="true" />
            </button>
            <b>{picked.length} selected</b>
            {picked.some((d) => !d.watched) ? (
              <button type="button" className="btn" onClick={() => void act.watch(picked, true, status, picked.length >= all.length)}>
                Watch
              </button>
            ) : (
              <button type="button" className="btn" onClick={() => void act.watch(picked, false, status, picked.length >= all.length)}>
                Stop watching
              </button>
            )}
            <button type="button" className="btn" onClick={() => void scanPorts(picked)}>
              Scan ports
            </button>
            <button type="button" className="btn" onClick={() => ask('limit', picked)}>
              Limit
            </button>
            <button type="button" className="btn" onClick={() => ask('site', picked)}>
              Block site
            </button>
            {zones.length > 0 && (
              <select
                className="select"
                aria-label="Set the place of the selected devices"
                value=""
                onChange={(e) => void act.assign(picked, Number(e.target.value), zoneName.get(Number(e.target.value)) ?? '')}
              >
                <option value="" disabled>
                  Set place
                </option>
                {zones.map((z) => (
                  <option key={z.id} value={z.id}>
                    {placeOf(z)}
                  </option>
                ))}
                <option value={0}>By address range</option>
              </select>
            )}
            {cut > 0 && (
              <button type="button" className="btn btn-white" onClick={async () => (await act.blockMany(picked)) && done()}>
                Block {devicesText(cut)}
              </button>
            )}
          </div>
        )}
      </section>

      <aside className="dash-side">
        <NeedsNow alerts={alerts.data} failed={alerts.error} status={status} coverage={c} rules={rules.data} isAdmin={isAdmin} onGo={onGo} />
        {c && c.total_devices > 0 && (
          <section className="panel seen" aria-label="What Ashwire sees">
            <header>
              <h2>
                Sees {c.monitored_devices} of {devicesText(c.total_devices)}
              </h2>
              <button type="button" className="btn btn-sm" onClick={() => onGo('sensors')}>
                Sources
              </button>
            </header>
            <div className="seen-bar" aria-hidden="true">
              {(Object.keys(SEEN_BY) as Array<keyof VisibilitySummary>).map((k) => c[k] > 0 && <i key={k} data-kind={k} style={{ flexGrow: c[k] }} />)}
            </div>
            <ul>
              {(Object.keys(SEEN_BY) as Array<keyof VisibilitySummary>).map(
                (k) =>
                  c[k] > 0 && (
                    <li key={k} title={SEEN_BY[k][1]}>
                      <i data-kind={k} aria-hidden="true" />
                      {SEEN_BY[k][0]} <b>{c[k]}</b>
                    </li>
                  ),
              )}
            </ul>
          </section>
        )}
        {hint && isAdmin && zonesKnown() && zones.length === 0 && !alone && (
          <section className="panel seen">
            <h2>See the building instead of a list</h2>
            <p className="secondary">Say which addresses belong to which floor, and ATLAS draws the house with every device in it. Everything works without it as well.</p>
            <div className="dv-buttons">
              <button type="button" className="btn btn-sm btn-white" onClick={() => setDialog('places')}>
                Set up floors
              </button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  localStorage.setItem('ashwire.floors', 'no');
                  setHint(false);
                }}
              >
                Not now
              </button>
            </div>
          </section>
        )}
      </aside>

      {dialog === 'places' && <PlacesDialog onClose={() => setDialog('')} />}
      {dialog === 'scan' && (
        <ScanDialog iface={status?.local_iface ?? ''} range={devices.range} stats={devices.scan} log={devices.log} busy={scanning} isAdmin={isAdmin} onScan={(o) => void scan(o)} onClose={() => setDialog('')} />
      )}
      {(dialog === 'site' || dialog === 'limit') && <PolicyDialog kind={dialog} devices={target} onClose={() => setDialog('')} />}
    </div>
  );
}
