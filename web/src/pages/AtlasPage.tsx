import { ChevronRight, Search, X } from 'lucide-react';
import { Component, Suspense, lazy, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import type { NavKey } from '../App';
import { useConfirm } from '../components/ConfirmContext';
import { riskLevel } from '../components/DeviceTable';
import { GroupMatrix } from '../components/GroupMatrix';
import { PlacesDialog } from '../components/PlacesDialog';
import { PolicyDialog } from '../components/PolicyDialog';
import { Severity } from '../components/Severity';
import { Skeleton, StateView } from '../components/State';
import { useDeviceActions } from '../lib/actions';
import { api } from '../lib/api';
import { ATTACKING, KIND_GROUPS, KIND_NAME, SUSPICIOUS, kindOf, measured, nameOf, trafficOf } from '../lib/device';
import { formatBytes, formatRate } from '../lib/format';
import { devicesError, floorName, refreshDevices, useDevices, useZones, zonesKnown } from '../lib/live';
import { useOpenDevice } from '../lib/openDevice';
import { RISK_HIGH, RISK_MEDIUM } from '../lib/risk';
import type { AtlasGraphResponse, AtlasNode, DeviceItem, SystemStatus } from '../lib/types';
import { useLoad } from '../lib/useLoad';
import type { MapHandle, MapHover, NameMode, ViewName } from '../scene/MapCanvas';
import type { MapData } from '../scene/mapView';
import type { MapDevice } from '../scene/parts';
import { hasWebGL } from '../scene/webgl';

const MapCanvas = lazy(() => import('../scene/MapCanvas'));

/** When the card gives up, the lists and the flat picture still work. */
class MapGuard extends Component<{ children: ReactNode; onFail: () => void }, { bad: boolean }> {
  state = { bad: false };
  static getDerivedStateFromError = () => ({ bad: true });
  componentDidCatch() {
    this.props.onFail();
  }
  render = () => (this.state.bad ? null : this.props.children);
}

const STORE = 'ashwire.map';
interface Saved {
  view?: ViewName;
  names?: NameMode;
  traffic?: boolean;
  sites?: boolean;
  spin?: boolean;
}
const saved = (): Saved => {
  try {
    return JSON.parse(localStorage.getItem(STORE) ?? '{}') as Saved;
  } catch {
    return {};
  }
};

const FILTERS: Array<[key: string, label: string, test: (d: DeviceItem) => boolean]> = [
  ['attack', 'Suspicious', (d) => (d.attack_score ?? 0) >= SUSPICIOUS],
  ['high', 'High risk', (d) => measured(d) && d.risk >= RISK_HIGH],
  ['watched', 'Watched', (d) => d.watched],
  ['cut', 'Cut off', (d) => d.arp_blocked],
];

const siteName = (n: AtlasNode) => n.domain || n.ptr_host || n.ip;

export function AtlasPage({ status, isAdmin, current, onGo, onCloseDevice }: { status: SystemStatus | null; isAdmin: boolean; current: string; onGo: (page: NavKey, param?: string) => void; onCloseDevice: () => void }) {
  const devices = useDevices(), zones = useZones();
  const open = useOpenDevice();
  const graph = useLoad<AtlasGraphResponse>('/api/atlas/graph?external=1', { on: ['devices_updated', 'alerts_updated'], every: 6 });

  const [opts, setOpts] = useState<Saved>(saved);
  const set = (o: Saved) => {
    const next = { ...opts, ...o };
    setOpts(next);
    try {
      localStorage.setItem(STORE, JSON.stringify(next));
    } catch {
      /* private window: it is not remembered */
    }
  };
  const placed = zones.length > 0;
  const view: ViewName = opts.view ?? (placed ? 'building' : 'connections');
  const names = opts.names ?? 'important', traffic = opts.traffic ?? true, sites = opts.sites ?? true;

  const [top, setTop] = useState(false);
  const [house, setHouse] = useState('');
  const [site, setSite] = useState('');
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState('');
  const [hover, setHover] = useState<MapHover | null>(null);
  const [places, setPlaces] = useState(false);
  const [flat, setFlat] = useState(() => !hasWebGL());
  const map = useRef<MapHandle>(null);

  const nodes = graph.data?.nodes;
  /* Busy ones first, but in steps of ten, so that the list does not dance. */
  const outside = useMemo(() => {
    const step = (n: AtlasNode) => Math.round(Math.log10(1 + n.bps_in + n.bps_out));
    return (nodes ?? []).filter((n) => n.kind === 7).sort((a, b) => step(b) - step(a) || siteName(a).localeCompare(siteName(b)));
  }, [nodes]);
  const chosen = current || site;
  const chosenSite = !current && site ? outside.find((n) => n.key === site) : undefined;

  /* A device opened from anywhere, and a site, are never chosen at the same time. */
  useEffect(() => {
    if (current) setSite('');
  }, [current]);

  /* ---- houses: usually one ---- */
  const houses = useMemo(() => [...new Set(zones.map((z) => z.building))].sort(), [zones]);
  const loose = devices.list.filter((d) => !d.zone_id).length;
  const houseNow = houses.includes(house) || (house === '?' && houses.length > 1) ? house : houses[0] ?? '';
  useEffect(() => {
    const d = devices.byIp.get(current);
    if (!d || view !== 'building' || houses.length < 2) return;
    setHouse(d.zone_id ? zones.find((z) => z.id === d.zone_id)?.building ?? '' : '?');
  }, [current, view]);   // eslint-disable-line react-hooks/exhaustive-deps

  const attacks = useMemo(() => {
    const out = new Map<string, { from: string; to: string; cut: boolean }>();
    for (const e of graph.data?.edges ?? []) {
      const a = nodes![e.src], b = nodes![e.dst];
      if (!e.is_threat || !a?.ip || !b?.ip || a.kind === 7 || b.kind === 7) continue;
      const [from, to] = a.attack_score >= b.attack_score ? [a, b] : [b, a];
      if (from.attack_score >= SUSPICIOUS) out.set(`${from.ip}>${to.ip}`, { from: from.ip, to: to.ip, cut: from.is_blocked });
    }
    return [...out.values()];
  }, [graph.data, nodes]);

  const data = useMemo<MapData>(() => {
    const zoneOf = new Map(zones.map((z) => [z.id, z])), hit = new Set(attacks.map((a) => a.to));
    const few = devices.list.length <= 80;
    const busy = new Set([...devices.list].sort((a, b) => trafficOf(b) - trafficOf(a)).slice(0, 24).map((d) => d.ip));
    const make = (d: DeviceItem): MapDevice => {
      const kind = kindOf(d), attack = d.attack_score ?? 0, risk = measured(d) ? d.risk : 0;
      return {
        ip: d.ip, id: d.mac || d.ip, name: nameOf(d), kind, group: '', attack, risk, measured: measured(d), traffic: trafficOf(d), sends: d.bps_out ?? 0, gets: d.bps_in ?? 0, cut: d.arp_blocked, router: d.is_gateway,
        important: few || attack >= SUSPICIOUS || risk >= RISK_HIGH || kind === 'server' || kind === 'nas' || hit.has(d.ip) || busy.has(d.ip) || d.arp_blocked,
      };
    };
    const all = devices.list.map((d) => ({ d, m: make(d) }));
    let groups: MapData['groups'];
    if (view === 'building') {
      const mine = houseNow === '?' ? [] : zones.filter((z) => z.building === houseNow);
      groups = mine.map((z) => ({ key: `${z.level}/${z.id}`, name: z.name, devices: [] as MapDevice[] }));
      const by = new Map(groups.map((g) => [Number(g.key.split('/')[1]), g]));
      const rest = { key: `${Math.min(0, ...mine.map((z) => z.level)) - 1}/0`, name: 'No place yet', devices: [] as MapDevice[] };
      for (const { d, m } of all) {
        const z = zoneOf.get(d.zone_id ?? 0);
        if (z) by.get(z.id)?.devices.push({ ...m, group: `${z.level}/${z.id}` });
        else if (houses.length < 2 || houseNow === '?') rest.devices.push({ ...m, group: rest.key });
      }
      if (rest.devices.length) groups.push(rest);
    } else {
      groups = KIND_GROUPS.map(([name, kinds]) => ({ key: name, name, devices: all.filter(({ m }) => kinds.includes(m.kind)).map(({ m }) => ({ ...m, group: name })) })).filter((g) => g.devices.length);
    }
    return {
      groups, attacks, devices: groups.flatMap((g) => g.devices),
      sites: [...outside].sort((a, b) => (a.key < b.key ? -1 : 1)).map((n) => ({ key: n.key, name: siteName(n), blocked: n.is_blocked, traffic: n.bps_in + n.bps_out, peers: n.ext_lan_peers ?? [] })),
    };
  }, [devices, zones, attacks, outside, view, houseNow, houses.length]);

  /* ---- what the chosen one talks to ---- */
  const talks = useLoad<{ conversations: Array<{ ip_a: string; ip_b: string }> }>(current ? `/api/siphon/conversations?ip=${encodeURIComponent(current)}` : '', { every: 10 });
  const peers = useMemo(() => {
    if (chosenSite) return chosenSite.ext_lan_peers ?? [];
    if (!current) return [];
    const by = new Map(outside.map((n) => [n.ip, n.key])), out = new Set<string>();
    for (const c of talks.data?.conversations ?? []) {
      const p = c.ip_a === current ? c.ip_b : c.ip_a;
      out.add(by.get(p) ?? p);
    }
    for (const n of outside) if (n.ext_lan_peers?.includes(current)) out.add(n.key);
    return [...out];
  }, [chosenSite, current, talks.data, outside]);

  /* ---- search and filter ---- */
  const found = useMemo(() => {
    const q = query.trim().toLowerCase(), test = FILTERS.find(([k]) => k === filter)?.[2];
    if (!q && !test) return null;
    return devices.list
      .filter((d) => (!test || test(d)) && (!q || [d.hostname, d.ip, d.mac, d.vendor, d.model, KIND_NAME[kindOf(d)]].some((t) => t?.toLowerCase().includes(q))))
      .sort((a, b) => (b.attack_score ?? 0) - (a.attack_score ?? 0) || b.risk - a.risk);
  }, [devices, query, filter]);
  const only = useMemo(() => (found ? new Set(found.map((d) => d.ip)) : null), [found]);

  function pick(key: string) {
    setHover(null);
    if (!key) {
      setSite('');
      if (current) onCloseDevice();
    } else if (devices.byIp.has(key)) open(key);
    else {
      if (current) onCloseDevice();
      setSite(key);
    }
  }

  if (!devices.loaded || !zonesKnown())
    return devicesError() ? (
      <StateView kind="error" title="The devices did not load" action={<button type="button" className="btn btn-white" onClick={refreshDevices}>Try again</button>}>
        {devicesError()}
      </StateView>
    ) : (
      <Skeleton rows={7} />
    );

  const empty = view === 'building' && !placed;
  const s = graph.data?.summary;
  const over = hover && devices.byIp.get(hover.key), overNode = hover && nodes?.find((n) => n.ip === hover.key || n.key === hover.key);
  const shownGroups = view === 'building' ? [...data.groups].sort((a, b) => Number(b.key.split('/')[0]) - Number(a.key.split('/')[0])) : data.groups;
  const cards = data.groups.map((g) => ({ key: g.key, name: g.name, devices: g.devices.map((d) => devices.byIp.get(d.ip)!).filter(Boolean).sort((a, b) => Number(measured(b)) - Number(measured(a)) || b.risk - a.risk) }));

  return (
    <div className="atlas" data-panel={current !== ''}>
      {!flat && !empty && (
        <MapGuard onFail={() => setFlat(true)}>
          <Suspense fallback={null}>
            <MapCanvas
              ref={map}
              view={view}
              data={data}
              chosen={chosen}
              peers={peers}
              only={only}
              names={names}
              traffic={traffic}
              sites={sites && view === 'connections'}
              spin={opts.spin ?? false}
              top={top}
              onPick={pick}
              onHover={setHover}
              onGroup={(k) => map.current?.group(k)}
            />
          </Suspense>
        </MapGuard>
      )}

      <section className="panel glass atlas-left" aria-label="Map">
        <div className="seg" role="group" aria-label="View">
          <button type="button" aria-pressed={view === 'connections'} onClick={() => set({ view: 'connections' })}>
            Connections
          </button>
          <button type="button" aria-pressed={view === 'building'} onClick={() => set({ view: 'building' })}>
            Building
          </button>
        </div>
        {view === 'building' && houses.length > 1 && (
          <select className="select" aria-label="Building" value={houseNow} onChange={(e) => setHouse(e.target.value)}>
            {houses.map((h) => {
              const ids = new Set(zones.filter((z) => z.building === h).map((z) => z.id)), bad = devices.list.some((d) => ids.has(d.zone_id ?? 0) && (d.attack_score ?? 0) >= ATTACKING);
              return (
                <option key={h} value={h}>
                  {h || 'Main building'}
                  {bad && ' (attacker inside)'}
                </option>
              );
            })}
            {loose > 0 && <option value="?">No place yet ({loose})</option>}
          </select>
        )}
        <label className="dash-search atlas-search">
          <Search size={15} aria-hidden="true" />
          <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Find on the map" aria-label="Find a device on the map" spellCheck={false} />
          {(query || filter) && (
            <button
              type="button"
              aria-label="Show everything"
              onClick={() => {
                setQuery('');
                setFilter('');
              }}
            >
              <X size={14} aria-hidden="true" />
            </button>
          )}
        </label>
        <div className="dash-chips" role="group" aria-label="Light up only">
          {FILTERS.map(([key, label, test]) => {
            const n = devices.list.filter(test).length;
            return (
              (n > 0 || key === filter) && n < devices.list.length && (
                <button key={key} type="button" className="fchip" aria-pressed={filter === key} onClick={() => setFilter(filter === key ? '' : key)}>
                  {label} <span>{n}</span>
                </button>
              )
            );
          })}
        </div>

        <div className="atlas-scroll">
          {found ? (
            <>
              {found.length === 0 && <p className="dv-note">No device matches.</p>}
              {found.slice(0, 60).map((d) => (
                <button key={d.ip} type="button" className="atlas-row" aria-pressed={current === d.ip} onClick={() => open(d.ip)}>
                  <span>{(d.attack_score ?? 0) >= ATTACKING ? <Severity level="critical" word={false} /> : riskLevel(d.risk) && <Severity level={riskLevel(d.risk)} word={false} />}</span>
                  <span className="truncate">
                    <b>{nameOf(d)}</b>
                    <small>{d.arp_blocked ? 'Cut off' : d.ip}</small>
                  </span>
                </button>
              ))}
              {found.length > 60 && <p className="dv-note">{found.length - 60} more. Type part of a name to narrow it down.</p>}
            </>
          ) : (
            shownGroups.map((g) => {
              const n = g.devices.length, high = g.devices.filter((d) => d.measured && d.risk >= RISK_HIGH).length, mid = g.devices.filter((d) => d.measured && d.risk >= RISK_MEDIUM && d.risk < RISK_HIGH).length, dark = g.devices.filter((d) => !d.measured).length;
              const worst = Math.max(0, ...g.devices.map((d) => d.attack));
              return (
                <button key={g.key} type="button" className="atlas-group" onClick={() => map.current?.group(g.key)}>
                  <span className="atlas-group-name">
                    {view === 'building' && !g.key.endsWith('/0') && <small>{floorName(Number(g.key.split('/')[0]))}</small>}
                    <b className="truncate">{g.name}</b>
                    {worst >= SUSPICIOUS && <Severity level={worst >= ATTACKING ? 'critical' : 'medium'} word={false} />}
                    <span>{n}</span>
                  </span>
                  <span className="atlas-bar" title={`${high} high, ${mid} medium, ${n - high - mid - dark} low, ${dark} not measured`}>
                    {([['high', high], ['medium', mid], ['low', n - high - mid - dark], ['none', dark]] as const).map(([k, v]) => v > 0 && <i key={k} data-level={k} style={{ flexGrow: v }} />)}
                  </span>
                </button>
              );
            })
          )}
        </div>
        {!found && !empty && (
          <p className="atlas-legend">
            {[['high', 'High'], ['medium', 'Medium'], ['low', 'Low'], ['none', 'Not measured']].map(([k, t]) => (
              <span key={k}>
                <i data-level={k} />
                {t}
              </span>
            ))}
          </p>
        )}
        {view === 'building' && placed && isAdmin && (
          <button type="button" className="btn btn-sm" onClick={() => setPlaces(true)}>
            {loose > 0 ? `Place ${loose} more device${loose === 1 ? '' : 's'}` : 'Edit floors'}
          </button>
        )}
      </section>

      <div className="atlas-hole">
        {empty ? (
          <StateView
            kind="empty"
            title="The building is not set up yet"
            action={
              isAdmin ? (
                <button type="button" className="btn btn-white" onClick={() => setPlaces(true)}>
                  Set up floors
                </button>
              ) : undefined
            }
          >
            {isAdmin ? 'Say which addresses belong to which floor, and every device stands where it is in the house. Connections works without it.' : 'An admin can say which addresses belong to which floor. Connections works without it.'}
          </StateView>
        ) : flat ? (
          <div className="panel atlas-flat">
            <p>This browser cannot draw the 3D map. The same devices as squares:</p>
            <GroupMatrix groups={cards} active="" marked={only ?? new Set(chosen ? [chosen] : [])} onGroup={() => {}} onOpen={open} />
          </div>
        ) : (
          <div className="atlas-tools glass" role="toolbar" aria-label="Map settings">
            <button type="button" className="fchip" onClick={() => set({ names: names === 'important' ? 'all' : names === 'all' ? 'off' : 'important' })}>
              Names <span>{names === 'important' ? 'important' : names}</span>
            </button>
            <button type="button" className="fchip" aria-pressed={traffic} onClick={() => set({ traffic: !traffic })}>
              Traffic
            </button>
            {view === 'connections' && (
              <button type="button" className="fchip" aria-pressed={sites} onClick={() => set({ sites: !sites })}>
                Internet
              </button>
            )}
            <button type="button" className="fchip" aria-pressed={opts.spin ?? false} onClick={() => set({ spin: !opts.spin })}>
              Turn
            </button>
            <button type="button" className="fchip" aria-pressed={top} onClick={() => setTop(!top)}>
              From above
            </button>
            <button type="button" className="fchip" onClick={() => map.current?.home()}>
              Whole map
            </button>
          </div>
        )}
      </div>

      {!current && (
        <aside className="panel glass atlas-right" aria-label={chosenSite ? siteName(chosenSite) : 'Attacks and internet'}>
          {chosenSite ? (
            <SiteCard key={chosenSite.key} site={chosenSite} isAdmin={isAdmin} onClose={() => setSite('')} onGo={onGo} onReload={graph.reload} />
          ) : (
            <div className="atlas-scroll">
              {graph.error && !graph.data && <p className="dv-note" role="alert">The connections did not load. {graph.error}</p>}
              {(graph.data?.attack_paths.length ?? 0) > 0 && (
                <section>
                  <h2>Who attacks whom</h2>
                  {graph.data!.attack_paths.slice(0, 8).map((p, i) => (
                    <button key={i} type="button" className="atlas-row" onClick={() => open(p.hops[0], 'alerts')}>
                      <span>
                        <Severity level={p.max_score >= 0.9 ? 'critical' : p.max_score >= 0.7 ? 'high' : 'medium'} word={false} />
                      </span>
                      <span>
                        <b>{p.hops.map((h) => devices.byIp.get(h)?.hostname || h).join(' to ')}</b>
                        <small>{/hops?, (.*)\)$/.exec(p.summary)?.[1] ?? p.summary}</small>
                      </span>
                    </button>
                  ))}
                </section>
              )}
              <section>
                <h2>On the internet</h2>
                <p className="secondary atlas-now">{s && s.total_bps > 0 ? `${formatRate(s.total_bps)} per second through the router and between devices` : status?.capture_mode === 0 && !status.demo_mode ? 'Monitoring is stopped, so no traffic is known.' : 'No traffic right now.'}</p>
                {outside.map((n) => (
                  <button key={n.key} type="button" className="atlas-row atlas-site" onClick={() => pick(n.key)}>
                    <span className="truncate">
                      <b>{siteName(n)}</b>
                      <small>{[n.org, n.country].filter(Boolean).join(', ') || n.ip}</small>
                    </span>
                    <span>{n.is_blocked ? 'Blocked' : formatRate(n.bps_in + n.bps_out)}</span>
                  </button>
                ))}
                {s && !outside.length && <p className="dv-note">None seen in the last minutes.</p>}
                {s && isAdmin && !s.mmdb_loaded && <GeoList busy={Boolean(s.dbip_busy)} message={s.dbip_msg ?? ''} onReload={graph.reload} />}
              </section>
            </div>
          )}
        </aside>
      )}

      {hover && (over || overNode) && (
        <div className="atlas-hover glass" style={{ left: Math.min(hover.x + 16, window.innerWidth - 280), top: Math.min(hover.y + 14, window.innerHeight - 170) }} role="status">
          <b>{over ? nameOf(over) : siteName(overNode!)}</b>
          <small>{over ? `${KIND_NAME[kindOf(over)]}, ${over.ip}` : [overNode!.org, overNode!.country].filter(Boolean).join(', ') || overNode!.ip}</small>
          {over && (
            <p>
              {measured(over) ? `Risk ${over.risk}` : 'Risk not measured'}
              {over.arp_blocked && ', cut off'}
              {(over.attack_score ?? 0) >= SUSPICIOUS && !over.arp_blocked && (over.attack_score! >= ATTACKING ? ', attacking' : ', suspicious')}
            </p>
          )}
          {overNode && (
            <p>
              {formatRate(overNode.bps_in + overNode.bps_out)}
              {overNode.dominant_proto && `, mostly ${overNode.dominant_proto}`}
              {over && (overNode.tx_bytes || overNode.rx_bytes) ? `. ${formatBytes(overNode.tx_bytes ?? 0)} sent, ${formatBytes(overNode.rx_bytes ?? 0)} received` : ''}
              {over && overNode.peer_count ? `. ${overNode.peer_count} partners` : ''}
              {over && (overNode.victim_score ?? 0) >= 40 && '. Others attack it'}
            </p>
          )}
        </div>
      )}
      {places && <PlacesDialog onClose={() => setPlaces(false)} />}
    </div>
  );
}

function GeoList({ busy, message, onReload }: { busy: boolean; message: string; onReload: () => void }) {
  const { run } = useDeviceActions();
  return (
    <div className="atlas-geo">
      <p className="secondary">{busy ? message || 'Downloading the list of countries' : 'Countries and owners are unknown: the offline list is not here.'}</p>
      {!busy && (
        <button type="button" className="btn btn-sm" onClick={() => void run(() => api.post('/api/atlas/geoip-db/download', {}), 'The download runs in the background').then(onReload)}>
          Download the list
        </button>
      )}
    </div>
  );
}

function SiteCard({ site, isAdmin, onClose, onGo, onReload }: { site: AtlasNode; isAdmin: boolean; onClose: () => void; onGo: (page: NavKey, param?: string) => void; onReload: () => void }) {
  const devices = useDevices(), open = useOpenDevice(), act = useDeviceActions(), confirm = useConfirm();
  const [block, setBlock] = useState(false);
  const [geo, setGeo] = useState<{ country: string; org: string; asn: string } | null>(null);
  const name = siteName(site), users = (site.ext_lan_peers ?? []).map((ip) => devices.byIp.get(ip)).filter((d): d is DeviceItem => Boolean(d));

  const facts: Array<[string, string | undefined]> = [
    ['Address', site.ip === name ? '' : site.ip],
    ['Host name', site.ptr_host === name ? '' : site.ptr_host],
    ['Owner', geo?.org || site.org || site.isp],
    ['Country', [site.city, geo?.country || site.country].filter(Boolean).join(', ')],
    ['Network', geo?.asn || site.asn],
    ['Service', site.service_hint],
    ['Traffic', formatRate(site.bps_in + site.bps_out)],
  ];

  async function blockForAll() {
    if (
      !(await confirm({
        title: `Block ${name} for the whole network?`,
        effects: ['No device can reach it or its subdomains any more, not only those that use it now.', 'It works for devices whose traffic passes through Ashwire.', 'It stays until somebody removes it in ARBITER.'],
        confirmLabel: `Block ${name} for all`,
        danger: true,
      }))
    )
      return;
    if (await act.run(() => api.post('/api/arbiter/rules', { ip: '*', domain: name, mode: 3 }), `${name} is blocked for all`)) onReload();
  }

  return (
    <div className="atlas-scroll">
      <header className="atlas-site-head">
        <div>
          <h2>{name}</h2>
          <small>{site.is_blocked ? 'On the internet, blocked by a rule' : 'On the internet'}</small>
        </div>
        <button type="button" className="btn btn-icon btn-ghost" onClick={onClose} aria-label="Close">
          <X size={16} aria-hidden="true" />
        </button>
      </header>
      <dl className="dv-facts">
        {facts.map(([k, v]) => v && (
          <div key={k}>
            <dt>{k}</dt>
            <dd>{v}</dd>
          </div>
        ))}
      </dl>
      {isAdmin && !site.country && !geo?.country && /^\d+\./.test(site.ip) && (
        <button type="button" className="btn btn-sm" onClick={() => void api.post<{ country: string; org: string; asn: string }>(`/api/atlas/geoip/${encodeURIComponent(site.ip)}`).then((r) => (setGeo(r), onReload()), () => act.run(() => Promise.reject(new Error('The owner could not be looked up')), ''))}>
          Look up the owner
        </button>
      )}
      <section>
        <h3>Used by</h3>
        {users.map((d) => (
          <button key={d.ip} type="button" className="atlas-row atlas-site" onClick={() => open(d.ip, 'packets')}>
            <b className="truncate">{nameOf(d)}</b>
            <ChevronRight size={14} aria-hidden="true" />
          </button>
        ))}
        {!users.length && <p className="dv-note">No device of this network right now.</p>}
      </section>
      <div className="dv-buttons atlas-site-do">
        {isAdmin && !site.is_blocked && users.length > 0 && (
          <button type="button" className="btn btn-white" onClick={() => setBlock(true)}>
            Block for {users.length === 1 ? nameOf(users[0]) : `these ${users.length}`}
          </button>
        )}
        {isAdmin && !site.is_blocked && (
          <button type="button" className="btn" onClick={() => void blockForAll()}>
            Block for all
          </button>
        )}
        {site.is_blocked && (
          <button type="button" className="btn" onClick={() => onGo('arbiter')}>
            Rules in ARBITER
          </button>
        )}
        {/^\d+\./.test(site.ip) && (
          <button type="button" className="btn" onClick={() => onGo('siphon', `ip == ${site.ip}`)}>
            Packets
          </button>
        )}
      </div>
      {block && <PolicyDialog kind="site" site={name} devices={users.filter((d) => !d.is_local && !d.is_gateway)} onClose={() => setBlock(false)} />}
    </div>
  );
}
