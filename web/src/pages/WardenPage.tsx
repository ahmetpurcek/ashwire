import { Search, X } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import type { NavKey } from '../App';
import { ActionMenu } from '../components/ActionMenu';
import { useConfirm } from '../components/ConfirmContext';
import { Severity } from '../components/Severity';
import { Skeleton, StateView } from '../components/State';
import { useDeviceActions } from '../lib/actions';
import { api } from '../lib/api';
import { nameOf } from '../lib/device';
import { LEVELS, STATUS, alertPath, incidentsOf, isClosed, isDoubtful, levelOf, type Incident } from '../lib/incidents';
import { placeOf, useAegisEvents, useDevices, useZones } from '../lib/live';
import { readRoute, replaceParam } from '../lib/route';
import type { WardenAlert, WardenAlertsResponse } from '../lib/types';
import { useLoad } from '../lib/useLoad';
import { singleKeysOn } from '../shell/Shortcuts';
import { Behavior } from './warden/Behavior';
import { CasePanel } from './warden/CasePanel';
import { Coverage } from './warden/Coverage';
import { Hunt } from './warden/Hunt';
import { Inbox } from './warden/Inbox';
import { Rules } from './warden/Rules';
import { Stories } from './warden/Stories';

const TABS = [['', 'Inbox'], ['stories', 'Stories'], ['attack', 'ATT&CK'], ['behavior', 'Behavior'], ['hunt', 'Hunt'], ['rules', 'Rules']] as const;
const DIRECTIONS = [['', 'Every direction'], ['INBOUND', 'From the internet'], ['OUTBOUND', 'To the internet'], ['LATERAL', 'Inside the network']] as const;

/**
 * The address says what is open: `#/warden/1042` alert 1042, `#/warden/10.0.0.5` the
 * incident of a device, `rule:<name>` alerts with one cause, `kql:<question>` a hunt,
 * and the name of a tab.
 */
export function WardenPage({ isAdmin, device, onNavigate, onAskAi }: { isAdmin: boolean; device: string; onNavigate: (page: NavKey, param?: string) => void; onAskAi: (prompt?: string) => void }) {
  const [at, setAt] = useState(() => readRoute().param);
  useEffect(() => {
    const f = () => readRoute().page === 'warden' && setAt(readRoute().param);
    window.addEventListener('hashchange', f);
    return () => window.removeEventListener('hashchange', f);
  }, []);
  const tab = at.startsWith('kql:') ? 'hunt' : TABS.some(([k]) => k && k === at) ? at : '';
  const seq = /^\d+$/.test(at) ? Number(at) : 0, ip = !tab && !seq && /^[0-9a-fA-F:.]{2,45}$/.test(at) ? at : '';

  const devices = useDevices(), zones = useZones(), events = useAegisEvents(), act = useDeviceActions(), confirm = useConfirm();
  const [watched, setWatched] = useState(false);
  const load = useLoad<WardenAlertsResponse>(`/api/warden/alerts?limit=2048${watched ? '&scope_only=1' : ''}`, { on: ['alerts_updated'], every: 30, gap: 3 });
  const alerts = useMemo(() => load.data?.alerts ?? [], [load.data]);
  const [show, setShow] = useState('open');
  const [direction, setDirection] = useState('');
  const [zone, setZone] = useState(0);
  const [tactic, setTactic] = useState('');
  const [query, setQuery] = useState('');
  const [opened, setOpened] = useState<Set<string>>(new Set());
  /* On a wide screen the most urgent incident is open from the start, until somebody closes it. */
  const [first, setFirst] = useState(() => window.matchMedia('(min-width: 1371px)').matches);

  /* An alert from a link can be older than the list, or hidden by "watched only". */
  const missing = seq > 0 && load.data && !alerts.some((a) => a.seq === seq);
  const single = useLoad<WardenAlertsResponse>(missing ? `/api/warden/alerts?seq=${seq}` : '');
  const all = useMemo(() => [...alerts, ...(missing ? single.data?.alerts ?? [] : [])], [alerts, missing, single.data]);

  const asked = useMemo(() => new Set([...events.filter((e) => e.status === 0).map((e) => e.target_ip), ...(ip ? [ip] : [])]), [events, ip]);
  const hide = Boolean(load.data?.hide_doubtful), doubtful = useMemo(() => all.filter(isDoubtful).length, [all]);
  const inOpen = useMemo(() => all.filter((a) => !isClosed(a) && !(hide && isDoubtful(a))), [all, hide]);

  const shown = useMemo(() => {
    const q = query.trim().toLowerCase(), name = (x: string) => devices.byIp.get(x)?.hostname?.toLowerCase() ?? '';
    return all.filter(
      (a) =>
        (show === 'closed' ? isClosed(a) : !isClosed(a) && !(hide && isDoubtful(a)) && (show === 'open' || levelOf(a) === show)) &&
        (!direction || a.direction === direction) &&
        (!tactic || a.mitre_tactic === tactic) &&
        (!zone || devices.byIp.get(a.src_ip)?.zone_id === zone || devices.byIp.get(a.dst_ip)?.zone_id === zone) &&
        (!q || [a.sig_name, a.src_ip, a.dst_ip, String(a.dst_port), a.description, a.note, a.mitre_id, a.mitre_tactic, a.process_name, a.username, name(a.src_ip), name(a.dst_ip)].some((t) => t?.toLowerCase().includes(q))),
    );
  }, [all, show, direction, tactic, zone, query, devices, hide]);
  const items = useMemo(() => incidentsOf(shown, asked), [shown, asked]);
  const whole = useMemo(() => incidentsOf(all, asked), [all, asked]);

  /* The panel shows the whole incident, whatever the list is filtered by. */
  const chosen = useMemo<Incident | undefined>(() => {
    const test = (i: Incident) => (seq ? i.alerts.some((a) => a.seq === seq) : i.key === (ip ? `d:${ip}` : `c:${at.slice(5)}`));
    if (tab) return undefined;
    if (at) return whole.find(test) ?? items.find(test);
    return first && items[0]?.kind === 'device' ? whole.find((i) => i.key === items[0].key) ?? items[0] : undefined;
  }, [whole, items, at, seq, ip, tab, first]);
  const row = chosen && (seq && opened.has(chosen.key) ? `${chosen.key}-${seq}-${chosen.alerts.find((a) => a.seq === seq)?.index}` : items.find((i) => i.key === chosen.key)?.key ?? items.find((i) => i.alerts.some((a) => chosen.alerts.includes(a)))?.key);

  const go = (param: string) => {
    if (device) return onNavigate('warden', param);   /* the panel of the device makes room */
    replaceParam('warden', param);
    setAt(param);
  };
  const choose = (i: Incident, a?: WardenAlert) => go(a ? String(a.seq) : i.alerts.length === 1 ? String(i.alerts[0].seq) : i.kind === 'device' ? i.id : `rule:${i.id}`);

  const close = () => {
    setFirst(false);
    go('');
  };

  async function setStatus(list: WardenAlert[], status: number) {
    const todo = list.filter((a) => a.status !== status), before = todo.map((a) => a.status);
    const send = async (to: (k: number) => number) => {
      for (let k = 0; k < todo.length; k += 8) await Promise.all(todo.slice(k, k + 8).map((a, j) => api.patch(alertPath(a), { status: to(k + j) })));
    };
    if (todo.length) await act.run(() => send(() => status), `${todo.length === 1 ? todo[0].sig_name : `${todo.length} alerts`}: ${STATUS[status].toLowerCase()}${status === 3 ? '. The same from this device comes in closed from now on' : ''}`, () => void act.run(() => send((k) => before[k]), 'Undone'));
  }

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const el = e.target as HTMLElement;
      if (tab || e.ctrlKey || e.metaKey || e.altKey || el.closest('input, textarea, select, [role="menu"], [role="listbox"]') || document.querySelector('[role="dialog"], [role="alertdialog"]')) return;
      if (e.key === 'Escape' && chosen && !device) return close();
      if (!singleKeysOn()) return;
      const k = e.key.toLowerCase();
      if ((k === 'j' || k === 'k') && items.length) {
        const now = items.findIndex((i) => i.key === chosen?.key);
        choose(items[now < 0 ? 0 : Math.max(0, Math.min(items.length - 1, now + (k === 'j' ? 1 : -1)))]);
      } else if (chosen && !device && 'rcfe'.includes(k)) {
        void setStatus(seq ? chosen.alerts.filter((a) => a.seq === seq) : chosen.alerts, 'rcfe'.indexOf(k) + 1);
      } else return;
      e.preventDefault();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  });

  if (!load.data) return load.error ? <StateView kind="error" title="The alerts did not load" action={<button type="button" className="btn btn-white" onClick={load.reload}>Try again</button>}>{load.error}</StateView> : <Skeleton rows={9} />;

  const incidents = items.filter((i) => i.kind === 'device').length, closed = all.filter(isClosed).length, filtered = Boolean(direction || tactic || zone || query || show !== 'open' || watched);
  const head = show === 'closed' ? `${shown.length} closed alert${shown.length === 1 ? '' : 's'}` : incidents ? `${incidents} incident${incidents === 1 ? '' : 's'}` : shown.length ? 'No incident' : 'Nothing to do';
  const reset = () => {
    setShow('open');
    setDirection('');
    setTactic('');
    setZone(0);
    setQuery('');
    setWatched(false);
  };
  /* No incident of its own, but others aimed at it. */
  const victim = ip && !chosen ? all.filter((a) => a.dst_ip === ip).length : 0, known = devices.byIp.get(ip);
  const lost = seq > 0 && missing && (single.error || (single.data && !single.data.alerts.length));

  return (
    <div className="ward-row">
      <section className="panel ward" aria-label="WARDEN">
        <header className="ward-top">
          <h2>{tab ? TABS.find(([k]) => k === tab)![1] : head}</h2>
          {!tab && show !== 'closed' && shown.length > 0 && <p className="secondary">from {shown.length.toLocaleString('en')} alert{shown.length === 1 ? '' : 's'}</p>}
          <nav className="seg" aria-label="Parts of WARDEN">
            {TABS.map(([k, name]) => (
              <button key={k} type="button" aria-pressed={tab === k} onClick={() => onNavigate('warden', k)}>
                {name}
              </button>
            ))}
          </nav>
        </header>

        {tab === 'stories' && <Stories onShow={(x) => onNavigate('warden', x)} onAskAi={onAskAi} />}
        {tab === 'attack' && (
          <Coverage
            alerts={all}
            onAlert={(n) => onNavigate('warden', String(n))}
            onTactic={(t) => {
              reset();
              setTactic(t);
              onNavigate('warden');
            }}
          />
        )}
        {tab === 'behavior' && <Behavior isAdmin={isAdmin} onShow={(x) => onNavigate('warden', x)} />}
        {tab === 'hunt' && <Hunt query={at.startsWith('kql:') ? at.slice(4) : ''} onQuery={(q) => go(q ? `kql:${q}` : 'hunt')} />}
        {tab === 'rules' && <Rules isAdmin={isAdmin} stats={load.data.stats} onSettings={() => onNavigate('settings', 'data')} />}

        {!tab && (
          <>
            <div className="ward-tools">
              <div className="dash-chips" role="group" aria-label="Show">
                <button type="button" className="fchip" aria-pressed={show === 'open'} onClick={() => setShow('open')}>
                  All <span>{inOpen.length}</span>
                </button>
                {LEVELS.map((l) => (
                  <button key={l} type="button" className="fchip" aria-pressed={show === l} onClick={() => setShow(show === l ? 'open' : l)}>
                    <Severity level={l} />
                    <span>{inOpen.filter((a) => levelOf(a) === l).length}</span>
                  </button>
                ))}
                {(closed > 0 || show === 'closed') && (
                  <button type="button" className="fchip" aria-pressed={show === 'closed'} onClick={() => setShow(show === 'closed' ? 'open' : 'closed')} title="False alarms and resolved alerts">
                    Closed <span>{closed}</span>
                  </button>
                )}
                {(isAdmin || hide) && (
                  <button
                    type="button"
                    className="fchip"
                    aria-pressed={hide}
                    disabled={!isAdmin}
                    title="Hides alerts with little evidence, here, in the counts and in the notifications. High and critical ones always stay. What you marked yourself is under Closed."
                    onClick={() => void act.run(() => api.put('/api/warden/doubtful', { hide: !hide }), hide ? 'All alerts are shown' : `${doubtful === 1 ? 'One alert that is' : `${doubtful} alerts that are`} probably false ${doubtful === 1 ? 'is' : 'are'} hidden`).then(() => load.reload())}
                  >
                    Hide false alarms {doubtful > 0 && <span>{doubtful}</span>}
                  </button>
                )}
                <button type="button" className="fchip" aria-pressed={watched} onClick={() => setWatched(!watched)}>
                  Watched only
                </button>
                {tactic && (
                  <button type="button" className="fchip" aria-pressed="true" onClick={() => setTactic('')} aria-label={`${tactic}, remove this filter`}>
                    {tactic} <X size={13} aria-hidden="true" />
                  </button>
                )}
              </div>
              <select className="select" aria-label="Direction" value={direction} onChange={(e) => setDirection(e.target.value)}>
                {DIRECTIONS.map(([k, t]) => (
                  <option key={k} value={k}>
                    {t}
                  </option>
                ))}
              </select>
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
              <label className="dash-search">
                <Search size={15} aria-hidden="true" />
                <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search the alerts" aria-label="Search the alerts by name, device, port or note" spellCheck={false} />
              </label>
              {isAdmin && all.length > 0 && (
                <ActionMenu
                  label="More"
                  items={[
                    {
                      label: 'Delete all alerts',
                      danger: true,
                      onClick: async () => {
                        if (await confirm({ title: `Delete all ${load.data!.total} alerts?`, effects: ['All alerts, notes and their status are gone, on every screen and for everybody.', 'Blocks, muted rules and evidence files stay.', 'This cannot be undone.'], confirmLabel: 'Delete all', danger: true })) {
                          await act.run(() => api.del('/api/warden/alerts'), 'All alerts deleted');
                          go('');
                        }
                      },
                    },
                  ]}
                />
              )}
            </div>
            {lost && (
              <p className="ward-lost" role="status">
                Alert {seq} is no longer in the list. It was deleted or pushed out by newer ones.
                <button type="button" className="btn btn-sm" onClick={() => go('')}>
                  Close
                </button>
              </p>
            )}
            {ip && !chosen && (
              <p className="ward-lost" role="status">
                {known ? nameOf(known) : ip} raised no alert. {victim ? `${victim} aim${victim === 1 ? 's' : ''} at it.` : ''}
                {victim > 0 && (
                  <button
                    type="button"
                    className="btn btn-sm btn-white"
                    onClick={() => {
                      reset();
                      setQuery(ip);
                      go('');
                    }}
                  >
                    Show {victim === 1 ? 'it' : 'them'}
                  </button>
                )}
                <button type="button" className="btn btn-sm" onClick={() => go('')}>
                  Close
                </button>
              </p>
            )}
            {items.length ? (
              <Inbox items={items} chosen={row ?? ''} opened={opened} onOpened={setOpened} onChoose={choose} />
            ) : filtered ? (
              <StateView kind="empty" title="No alert matches" action={<button type="button" className="btn" onClick={reset}>Show all open alerts</button>}>
                {all.length ? `${all.length} alerts are hidden by the filter.` : 'There are no alerts at all.'}
              </StateView>
            ) : (
              <StateView kind="empty" title="No open alerts" action={hide && doubtful > 0 && isAdmin ? <button type="button" className="btn" onClick={() => void act.run(() => api.put('/api/warden/doubtful', { hide: false }), 'All alerts are shown').then(() => load.reload())}>Show the {doubtful} hidden</button> : closed > 0 && <button type="button" className="btn" onClick={() => setShow('closed')}>Show the {closed} closed</button>}>
                WARDEN has checked {load.data.stats.packets.toLocaleString('en')} packets since it started.
              </StateView>
            )}
            {load.error && <p className="ward-lost" role="alert">Not up to date: {load.error}</p>}
          </>
        )}
      </section>

      {chosen && !device && (
        <CasePanel
          key={chosen.key}
          item={chosen}
          seq={seq}
          isAdmin={isAdmin}
          onSeq={(s) => (s ? go(String(s)) : go(chosen.kind === 'device' ? chosen.id : `rule:${chosen.id}`))}
          onStatus={(l, s) => void setStatus(l, s)}
          onClose={close}
          onGo={onNavigate}
          onHunt={(q) => onNavigate('warden', `kql:${q}`)}
          onAskAi={(p) => onAskAi(p)}
        />
      )}
    </div>
  );
}
