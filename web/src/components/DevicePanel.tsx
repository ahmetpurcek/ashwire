import * as Tabs from '@radix-ui/react-tabs';
import { Undo2, X } from 'lucide-react';
import { Component, Suspense, lazy, useEffect, useRef, useState, type ReactNode } from 'react';
import type { NavKey } from '../App';
import { useDeviceActions } from '../lib/actions';
import { api } from '../lib/api';
import { KIND_NAME, SEEN_BY, isFixed, isOwn, kindOf, measured, nameOf, pictureOf } from '../lib/device';
import { formatRate, formatSince, formatUnixTime } from '../lib/format';
import { placeOf, useAegisEvents, useDevices, useInterventions, useZones } from '../lib/live';
import type { DeviceTab } from '../lib/openDevice';
import type { AgentExecItem, AgentHost, DeviceHistory, DeviceItem, DossierSummary, SystemStatus, WardenAlertsResponse } from '../lib/types';
import { useLoad } from '../lib/useLoad';
import { ActionMenu, type MenuAction } from './ActionMenu';
import { useConfirm } from './ConfirmContext';
import { AlertsTab, HistoryTab, PacketsTab, PolicyTab, PortsTab, ReportTab, alertsOf, directionOf } from './DeviceTabs';
import { RiskBar, riskLevel } from './DeviceTable';
import { AskBox, minutesLeft } from './NeedsNow';
import { PolicyDialog } from './PolicyDialog';
import { Severity } from './Severity';

const DeviceHero = lazy(() => import('../scene/DeviceHero'));

/** The picture stays when the 3D part cannot load. */
class Quiet extends Component<{ children: ReactNode }, { bad: boolean }> {
  state = { bad: false };
  static getDerivedStateFromError = () => ({ bad: true });
  render = () => (this.state.bad ? null : this.props.children);
}

const TABS: Array<[DeviceTab, string]> = [
  ['overview', 'Overview'],
  ['alerts', 'Alerts'],
  ['packets', 'Packets'],
  ['ports', 'Ports'],
  ['policy', 'Policy'],
  ['history', 'History'],
  ['report', 'Report'],
];

export function Hero({ d }: { d: DeviceItem }) {
  const [ready, setReady] = useState(false);
  return (
    <div className="dv-hero" data-ready={ready}>
      <img src={pictureOf(d)} alt="" width={112} height={112} />
      <Quiet>
        <Suspense fallback={null}>
          <DeviceHero kind={kindOf(d)} attack={d.attack_score ?? 0} measured={measured(d)} onReady={() => setReady(true)} />
        </Suspense>
      </Quiet>
    </div>
  );
}

/** Everything about one device and everything that can be done with it, next to any screen. */
export function DevicePanel({
  ip,
  tab,
  onTab,
  status,
  isAdmin,
  onClose,
  onGo,
  onAskAi,
}: {
  ip: string;
  tab: DeviceTab;
  onTab: (t: DeviceTab) => void;
  status: SystemStatus | null;
  isAdmin: boolean;
  onClose: () => void;
  onGo: (page: NavKey, param?: string) => void;
  onAskAi: (prompt: string) => void;
}) {
  const devices = useDevices(), zones = useZones(), events = useAegisEvents();
  const running = useInterventions().filter((i) => i.ip === ip);
  const act = useDeviceActions();
  const confirm = useConfirm();
  const [policy, setPolicy] = useState<{ kind: 'site' | 'limit'; site?: string } | null>(null);
  const root = useRef<HTMLElement>(null);

  const found = devices.byIp.get(ip), cut = devices.blocked.find((b) => b.ip === ip);
  const d: DeviceItem = found ?? {
    ip, mac: cut?.mac ?? '', hostname: '', vendor: '', type: '', is_gateway: false, is_local: false, risk: 0, risk_label: 'NOT MEASURED',
    watched: false, arp_blocked: Boolean(cut), visibility: 'absent', scope_mode: '',
  };
  const name = nameOf(d), fixed = isFixed(d);

  const enc = encodeURIComponent(ip);
  const history = useLoad<DeviceHistory>(`/api/devices/${enc}/history`, { on: ['sonar_progress'] });
  const report = useLoad<DossierSummary>(`/api/dossier/summary?ip=${enc}`, { every: 60 });
  const alerts = useLoad<WardenAlertsResponse>(`/api/warden/alerts?q=${enc}&limit=200&sort=urgency`, { on: ['alerts_updated'], every: 30 });
  const agent = useLoad<{ agents: AgentHost[] }>('/api/sensors/agents', { every: 60 }).data?.agents.find((a) => a.ip === ip || a.reported_ip === ip || (d.mac && a.mac?.toLowerCase() === d.mac.toLowerCase()));
  const started = (useLoad<{ events: AgentExecItem[] }>(agent ? '/api/sensors/agents/events' : '', { every: 30 }).data?.events ?? [])
    .filter((e) => e.agent_ip === agent?.ip || e.hostname === agent?.hostname)
    .sort((a, b) => Number(b.suspicious) - Number(a.suspicious) || b.ts - a.ts);
  const host = report.data?.hosts.find((h) => h.ip === ip);
  const mine = alertsOf(alerts.data?.alerts, ip);
  const asks = events.filter((e) => e.status === 0 && e.target_ip === ip);

  /* The keyboard goes to the panel when it opens, and back to where it was. */
  useEffect(() => {
    const before = document.activeElement as HTMLElement | null;
    root.current?.focus({ preventScroll: true });
    return () => {
      if (before?.isConnected && (document.activeElement === document.body || !document.activeElement)) before.focus({ preventScroll: true });
    };
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !e.defaultPrevented && !document.querySelector('[role="dialog"], [popover]:popover-open')) onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  async function scanPorts() {
    if (
      !(await confirm({
        title: `Scan the ports of ${name}?`,
        effects: ['SONAR asks for the 100 most used ports, finds out what runs there and compares it with known weaknesses.', 'Printers and old devices can react badly to a scan.'],
        confirmLabel: 'Scan the ports',
      }))
    )
      return;
    if (await act.run(() => api.post('/api/sonar/scan', { targets: ip, ports: 'top100', audit: true, service_detect: true }), `Scanning ${name}`)) onTab('ports');
  }

  async function playbook() {
    if (
      !(await confirm({
        title: `Run the playbook on ${name}?`,
        effects: [
          'Its last packets are saved as evidence.',
          'SONAR scans its ports, unless a scan runs already.',
          'If SONAR already knows a weakness rated 9.0 or higher, or one that is used in attacks, the device is cut off from the internet. Undo stays at the bottom of every screen.',
          'The result goes to your notification channels.',
        ],
        confirmLabel: 'Run the playbook',
        danger: true,
      }))
    )
      return;
    await act.run(async () => {
      const r = await api.post<{ summary: string }>('/api/aegis/playbook-chain', { target_ip: ip, reason: 'Started by hand' });
      return r;
    }, `The playbook ran on ${name}. AEGIS lists what it did`);
  }

  const more: MenuAction[] = [
    ...(isAdmin && found
      ? [
          { label: d.watched ? 'Stop watching' : 'Watch', onClick: () => void act.watch([d], !d.watched, status) },
          ...(fixed ? [] : [{ label: d.redirected ? 'Stop redirecting' : 'Redirect its traffic', onClick: () => void act.redirect(d, !d.redirected) }]),
          ...(fixed ? [] : [d.port_closed ? { label: 'Open its switch port', onClick: () => void act.openPort(ip, name) } : { label: 'Close its switch port', onClick: () => void act.closePort(d) }]),
          ...(isOwn(d) ? [] : [{ label: d.hands_off ? 'Allow actions again' : 'Never touch this device', onClick: () => void act.handsOff(d, !d.hands_off) }]),
          ...(fixed ? [] : [{ label: 'Run the playbook', onClick: () => void playbook() }]),
        ]
      : []),
    { label: 'Ask the AI Analyst', onClick: () => onAskAi(`What is going on with ${name} (${ip})? Sum up its alerts, open ports and risk, and say what to do first.`) },
    { label: 'Open in WARDEN', onClick: () => onGo('warden', ip) },
    { label: 'Open in SIPHON', onClick: () => onGo('siphon', `ip == ${ip}`) },
    { label: 'Open in SONAR', onClick: () => onGo('sonar', ip) },
    { label: 'Open in DOSSIER', onClick: () => onGo('dossier', ip) },
  ];

  const level = measured(d) ? riskLevel(d.risk) : '';
  const what = found
    ? d.is_gateway ? 'The router of this network' : d.is_local ? 'The computer Ashwire runs on' : [KIND_NAME[kindOf(d)], d.vendor].filter(Boolean).join(', ')
    : cut ? 'Cut off, and not on the network now' : 'Not a device on this network now';

  const facts: Array<[string, ReactNode]> = [
    ['Address', [ip, ...(d.ipv6 ?? [])].join(', ')],
    ['MAC', d.mac],
    ['Model', d.model],
    ['System', host?.os_guess || d.passive_os_hint],
    [
      'Place',
      found && zones.length > 0 && (isAdmin && d.mac ? (
        <select className="select" aria-label="Place" value={d.zone_by_hand ? d.zone_id : 0} onChange={(e) => void act.assign([d], Number(e.target.value), placeOf(zones.find((z) => z.id === Number(e.target.value))))}>
          <option value={0}>{d.zone_id && !d.zone_by_hand ? `${placeOf(zones.find((z) => z.id === d.zone_id))} (by address)` : 'By address range'}</option>
          {zones.map((z) => (
            <option key={z.id} value={z.id}>
              {placeOf(z)}
            </option>
          ))}
        </select>
      ) : placeOf(zones.find((z) => z.id === d.zone_id)) || 'None'),
    ],
    ['Traffic', found && `${formatRate(d.bps_in)} in, ${formatRate(d.bps_out)} out`],
    ['Seen by', SEEN_BY[d.visibility]?.[1]],
    ['Agent', agent && `${agent.connected ? 'Connected' : 'Not connected'}, ${agent.os}. ${agent.active_conns} connections, ${agent.listen_ports} listening ports${agent.cert_cn ? `. Certificate ${agent.cert_cn}` : ''}`],
    ['WARDEN', found && (d.watched ? 'Watched' : 'Not watched, so it raises no alerts')],
    ['Announces', d.passive_services],
    ['Switch', [d.switch_name, d.switch_port].filter(Boolean).join(', port ')],
    ['First seen', history.data?.first_seen ? formatUnixTime(history.data.first_seen) : ''],
    ['Last seen', history.data?.last_seen ? `${formatSince(history.data.last_seen)} ago` : ''],
  ];

  return (
    <aside ref={root} className="dv panel" tabIndex={-1} aria-label={`Device ${name}`}>
      <button type="button" className="btn btn-icon dv-close" onClick={onClose} aria-label="Close the device panel" title="Close (Esc)">
        <X size={16} aria-hidden="true" />
      </button>

      <Tabs.Root className="dv-tabs" value={tab} onValueChange={(v) => onTab(v as DeviceTab)}>
        <header className="dv-head">
          {tab !== 'overview' && <img className="dev-pic" src={pictureOf(d)} alt="" width={44} height={44} />}
          <div>
            <h2 className="truncate">{name}</h2>
            <small className="truncate">{what}</small>
          </div>
        </header>
        <Tabs.List className="dv-list" aria-label={`About ${name}`}>
          {TABS.map(([key, label]) => (
            <Tabs.Trigger key={key} value={key}>
              {label}
              {key === 'alerts' && mine.length > 0 && <span>{mine.length}</span>}
            </Tabs.Trigger>
          ))}
        </Tabs.List>

        <div className="dv-body" key={`${ip}-${tab}`}>
          {running.map((i) => (
            <div key={i.key} className="dv-run">
              <p>
                <b>{i.what[0].toUpperCase() + i.what.slice(1)}</b>
                <small>{minutesLeft(i.until)}</small>
              </p>
              {isAdmin && i.cut && i.eventId !== undefined && i.until > 0 && (
                <button type="button" className="btn btn-sm" onClick={() => void act.keepBlocked(i)}>
                  Keep blocked
                </button>
              )}
              {isAdmin && (
                <button type="button" className="btn btn-sm btn-white" onClick={() => void act.undo(i)}>
                  <Undo2 size={14} aria-hidden="true" />
                  Undo
                </button>
              )}
            </div>
          ))}
          {(tab === 'overview' || tab === 'alerts') && asks.map((e) => (
            <AskBox key={e.id} event={e} name={name} isAdmin={isAdmin} />
          ))}

          <Tabs.Content value="overview">
            {d.arp_blocked && (d.ipv6 ?? []).length > 0 && <p className="dv-warn">The block works on IPv4 only. This device also has IPv6 addresses and can still use the network over them.</p>}
            {found && <Hero d={d} />}
            {found && (
              <section className="dv-risk">
                {measured(d) ? (
                  <>
                    <div>
                      <b className="dv-score">{d.risk}</b>
                      <span>
                        <b>{level && <Severity level={level} word={false} />} {level ? level[0].toUpperCase() + level.slice(1) : 'Low'} risk</b>
                        <small>of 100</small>
                      </span>
                    </div>
                    <RiskBar d={d} />
                    <ul>
                      <li>
                        <i /> Behaviour <b>{d.risk_warden ?? 0}</b> of 65
                      </li>
                      <li>
                        <i /> Ports and CVEs <b>{d.risk_sonar ?? 0}</b> of 35
                      </li>
                    </ul>
                    {host && !host.port_scanned && <p>Its ports were not scanned yet, so the risk can be higher.</p>}
                  </>
                ) : (
                  <p>
                    <b>Risk not measured.</b> Its ports were not scanned and none of its traffic was seen. That does not mean it is safe.
                  </p>
                )}
              </section>
            )}
            {mine.length > 0 && (
              <section>
                <h3>Latest alerts</h3>
                {mine.slice(0, 3).map((a) => (
                  <button key={a.seq} type="button" className="dv-alert" onClick={() => onTab('alerts')}>
                    <Severity level={a.severity} word={false} />
                    <span>
                      {a.sig_name}
                      <small>{directionOf(a, ip, (x) => devices.byIp.get(x)?.hostname || x)}</small>
                    </span>
                    <time>{a.timestamp.slice(0, 5)}</time>
                  </button>
                ))}
              </section>
            )}
            {started.length > 0 && (
              <section>
                <h3>Programs it started</h3>
                {started.slice(0, 6).map((e, i) => (
                  <p key={i} className="dv-line" title={e.cmdline}>
                    <span>
                      <b>{e.proc}</b> {e.user && `by ${e.user}`}
                      {e.suspicious && <b className="tag">Suspicious</b>}
                    </span>
                    <span>{formatSince(e.ts)} ago</span>
                  </p>
                ))}
              </section>
            )}
            <dl className="dv-facts">
              {facts.map(([k, v]) => v && (
                <div key={k}>
                  <dt>{k}</dt>
                  <dd>{v}</dd>
                </div>
              ))}
            </dl>
          </Tabs.Content>
          <Tabs.Content value="alerts">
            <AlertsTab ip={ip} name={name} alerts={mine} state={alerts} onGo={onGo} />
          </Tabs.Content>
          <Tabs.Content value="packets">
            <PacketsTab ip={ip} onGo={onGo} />
          </Tabs.Content>
          <Tabs.Content value="ports">
            <PortsTab ip={ip} name={name} isAdmin={isAdmin} onScan={() => void scanPorts()} />
          </Tabs.Content>
          <Tabs.Content value="policy">
            <PolicyTab d={d} known={Boolean(found)} isAdmin={isAdmin} status={status} onPolicy={(kind, site) => setPolicy({ kind, site })} onGo={onGo} />
          </Tabs.Content>
          <Tabs.Content value="history">
            <HistoryTab ip={ip} state={history} />
          </Tabs.Content>
          <Tabs.Content value="report">
            <ReportTab d={d} state={report} host={host} isAdmin={isAdmin} onGo={onGo} />
          </Tabs.Content>
        </div>
      </Tabs.Root>

      <footer className="dv-foot">
        {isAdmin && !fixed && (found || cut) && (
          <>
            {d.arp_blocked ? (
              !running.some((i) => i.cut) && (
                <button type="button" className="btn btn-white" onClick={() => void act.unblock(ip, d.mac, name)}>
                  Put it back
                </button>
              )
            ) : (
              <button type="button" className="btn btn-white" onClick={() => void act.block(d)}>
                Block
              </button>
            )}
            {found && (
              <>
                <button type="button" className="btn" onClick={() => setPolicy({ kind: 'limit' })}>
                  Limit speed
                </button>
                <button type="button" className="btn" onClick={() => setPolicy({ kind: 'site' })}>
                  Block a site
                </button>
              </>
            )}
          </>
        )}
        {isAdmin && found && (
          <button type="button" className="btn" onClick={() => void scanPorts()}>
            Scan ports
          </button>
        )}
        <ActionMenu label={`More for ${name}`} items={more} />
      </footer>

      {policy && <PolicyDialog kind={policy.kind} site={policy.site} devices={[d]} onClose={() => setPolicy(null)} />}
    </aside>
  );
}
