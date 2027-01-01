import { ChevronRight } from 'lucide-react';
import { useMemo } from 'react';
import type { NavKey } from '../App';
import { useDeviceActions } from '../lib/actions';
import { api, serverNow } from '../lib/api';
import { useAegisEvents, useDevices, useInterventions, type Intervention } from '../lib/live';
import { useOpenDevice } from '../lib/openDevice';
import type { AegisEvent, SystemStatus, VisibilitySummary, WardenAlert, WardenAlertsResponse, WardenRulesInfo } from '../lib/types';
import { LOSS_PCT, SILENT_SEC, silentFor } from '../shell/SystemHealth';
import { devicesText } from './ConfirmContext';
import { Severity } from './Severity';

const ACT = { watch: 1 << 1, block: 1 << 2, limit: 1 << 3, site: 1 << 4, chain: 1 << 8 };

/** What AEGIS wants to do, as the button that does it. */
export function proposal(e: AegisEvent): { label: string; cut: boolean } {
  if (e.actions & ACT.chain) return { label: 'Run the playbook', cut: true };
  if (e.actions & ACT.block) return { label: 'Cut it off', cut: true };
  if (e.actions & ACT.site) return { label: `Block ${e.domain || 'the site'}`, cut: false };
  if (e.actions & ACT.limit) return { label: 'Limit its speed', cut: false };
  if (e.actions & ACT.watch) return { label: 'Watch it', cut: false };
  return { label: 'Approve', cut: false };
}

/** AEGIS waits for an answer. Decided here, without going to another screen. */
export function AskBox({ event: e, name, isAdmin }: { event: AegisEvent; name: string; isAdmin: boolean }) {
  const { decide } = useDeviceActions();
  const p = proposal(e);
  return (
    <div className="ask">
      <p>
        <b>AEGIS asks: {p.label[0].toLowerCase() + p.label.slice(1)}?</b> {e.detail}
      </p>
      {isAdmin ? (
        <div>
          <button type="button" className="btn btn-white btn-sm" onClick={() => void decide(e.id, true, p.cut, name)}>
            {p.label}
          </button>
          <button type="button" className="btn btn-sm" onClick={() => void decide(e.id, false, false, name)}>
            Reject
          </button>
        </div>
      ) : (
        <p>An admin has to decide.</p>
      )}
    </div>
  );
}

export function minutesLeft(until: number): string {
  if (!until) return 'until somebody ends it';
  const m = Math.ceil((until - serverNow()) / 60);
  return m <= 1 ? 'about a minute left' : m < 90 ? `${m} minutes left` : `${Math.round(m / 60)} hours left`;
}

const minutes = (sec: number) => `${Math.round(sec / 60)} minutes`;

interface Case {
  ip: string;
  alerts: WardenAlert[];
  critical: number;
  asks: AegisEvent[];
  running?: Intervention;
}

const MAX = 8;

/** One entry per device, the one that still does harm first. Then what keeps Ashwire from seeing more. */
export function NeedsNow({
  alerts,
  failed,
  status,
  coverage,
  rules,
  isAdmin,
  onGo,
}: {
  alerts?: WardenAlertsResponse;
  failed?: string;
  status: SystemStatus | null;
  coverage?: VisibilitySummary;
  rules?: WardenRulesInfo;
  isAdmin: boolean;
  onGo: (page: NavKey, param?: string) => void;
}) {
  const devices = useDevices(), events = useAegisEvents(), running = useInterventions();
  const open = useOpenDevice(), act = useDeviceActions();
  const name = (ip: string) => devices.byIp.get(ip)?.hostname || ip;

  const cases = useMemo(() => {
    const map = new Map<string, Case>();
    const of = (ip: string) => {
      let c = map.get(ip);
      if (!c) map.set(ip, (c = { ip, alerts: [], critical: 0, asks: [], running: running.find((r) => r.ip === ip && r.cut) }));
      return c;
    };
    for (const a of alerts?.alerts ?? []) {
      if (a.status === 3 || !/^(critical|high)$/i.test(a.severity)) continue;
      const c = of(a.src_ip);
      c.alerts.push(a);
      if (/^critical$/i.test(a.severity)) c.critical++;
    }
    for (const e of events) if (e.status === 0) of(e.target_ip).asks.push(e);
    const weight = (c: Case) => (c.critical ? (c.running ? 2 : 4) : c.asks.length ? 3 : c.running ? 0 : 1);
    return [...map.values()].sort((a, b) => weight(b) - weight(a) || b.critical - a.critical || b.alerts.length - a.alerts.length);
  }, [alerts, events, running]);

  const setup: Array<{ key: string; title: string; text: string; go?: [string, () => void] }> = [];
  if (status && status.capture_mode === 0 && !status.demo_mode)
    setup.push({ key: 'start', title: 'Monitoring is stopped', text: `No traffic is inspected. ${isAdmin ? 'Start it at the top of the page.' : 'An admin can start it.'}` });
  const cap = status && !status.demo_mode && status.capture_mode === 2 ? status.capture : undefined;
  if (cap?.state === 'lost')
    setup.push({ key: 'lost', title: 'Ashwire sees no traffic', text: `${status!.local_iface || 'The network card'}: ${cap.error}. It is opened again as soon as it is back.` });
  else if (cap && cap.last_frame_ts > 0 && silentFor(status!) > SILENT_SEC)
    setup.push({ key: 'silent', title: 'The network is silent', text: `No packet from another device for ${minutes(silentFor(status!))}. Check the cable and the mirror port of the switch.` });
  if (cap && cap.drop_pct >= LOSS_PCT)
    setup.push({ key: 'loss', title: `${cap.drop_pct.toFixed(1)} % of the packets are lost`, text: 'More arrives than Ashwire can inspect. An attack can be among what is lost.' });
  if (devices.list.length > 1 && !devices.list.some((d) => d.watched))
    setup.push({ key: 'watch', title: 'Choose the devices to watch', text: 'WARDEN raises alerts for watched devices only. Select them in the list and choose Watch.' });
  if (!devices.blockReady && !status?.demo_mode)
    setup.push({ key: 'rights', title: 'Devices cannot be cut off', text: 'Ashwire has no direct access to the network card. The installed service has it; started by hand, it needs root.' });
  const unseen = coverage?.unmonitored_devices ?? 0;
  if (unseen > 0 && devices.list.length > 1)
    setup.push({ key: 'seen', title: `The traffic of ${devicesText(unseen)} is not visible`, text: 'A mirror port, an agent or the router can show it.', go: ['Add a source', () => onGo('sensors')] });
  const lists = (rules?.feeds ?? []).filter((x) => x.state === 'failed');
  if (lists.length)
    setup.push({ key: 'lists', title: `${lists.length === 1 ? 'A threat list' : `${lists.length} threat lists`} could not be updated`, text: `${lists.map((x) => x.name).join(', ')}. The last version stays in use.`, go: ['Open WARDEN', () => onGo('warden')] });

  const o = alerts?.open, gw = status?.gateway;
  const answer = (isRouter: boolean) =>
    act.run(() => api.post('/api/warden/gateway', { mac: gw!.new_mac, is_router: isRouter }), isRouter ? 'The new router is trusted' : 'The old router stays the trusted one');
  return (
    <section className="panel needs" aria-label="Needs you now">
      <header>
        <h2>Needs you now</h2>
        {o && (
          <button type="button" className="needs-all" onClick={() => onGo('warden')}>
            <span className="kpi-value">{o.total}</span> open alert{o.total === 1 ? '' : 's'}
            <ChevronRight size={14} aria-hidden="true" />
          </button>
        )}
      </header>
      <div className="needs-list">
        {failed && !alerts && (
          <p className="needs-none" role="alert">
            The alerts did not load. {failed}
          </p>
        )}
        {gw && gw.state !== 'ok' && (
          <article className="need">
            <div className="ask">
              <p>
                <b>Is this your router?</b> {gw.ip} {gw.state === 'adopted' ? 'has another MAC address than last time' : 'suddenly answers from another device'}: {gw.new_mac} instead of {gw.trusted_mac}. After a change of the router that is right. Otherwise somebody
                is reading along.
              </p>
              {isAdmin ? (
                <div>
                  <button type="button" className="btn btn-white btn-sm" onClick={() => void answer(true)}>
                    Yes, trust it
                  </button>
                  <button type="button" className="btn btn-sm" onClick={() => void answer(false)}>
                    No, keep the old one
                  </button>
                </div>
              ) : (
                <p>An admin has to decide.</p>
              )}
            </div>
          </article>
        )}
        {cases.slice(0, MAX).map((c) => {
          const high = c.alerts.length - c.critical;
          const sigs = [...new Set(c.alerts.map((a) => a.sig_name))];
          return (
            <article key={c.ip} className="need" data-done={Boolean(c.running) && !c.asks.length}>
              <button type="button" className="need-main" onClick={() => open(c.ip, c.alerts.length ? 'alerts' : 'overview')}>
                <Severity level={c.critical ? 'critical' : c.alerts.length ? 'high' : 'medium'} word={false} />
                <span>
                  <b>{name(c.ip)}</b>
                  {c.alerts.length > 0 && (
                    <small>
                      {[c.critical && `${c.critical} critical`, high && `${high} high`].filter(Boolean).join(', ')}: {sigs.slice(0, 2).join(', ')}
                      {sigs.length > 2 && ` and ${sigs.length - 2} more`}
                    </small>
                  )}
                  {c.running && (
                    <small className="need-now">
                      {c.running.what[0].toUpperCase() + c.running.what.slice(1)}, {minutesLeft(c.running.until)}
                    </small>
                  )}
                </span>
                {c.alerts[0] && <time>{c.alerts[0].timestamp.slice(0, 5)}</time>}
              </button>
              {c.asks.slice(0, 2).map((e) => (
                <AskBox key={e.id} event={e} name={name(c.ip)} isAdmin={isAdmin} />
              ))}
              {c.asks.length > 2 && (
                <button type="button" className="btn btn-ghost btn-sm" onClick={() => onGo('aegis', 'activity')}>
                  {c.asks.length - 2} more questions in AEGIS
                </button>
              )}
            </article>
          );
        })}
        {cases.length > MAX && (
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => onGo('warden')}>
            {cases.length - MAX} more devices in WARDEN
          </button>
        )}
        {alerts && cases.length === 0 && (!gw || gw.state === 'ok') && (
          <p className="needs-none">
            <b>Nothing needs an answer</b>
            {o && o.total > 0 ? `${o.total} medium and low alerts are in WARDEN.` : 'No open alerts.'}
          </p>
        )}
        {setup.map((s) => (
          <article key={s.key} className="need need-setup">
            <b>{s.title}</b>
            <small>{s.text}</small>
            {s.go && (
              <button type="button" className="btn btn-sm" onClick={s.go[1]}>
                {s.go[0]}
              </button>
            )}
          </article>
        ))}
        {(o?.total ?? 0) > (alerts?.alerts.length ?? 0) && <p className="needs-none">Summed up from the {alerts!.alerts.length} most urgent alerts.</p>}
      </div>
    </section>
  );
}
