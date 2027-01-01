import * as Switch from '@radix-ui/react-switch';
import { useEffect, useState } from 'react';
import type { NavKey } from '../App';
import { useDeviceActions } from '../lib/actions';
import { api } from '../lib/api';
import { isFixed, nameOf } from '../lib/device';
import { formatBytes, formatSince, formatUnixTime } from '../lib/format';
import { useAegisEvents, useDevices } from '../lib/live';
import { useOpenDevice } from '../lib/openDevice';
import type {
  ArbiterObservation, ArbiterRateLimit, ArbiterRule, DeviceHistory, DeviceItem, DossierHostItem, DossierSummary, SonarAuditFinding, SonarTargetDetail,
  SystemStatus, WardenAlert, WardenBehaviorResponse,
} from '../lib/types';
import { LIMIT_TEXT, byDanger, isSure, plain, type Weakness } from '../lib/scans';
import { useLoad } from '../lib/useLoad';
import { proposal } from './NeedsNow';
import { useToast } from './ToastContext';
import { Severity } from './Severity';

type Go = (page: NavKey, param?: string) => void;
interface Loaded<T> {
  data?: T;
  error?: string;
  loading: boolean;
}

/** Loading, a failure or an empty answer, each in its own words. */
function Note({ of, empty, children }: { of: Loaded<unknown>; empty: boolean; children: React.ReactNode }) {
  if (of.loading) return <p className="dv-note">Loading</p>;
  if (of.error && !of.data) return <p className="dv-note" role="alert">This did not load. {of.error}</p>;
  return empty ? <p className="dv-note">{children}</p> : null;
}

/** The search also finds 10.0.0.10 for 10.0.0.1. */
export const alertsOf = (all: WardenAlert[] | undefined, ip: string) => (all ?? []).filter((a) => a.src_ip === ip || a.dst_ip === ip);

/** "To nas-vault-01, port 445", seen from this device */
export const directionOf = (a: WardenAlert, ip: string, name: (ip: string) => string) =>
  a.src_ip === ip ? `To ${name(a.dst_ip)}${a.dst_port ? `, port ${a.dst_port}` : ''}` : `From ${name(a.src_ip)}`;

/** An address, as a name when it is known, that opens the panel of that device. */
function Peer({ ip }: { ip: string }) {
  const open = useOpenDevice(), d = useDevices().byIp.get(ip);
  return d ? (
    <button type="button" className="link" onClick={() => open(ip)} title={ip}>
      {nameOf(d)}
    </button>
  ) : (
    <span>{ip}</span>
  );
}

export function AlertsTab({ ip, name, alerts, state, onGo }: { ip: string; name: string; alerts: WardenAlert[]; state: Loaded<unknown>; onGo: Go }) {
  const { push } = useToast();
  const { byIp } = useDevices();
  const behaviour = useLoad<WardenBehaviorResponse>('/api/warden/behavior', { every: 60 });
  const [summary, setSummary] = useState('');
  const [busy, setBusy] = useState(false);
  const p = behaviour.data?.profiles.find((x) => x.host_ip === ip);
  const beacons = behaviour.data?.beacons.filter((b) => b.src_ip === ip) ?? [];

  async function sumUp() {
    setBusy(true);
    try {
      const r = await api.post<{ summary: string }>('/api/ai/summarize-story', { ip, lang: 'en', max_alerts: 50 });
      setSummary(r.summary);
    } catch (e) {
      push(e instanceof Error ? e.message : 'The summary did not work', 'error');
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <Note of={state} empty={!alerts.length}>
        WARDEN has no alert that names {name}.
      </Note>
      {alerts.map((a) => (
        <details key={a.seq} className="dv-item" data-done={a.status === 3}>
          <summary>
            <Severity level={a.severity} word={false} />
            <span>
              <b>{a.sig_name}</b>
              <small>
                {a.status === 3 && 'False alarm. '}
                {directionOf(a, ip, (x) => byIp.get(x)?.hostname || x)}
              </small>
            </span>
            <time>{a.timestamp.slice(0, 5)}</time>
          </summary>
          <p>{a.description}</p>
          <p className="secondary">
            {a.mitre_tactic && `${a.mitre_tactic}${a.mitre_id && ` (${a.mitre_id})`}. `}
            {a.confidence}% sure.{a.process_name && ` Program: ${a.process_name}.`}
            {a.note && ` Note: ${a.note}`}
          </p>
          <button type="button" className="btn btn-sm" onClick={() => onGo('warden', String(a.seq))}>
            Evidence in WARDEN
          </button>
        </details>
      ))}
      {alerts.length > 1 && (
        <section>
          {summary ? (
            <>
              <h3>Summary</h3>
              <p className="dv-summary">{summary}</p>
            </>
          ) : (
            <button type="button" className="btn btn-sm" disabled={busy} onClick={() => void sumUp()}>
              {busy ? 'Summing up' : 'Sum up these alerts'}
            </button>
          )}
        </section>
      )}
      {beacons.length > 0 && (
        <section>
          <h3>Calls out at regular times</h3>
          {beacons.map((b) => (
            <p key={`${b.dst_ip}-${b.dst_port}`} className="dv-line">
              <b className="truncate">{b.domain || b.dst_ip}</b>
              <span>
                every {Math.round(b.median_sec)} s, {b.samples} times
              </span>
            </p>
          ))}
        </section>
      )}
      <section>
        <h3>Normal behaviour</h3>
        {p ? (
          <p className="secondary">
            {p.baseline_ready ? 'Learned' : 'Still learning'}, {formatSince(p.first_seen)} so far. It talks to {p.edge_count} other device{p.edge_count === 1 ? '' : 's'}
            {p.countries && `, reaches ${p.countries}`}
            {p.procs && `, runs ${p.procs}`}.{p.upload_count > 0 && ` A usual upload is ${formatBytes(p.upload_mean)}.`}
          </p>
        ) : (
          <Note of={behaviour} empty>
            WARDEN has not seen enough of it to know what is normal.
          </Note>
        )}
      </section>
    </>
  );
}

interface Conversation {
  ip_a: string;
  ip_b: string;
  proto: string;
  top_app: string;
  top_port: number;
  total_pkts: number;
  total_bytes: number;
}
interface Packet {
  num: number;
  ts: number;
  src_ip: string;
  dst_ip: string;
  protocol: string;
  length: number;
  info: string;
}

export function PacketsTab({ ip, onGo }: { ip: string; onGo: Go }) {
  const talks = useLoad<{ conversations: Conversation[] }>(`/api/siphon/conversations?ip=${encodeURIComponent(ip)}`, { every: 10 });
  const packets = useLoad<{ packets: Packet[]; matched: number }>(`/api/siphon/packets?limit=25&filter=${encodeURIComponent(`ip == ${ip}`)}`, { every: 5 });
  const list = [...(talks.data?.conversations ?? [])].sort((a, b) => b.total_bytes - a.total_bytes);
  const last = [...(packets.data?.packets ?? [])].reverse();
  return (
    <>
      <section>
        <h3>Talks to</h3>
        <Note of={talks} empty={!list.length}>
          No packets of it are held right now.
        </Note>
        {list.slice(0, 12).map((c) => {
          const peer = c.ip_a === ip ? c.ip_b : c.ip_a;
          return (
            <p key={`${c.ip_a}${c.ip_b}${c.proto}`} className="dv-line">
              <Peer ip={peer} />
              <span>
                {c.top_app || c.proto} {c.top_port || ''}
              </span>
              <span>{formatBytes(c.total_bytes)}</span>
            </p>
          );
        })}
      </section>
      <section>
        <h3>Last packets{packets.data && packets.data.matched > last.length ? `, ${last.length} of ${packets.data.matched}` : ''}</h3>
        <Note of={packets} empty={!last.length}>
          None. Ashwire only sees packets of devices whose traffic reaches it.
        </Note>
        {last.map((p) => (
          <p key={p.num} className="dv-packet">
            <time>{new Date(p.ts * 1000).toLocaleTimeString('en-GB')}</time>
            <b>{p.protocol}</b>
            <span className="truncate" title={p.info}>
              {p.src_ip === ip ? `to ${p.dst_ip}` : `from ${p.src_ip}`} {p.info}
            </span>
          </p>
        ))}
        {last.length > 0 && (
          <button type="button" className="btn btn-sm" onClick={() => onGo('siphon', `ip == ${ip}`)}>
            All of them in SIPHON
          </button>
        )}
      </section>
    </>
  );
}

/** One known weakness: how bad, how likely, what to do. */
function WeaknessItem({ v }: { v: Weakness }) {
  return (
    <div className="dv-cve">
      <p>
        <Severity level={v.severity} word={false} /> <b>{v.cve}</b> rated {v.cvss.toFixed(1)}
        {v.epss > 0 && `, ${v.epss < 0.01 ? 'under 1' : Math.round(v.epss * 100)}% likely in 30 days`}
        {v.kev && <b className="tag">Used in attacks</b>}
      </p>
      <p>{plain(v)}</p>
      {v.recommendation && <p className="secondary">{v.recommendation}</p>}
      {(!isSure(v) || v.affected_range) && (
        <p className="secondary">
          {v.affected_range && `Affects ${v.affected_range.replace(/\|\|/g, ' or ').replace(/,/g, ' and ')}. `}
          {!isSure(v) && 'Perhaps patched already without a new version number.'}
        </p>
      )}
    </div>
  );
}

export function PortsTab({ ip, name, isAdmin, onScan }: { ip: string; name: string; isAdmin: boolean; onScan: () => void }) {
  const r = useLoad<SonarTargetDetail>(`/api/sonar/results?ip=${encodeURIComponent(ip)}`, { on: ['sonar_progress'] });
  const audit = useLoad<{ findings: SonarAuditFinding[] }>('/api/sonar/findings', { on: ['sonar_progress'] });
  const findings = audit.data?.findings.filter((f) => f.target_ip === ip) ?? [];
  const open = (r.data?.ports ?? []).filter((p) => /open/i.test(p.status)), rest = (r.data?.ports ?? []).filter((p) => !/open/i.test(p.status));

  if (r.status === 404 && !r.data)
    return (
      <div className="dv-note">
        <p>The ports of {name} were never scanned, so its weaknesses are not known.</p>
        {isAdmin && (
          <button type="button" className="btn btn-white" onClick={onScan}>
            Scan ports
          </button>
        )}
      </div>
    );
  return (
    <>
      <Note of={r} empty={!open.length}>
        {r.data?.is_scanning ? 'The scan runs. Open ports appear here.' : `No open port among the ${r.data?.total_target_ports || ''} that were asked for.`}
      </Note>
      {r.data && open.length > 0 && (
        <p className="secondary">
          {open.length} open of {r.data.total_target_ports}
          {r.data.total_vulns > 0 && `, ${r.data.total_vulns} known weaknesses, the worst rated ${r.data.max_cvss.toFixed(1)}`}
          {r.data.is_scanning && '. The scan still runs'}
          {r.data.os_guess && `. ${r.data.os_guess}, ${r.data.os_confidence}% sure`}
        </p>
      )}
      {(r.data?.limits ?? []).map((l) => (
        <p key={l} className="dv-warn">
          {LIMIT_TEXT[l]}
        </p>
      ))}
      {r.data?.cancelled && <p className="dv-warn">The scan was stopped after {r.data.total_scanned} ports. The others are not known.</p>}
      {(r.data?.results_overflow ?? 0) > 0 && <p className="dv-warn">{r.data!.results_overflow} more ports answered than can be kept. Scan smaller ranges to see them.</p>}
      {open.map((p) => {
        const worst = [...p.vulns].sort(byDanger);
        return (
          <details key={p.port} className="dv-item">
            <summary>
              <b className="dv-port">{p.port}</b>
              <span>
                <b>{[p.product || p.service || 'Unknown service', p.version].filter(Boolean).join(' ')}</b>
                <small>
                  {p.service}
                  {p.is_ssl && ', encrypted'}
                  {worst.length > 0 && `, ${worst.length} known weakness${worst.length === 1 ? '' : 'es'}`}
                </small>
              </span>
              {worst[0] && <Severity level={worst[0].severity} word={false} />}
            </summary>
            <p className="secondary">
              {[
                p.status !== 'open' && 'Open or filtered: it did not answer',
                p.info,
                p.banner && p.banner !== p.info && `Says “${p.banner}”`,
                p.version_confidence ? `version ${p.version_confidence}% sure` : '',
                p.rtt_ms ? `answers in ${p.rtt_ms.toFixed(1)} ms` : '',
                p.ttl ? `TTL ${p.ttl}` : '',
                p.method && `asked by ${p.method}`,
              ]
                .filter(Boolean)
                .join(', ')}
            </p>
            {worst.map((v) => (
              <WeaknessItem key={v.cve} v={v} />
            ))}
          </details>
        );
      })}
      {r.data && !r.data.is_scanning && (
        <p className="secondary">
          {[
            r.data.scan_type && `${r.data.scan_type} scan`,
            r.data.scan_time_sec && `${r.data.scan_time_sec.toFixed(1)} s`,
            r.data.actual_pps && `${Math.round(r.data.actual_pps)} packets a second`,
            `${r.data.closed_count ?? 0} closed`,
            (r.data.filtered_count ?? 0) > 0 && `${r.data.filtered_count} filtered${rest.length ? ` (${rest.slice(0, 12).map((p) => p.port).join(', ')})` : ''}`,
            (r.data.open_filtered_count ?? 0) > 0 && `${r.data.open_filtered_count} open or filtered`,
          ]
            .filter(Boolean)
            .join(', ')}
        </p>
      )}
      {findings.length > 0 && (
        <section>
          <h3>Bad settings</h3>
          {findings.map((f) => (
            <div key={`${f.port}-${f.id}`} className="dv-cve">
              <p>
                <Severity level={f.severity} word={false} /> <b>{f.title}</b> port {f.port}
              </p>
              {f.evidence && <p>{f.evidence}</p>}
              <p className="secondary">{f.recommendation}</p>
            </div>
          ))}
        </section>
      )}
      {r.data && (
        <div className="dv-buttons">
          {isAdmin && (
            <button type="button" className="btn btn-sm" disabled={r.data.is_scanning} onClick={onScan}>
              Scan again
            </button>
          )}
        </div>
      )}
    </>
  );
}

const speed = (k: number) => (!k ? 'no limit' : k < 1000 ? `${k} kbit` : `${k / 1000} Mbit`);

export function PolicyTab({
  d,
  known,
  isAdmin,
  status,
  onPolicy,
  onGo,
}: {
  d: DeviceItem;
  known: boolean;
  isAdmin: boolean;
  status: SystemStatus | null;
  onPolicy: (kind: 'site' | 'limit', site?: string) => void;
  onGo: Go;
}) {
  const act = useDeviceActions(), ip = d.ip, name = nameOf(d), fixed = isFixed(d);
  const rules = useLoad<{ rules: ArbiterRule[]; stats: { enabled: boolean } }>('/api/arbiter/rules', { every: 20 });
  const limits = useLoad<{ ratelimits: ArbiterRateLimit[] }>('/api/arbiter/ratelimits');
  const sites = useLoad<{ observations: ArbiterObservation[] }>(`/api/arbiter/observations?ip=${encodeURIComponent(ip)}`, { every: 20 });
  const safe = useLoad<{ safelist: Array<{ index: number; value: string; note: string }> }>('/api/aegis/safelist');
  const list = rules.data?.rules.filter((r) => r.ip === ip || r.ip === '*') ?? [];
  const limit = limits.data?.ratelimits.find((l) => l.ip === ip);
  const seen = (sites.data?.observations.filter((o) => o.ip === ip) ?? []).sort((a, b) => b.count - a.count);
  const guard = safe.data?.safelist.find((s) => s.value === ip || s.value.toLowerCase() === d.mac.toLowerCase());

  const toggle = (label: string, hint: string, on: boolean, disabled: boolean, change: (v: boolean) => void) => (
    <label className="dv-switch">
      <span>
        <b>{label}</b>
        <small>{hint}</small>
      </span>
      <Switch.Root className="switch-root" checked={on} disabled={disabled || !isAdmin} onCheckedChange={change} aria-label={label}>
        <Switch.Thumb className="switch-thumb" />
      </Switch.Root>
    </label>
  );

  return (
    <>
      {rules.data?.stats.enabled === false && <p className="dv-note">Site blocks are paused for the whole network. ARBITER switches them on again.</p>}
      {toggle('Watched', 'WARDEN raises alerts for it', d.watched, !known || fixed, (v) => void act.watch([d], v, status))}
      {toggle('Redirected', 'Its traffic passes through Ashwire, which site blocks and limits need when there is no other way', Boolean(d.redirected) && !fixed, !known || fixed, (v) => void act.redirect(d, v))}
      {toggle('Protected', fixed && !guard ? 'The router and this computer always are' : 'AEGIS never acts on it by itself', Boolean(guard) || fixed, fixed || !safe.data, (v) =>
        void act.run(
          () => (v ? api.post('/api/aegis/safelist', { value: d.mac || ip, note: name }) : api.del(`/api/aegis/safelist?value=${encodeURIComponent(guard!.value)}`)),
          v ? `AEGIS leaves ${name} alone` : `AEGIS may act on ${name} again`,
        ),
      )}

      <section>
        <h3>Speed</h3>
        {limit ? (
          <p className="dv-line">
            <span>
              {speed(limit.down_kbps)} down, {speed(limit.up_kbps)} up{!limit.applied && `. Not in force: ${limit.error_text}`}
            </span>
            {isAdmin && (
              <button type="button" className="btn btn-sm" onClick={() => void act.run(() => api.del(`/api/arbiter/ratelimits/${encodeURIComponent(ip)}`), `${name} has its full speed again`)}>
                Remove
              </button>
            )}
          </p>
        ) : (
          <Note of={limits} empty>
            No limit.
          </Note>
        )}
      </section>

      <section>
        <h3>Blocked sites</h3>
        <Note of={rules} empty={!list.length}>
          None.
        </Note>
        {list.map((r) => (
          <p key={`${r.ip}${r.domain}`} className="dv-line">
            <b className="truncate" title={r.domain}>{r.domain}</b>
            <span>
              {r.enabled ? `stopped ${r.hits} times` : 'paused'}
              {r.ip === '*' && ', for all'}
            </span>
            {r.ip === '*' ? (
              <button type="button" className="btn btn-sm" onClick={() => onGo('arbiter', ip)}>
                ARBITER
              </button>
            ) : (
              isAdmin && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => void act.run(() => api.del(`/api/arbiter/rules?ip=${encodeURIComponent(r.ip)}&domain=${encodeURIComponent(r.domain)}`), `${name} may reach ${r.domain} again`)}
                >
                  Allow
                </button>
              )
            )}
          </p>
        ))}
      </section>

      <section>
        <h3>Sites it asked for</h3>
        <Note of={sites} empty={!seen.length}>
          None seen.
        </Note>
        {seen.slice(0, 30).map((o) => (
          <p key={`${o.domain}${o.kind}`} className="dv-line">
            <span className="truncate" title={o.domain}>{o.domain}</span>
            <span>{o.count} times</span>
            {o.blocked ? (
              <span>Blocked</span>
            ) : (
              isAdmin && !fixed && (
                <button type="button" className="btn btn-sm" onClick={() => onPolicy('site', o.domain)}>
                  Block
                </button>
              )
            )}
          </p>
        ))}
      </section>
    </>
  );
}

const ports = (list: number[]) => `port${list.length === 1 ? '' : 's'} ${list.join(', ')}`;

export function HistoryTab({ ip, state }: { ip: string; state: Loaded<DeviceHistory> }) {
  const events = useAegisEvents().filter((e) => e.target_ip === ip);
  const h = state.data;
  const items: Array<{ ts: number; title: string; text: string }> = [
    ...(h?.addresses ?? []).map((a, i, all) => ({
      ts: a.since,
      title: i === all.length - 1 ? `First seen, as ${a.ip}` : `Address changed to ${a.ip}`,
      text: i === all.length - 1 ? '' : `Before: ${all[i + 1].ip}`,
    })),
    ...(h?.scans ?? []).map((s) => ({
      ts: s.ts,
      title: `Port scan: ${s.open_ports} open, ${s.vulns} known weakness${s.vulns === 1 ? '' : 'es'}`,
      text: !s.compared
        ? 'The first scan of this device.'
        : [
            s.opened.length && `New: ${ports(s.opened)}.`,
            s.closed.length && `Closed: ${ports(s.closed)}.`,
            s.vulns_change && `${Math.abs(s.vulns_change)} weaknesses ${s.vulns_change > 0 ? 'more' : 'fewer'}.`,
          ].filter(Boolean).join(' ') || 'Nothing changed since the scan before.',
    })),
    ...events.map((e) => ({
      ts: e.created_ts,
      title: e.status === 0 ? `AEGIS asked: ${proposal(e).label.toLowerCase()}?` : `AEGIS: ${e.rule_name}`,
      text: e.status === 0 ? e.detail : `${e.detail}. ${e.outcome}`,
    })),
  ].sort((a, b) => b.ts - a.ts);
  if (h && h.first_seen > 0 && !h.addresses.length) items.push({ ts: h.first_seen, title: 'First seen', text: '' });
  return (
    <>
      <Note of={state} empty={!items.length}>
        Nothing is stored about it.
      </Note>
      <ol className="dv-time">
        {items.map((x, i) => (
          <li key={i}>
            <time>{formatUnixTime(x.ts)}</time>
            <b>{x.title}</b>
            {x.text && <small>{x.text}</small>}
          </li>
        ))}
      </ol>
    </>
  );
}

export function ReportTab({ d, state, host, isAdmin, onGo }: { d: DeviceItem; state: Loaded<DossierSummary>; host?: DossierHostItem; isAdmin: boolean; onGo: Go }) {
  const act = useDeviceActions();
  const [tag, setTag] = useState<string | null>(null), [note, setNote] = useState<string | null>(null);
  useEffect(() => {
    setTag(null);
    setNote(null);
  }, [d.ip]);
  const t = tag ?? host?.analyst_tag ?? '', n = note ?? host?.analyst_note ?? '';
  const changed = (tag !== null && tag !== host?.analyst_tag) || (note !== null && note !== host?.analyst_note);
  const advice = [...(state.data?.recommendations ?? [])].filter((r) => r.host_ip === d.ip).sort((a, b) => b.priority - a.priority);
  return (
    <>
      <Note of={state} empty={!host}>
        It is not in the report, because it is not on the network now.
      </Note>
      {host && (
        <form
          className="policy-form"
          onSubmit={async (e) => {
            e.preventDefault();
            if (await act.run(() => api.put(`/api/dossier/notes/${encodeURIComponent(d.mac || d.ip)}`, { tag: t.trim(), note: n.trim() }), 'Saved')) {
              host.analyst_tag = t.trim();
              host.analyst_note = n.trim();
              setTag(null);
              setNote(null);
            }
          }}
        >
          <label className="policy-field">
            Label
            <input className="input" value={t} maxLength={36} disabled={!isAdmin} onChange={(e) => setTag(e.target.value)} placeholder="Owner, room or purpose" />
          </label>
          <label className="policy-field">
            Note
            <textarea className="textarea" rows={3} value={n} maxLength={900} disabled={!isAdmin} onChange={(e) => setNote(e.target.value)} />
          </label>
          {isAdmin && (
            <button type="submit" className="btn btn-sm btn-white" disabled={!changed}>
              Save
            </button>
          )}
        </form>
      )}
      {host?.risk_reasons && (
        <section>
          <h3>Why this risk</h3>
          <p className="secondary">{host.risk_reasons.replace(/ · /g, ', ')}</p>
        </section>
      )}
      {advice.length > 0 && (
        <section>
          <h3>What to do</h3>
          {advice.map((r, i) => (
            <div key={i} className="dv-cve">
              <p>
                <b>{r.title}</b>
              </p>
              <p className="secondary">{r.action}</p>
            </div>
          ))}
        </section>
      )}
      <div className="dv-buttons">
        <button type="button" className="btn btn-sm" onClick={() => onGo('dossier', d.ip)}>
          Full report in DOSSIER
        </button>
      </div>
    </>
  );
}
