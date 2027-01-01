import { Undo2, X } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import type { NavKey } from '../../App';
import { ActionMenu, type MenuAction } from '../../components/ActionMenu';
import { useConfirm } from '../../components/ConfirmContext';
import { AskBox, minutesLeft } from '../../components/NeedsNow';
import { Hero } from '../../components/DevicePanel';
import { RiskBar } from '../../components/DeviceTable';
import { PolicyDialog } from '../../components/PolicyDialog';
import { Severity } from '../../components/Severity';
import { useToast } from '../../components/ToastContext';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import { KIND_NAME, isFixed, kindOf, measured, nameOf } from '../../lib/device';
import { formatBytes, formatNum, formatUnixTime } from '../../lib/format';
import { STATUS, TACTICS, alertPath, evidenceOf, levelOf, verdictOf, type Incident } from '../../lib/incidents';
import { useAegisEvents, useDevices, useInterventions } from '../../lib/live';
import { useOpenDevice } from '../../lib/openDevice';
import type { WardenAlert } from '../../lib/types';
import { MuteDialog } from './MuteDialog';

interface Proposal {
  proposal_id: string;
  action_type: string;
  title: string;
  summary: string;
  target_ip: string;
  value: string;
  extra: string;
}

/** Everything about one incident: what happened, on what evidence, and what to do about it. */
export function CasePanel({
  item: i,
  seq,
  isAdmin,
  onSeq,
  onStatus,
  onClose,
  onGo,
  onHunt,
  onAskAi,
}: {
  item: Incident;
  /** the alert that is unfolded */
  seq: number;
  isAdmin: boolean;
  onSeq: (seq: number) => void;
  onStatus: (alerts: WardenAlert[], status: number) => void;
  onClose: () => void;
  onGo: (page: NavKey, param?: string) => void;
  onHunt: (query: string) => void;
  onAskAi: (prompt: string) => void;
}) {
  const devices = useDevices(), events = useAegisEvents(), open = useOpenDevice(), act = useDeviceActions(), confirm = useConfirm();
  const running = useInterventions().filter((r) => i.kind === 'device' && r.ip === i.id);
  const [mute, setMute] = useState<{ sig: string; host: string } | null>(null);
  const [limit, setLimit] = useState(false);
  const [more, setMore] = useState(false);
  const root = useRef<HTMLElement>(null);
  const name = (ip: string) => {
    const x = devices.byIp.get(ip);
    return x ? nameOf(x) : ip;
  };
  const d = i.kind === 'device' ? devices.byIp.get(i.id) : undefined, title = i.kind === 'device' ? name(i.id) : i.title, fixed = d && isFixed(d);
  const asks = i.kind === 'device' ? events.filter((e) => e.status === 0 && e.target_ip === i.id) : [];
  const list = more ? i.alerts : i.alerts.slice(0, 40);
  const shown = seq && !list.some((a) => a.seq === seq) ? [...list, ...i.alerts.filter((a) => a.seq === seq)] : list;

  useEffect(() => {
    if (seq) root.current?.querySelector(`[data-seq="${seq}"]`)?.scrollIntoView({ block: 'nearest' });
  }, [seq, i.key]);
  useEffect(() => setMore(false), [i.key]);

  async function playbook() {
    if (
      !(await confirm({
        title: `Run the playbook on ${title}?`,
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
    await act.run(() => api.post('/api/aegis/playbook-chain', { target_ip: i.id, reason: `${i.alerts[0].sig_name} (${i.alerts[0].severity})` }), `The playbook ran on ${title}. AEGIS lists what it did`);
  }

  const menu: MenuAction[] = [
    ...(isAdmin && d && !fixed ? [{ label: 'Limit its speed', onClick: () => setLimit(true) }, { label: 'Run the playbook', onClick: () => void playbook() }] : []),
    ...(isAdmin ? [{ label: i.kind === 'device' ? `Mute “${i.alerts[0].sig_name}”` : 'Mute this rule', onClick: () => setMute({ sig: i.alerts[0].sig_name, host: i.alerts[0].src_ip }) }] : []),
    {
      label: 'Ask the AI Analyst',
      onClick: () =>
        onAskAi(`WARDEN raised ${i.alerts.length} alerts ${i.kind === 'device' ? `for ${title} (${i.id})` : `with the rule "${i.id}"`}: ${[...new Set(i.alerts.map((a) => `${a.sig_name} to ${a.dst_ip}`))].slice(0, 12).join('; ')}. What happened, how sure is it, and what should be done first?`),
    },
    ...(d ? [{ label: 'Open in ATLAS', onClick: () => onGo('atlas') }, { label: 'Report in DOSSIER', onClick: () => onGo('dossier', i.id) }] : []),
  ];

  return (
    <aside ref={root} className="dv panel case" aria-label={`Incident: ${title}`}>
      <button type="button" className="btn btn-icon dv-close" onClick={onClose} aria-label="Close the incident" title="Close (Esc)">
        <X size={16} aria-hidden="true" />
      </button>
      <header className="dv-head">
        <div>
          <h2 className="truncate">{title}</h2>
          <small className="truncate">
            {d ? `${d.ip}, ${KIND_NAME[kindOf(d)]}${d.vendor ? `, ${d.vendor}` : ''}` : i.kind === 'device' ? 'Not a device of this network' : `${i.others.length} device${i.others.length === 1 ? '' : 's'}, ${i.alerts.length} alert${i.alerts.length === 1 ? '' : 's'}`}
          </small>
        </div>
      </header>

      <div className="dv-body">
        {d && <Hero d={d} />}
        {d && measured(d) && (
          <section className="dv-risk case-risk">
            <b className="dv-score">{d.risk}</b>
            <div>
              <RiskBar d={d} />
              <ul>
                <li>
                  <i /> Behaviour <b>{d.risk_warden ?? 0}</b> of 65
                </li>
                <li>
                  <i /> Ports and CVEs <b>{d.risk_sonar ?? 0}</b> of 35
                </li>
              </ul>
            </div>
          </section>
        )}
        {running.map((r) => (
          <div key={r.key} className="dv-run">
            <p>
              <b>{r.what[0].toUpperCase() + r.what.slice(1)}</b>
              <small>{minutesLeft(r.until)}</small>
            </p>
            {isAdmin && r.cut && r.eventId !== undefined && r.until > 0 && (
              <button type="button" className="btn btn-sm" onClick={() => void act.keepBlocked(r)}>
                Keep blocked
              </button>
            )}
            {isAdmin && (
              <button type="button" className="btn btn-sm btn-white" onClick={() => void act.undo(r)}>
                <Undo2 size={14} aria-hidden="true" />
                Undo
              </button>
            )}
          </div>
        ))}
        {asks.map((e) => (
          <AskBox key={e.id} event={e} name={title} isAdmin={isAdmin} />
        ))}

        {i.kind === 'device' && (
          <section>
            <p className="case-sum">
              {i.alerts.length === 1 ? '1 alert' : `${i.alerts.length} alerts`} between {[...i.alerts].sort((a, b) => a.seq - b.seq)[0].timestamp} and {i.alerts.reduce((a, b) => (b.seq > a.seq ? b : a)).timestamp}. Aimed at{' '}
              {i.others.slice(0, 5).map((ip, k) => (
                <span key={ip}>
                  {k > 0 && ', '}
                  {devices.byIp.has(ip) ? (
                    <button type="button" className="link" onClick={() => open(ip)}>
                      {name(ip)}
                    </button>
                  ) : (
                    ip
                  )}
                </span>
              ))}
              {i.others.length > 5 && ` and ${i.others.length - 5} more`}.
            </p>
            {i.tactics.length > 1 && (
              <ol className="chain" aria-label="How far it came, in the order of ATT&CK">
                {TACTICS.map((t) => (
                  <li key={t} data-on={i.tactics.includes(t)} title={t}>
                    {i.tactics.includes(t) && <span>{t}</span>}
                  </li>
                ))}
              </ol>
            )}
          </section>
        )}

        <section>
          <div className="case-all">
            <h3>{i.alerts.length === 1 ? 'The alert' : 'Alerts'}</h3>
            {i.alerts.length > 1 && (
              <select className="select" aria-label="Set all alerts of this incident to" value="" onChange={(e) => onStatus(i.alerts, Number(e.target.value))}>
                <option value="" disabled>
                  Set all to
                </option>
                {STATUS.map((s, k) => (
                  <option key={s} value={k}>
                    {s}
                  </option>
                ))}
              </select>
            )}
          </div>
          {shown.map((a) => (
            <div key={`${a.seq}-${a.index}`} className="dv-item" data-seq={a.seq} data-done={a.status === 3 || a.status === 4}>
              <button type="button" className="case-line" aria-expanded={seq === a.seq} onClick={() => onSeq(seq === a.seq ? 0 : a.seq)}>
                <Severity level={levelOf(a)} word={false} />
                <span>
                  <b>{a.sig_name}</b>
                  <small>
                    {i.kind === 'device' ? `To ${name(a.dst_ip)}${a.dst_port ? `, port ${a.dst_port}` : ''}` : `From ${name(a.src_ip)}`}
                    {(a.repeats ?? 0) > 0 && `, ${formatNum(a.repeats! + 1)} times`}
                    {a.status > 0 && `. ${STATUS[a.status]}`}
                  </small>
                </span>
                <time>{a.timestamp}</time>
              </button>
              {seq === a.seq && <AlertDetail a={a} name={name} isAdmin={isAdmin} onStatus={(s) => onStatus([a], s)} onGo={onGo} onHunt={onHunt} onMute={() => setMute({ sig: a.sig_name, host: a.src_ip })} />}
            </div>
          ))}
          {!more && i.alerts.length > 40 && (
            <button type="button" className="btn btn-sm" onClick={() => setMore(true)}>
              Show all {i.alerts.length}
            </button>
          )}
        </section>
      </div>

      <footer className="dv-foot">
        {isAdmin && d && !fixed && !d.arp_blocked && (
          <button type="button" className="btn btn-white" onClick={() => void act.block(d)}>
            Block
          </button>
        )}
        {i.alerts.some((a) => a.status !== 3) && (
          <button type="button" className="btn" title="Closes them. The same alerts of the same device come in closed from now on, unless they are worse." onClick={() => onStatus(i.alerts.filter((a) => a.status !== 3), 3)}>
            False alarm
          </button>
        )}
        {i.kind === 'device' && (
          <button type="button" className="btn" onClick={() => (d ? open(i.id, 'packets') : onGo('siphon', `ip == ${i.id}`))}>
            Packets
          </button>
        )}
        {d && (
          <button type="button" className="btn" onClick={() => open(i.id)}>
            Open the device
          </button>
        )}
        {i.kind === 'cause' && isAdmin && (
          <button type="button" className="btn" onClick={() => setMute({ sig: i.id, host: i.others.length === 1 ? i.others[0] : '' })}>
            Mute this rule
          </button>
        )}
        <ActionMenu label={`More for ${title}`} items={menu} />
      </footer>

      {mute && <MuteDialog sig={mute.sig} host={mute.host} name={mute.host && name(mute.host)} onClose={() => setMute(null)} />}
      {limit && d && <PolicyDialog kind="limit" devices={[d]} onClose={() => setLimit(false)} />}
    </aside>
  );
}

/** One alert: why WARDEN raised it, what speaks for and against it, the evidence, the verdict. */
function AlertDetail({ a, name, isAdmin, onStatus, onGo, onHunt, onMute }: { a: WardenAlert; name: (ip: string) => string; isAdmin: boolean; onStatus: (s: number) => void; onGo: (page: NavKey, param?: string) => void; onHunt: (q: string) => void; onMute: () => void }) {
  const act = useDeviceActions(), confirm = useConfirm(), { push } = useToast();
  const [note, setNote] = useState(a.note);
  const [ideas, setIdeas] = useState<Proposal[] | null>(null);
  const [report, setReport] = useState('');
  const [busy, setBusy] = useState(false);
  useEffect(() => setNote(a.note), [a.seq, a.note]);
  const file = a.evidence_pcap.split('/').pop() ?? '', probe = /^probe:(.+)$/.exec(a.sensor_id)?.[1], verdict = verdictOf(a), signs = evidenceOf(a);

  const facts: Array<[string, string]> = [
    ['From', `${name(a.src_ip)}${name(a.src_ip) !== a.src_ip ? ` (${a.src_ip})` : ''}${a.src_port ? `, port ${a.src_port}` : ''}`],
    ['To', `${name(a.dst_ip)}${name(a.dst_ip) !== a.dst_ip ? ` (${a.dst_ip})` : ''}${a.dst_port ? `, port ${a.dst_port}` : ''}`],
    ['Direction', { INBOUND: 'From the internet', OUTBOUND: 'To the internet', LATERAL: 'Inside the network' }[a.direction] ?? ''],
    ['ATT&CK', [a.mitre_tactic, a.mitre_id].filter(Boolean).join(', ') || 'No matching technique'],
    ['Program', a.process_name ? `${a.process_name}${a.process_pid ? `, process ${a.process_pid}` : ''}${a.username ? `, user ${a.username}` : ''}` : ''],
    ['Seen by', !a.sensor_id || a.sensor_id === 'local' ? 'This computer' : a.sensor_id.replace(':', ' ')],
  ];

  async function suggest() {
    setBusy(true);
    try {
      const r = await api.post<{ proposals: Proposal[] }>('/api/ai/alert-proposals', { alert_seq: a.seq, sig_name: a.sig_name, src_ip: a.src_ip, dst_ip: a.dst_ip, dst_port: a.dst_port, description: a.description });
      setIdeas(r.proposals ?? []);
    } catch (e) {
      push(e instanceof Error ? e.message : 'No suggestions', 'error');
    } finally {
      setBusy(false);
    }
  }

  async function apply(p: Proposal) {
    if (p.action_type === 'telemetry_hunt') return onHunt(p.value);
    if (!(await confirm({ title: `${p.title}?`, effects: [p.summary || p.value, p.target_ip ? `Applies to ${name(p.target_ip)}.` : 'Applies to the whole network.'], confirmLabel: 'Apply' }))) return;
    if (await act.run(() => api.post('/api/ai/execute-action', { action: p }), 'Applied')) setIdeas((x) => x?.filter((y) => y.proposal_id !== p.proposal_id) ?? null);
  }

  async function isolate(name: string) {
    setBusy(true);
    try {
      const r = await api.post<{ packets: number; bytes: number; span_sec: number; alert_count: number; beacon_count: number; alerts: Array<{ sig_name: string }> }>('/api/siphon/evidence/sandbox', { filename: name });
      setReport(`Played again apart from the live network: ${r.packets} packets, ${formatBytes(r.bytes)}, ${r.span_sec.toFixed(1)} s. It raises ${r.alert_count} alert${r.alert_count === 1 ? '' : 's'}${r.alerts?.length ? ` (${[...new Set(r.alerts.map((x) => x.sig_name))].join(', ')})` : ''}${r.beacon_count ? ` and shows ${r.beacon_count} regular call${r.beacon_count === 1 ? '' : 's'}` : ''}.`);
    } catch (e) {
      push(e instanceof Error ? e.message : 'The evidence could not be checked', 'error');
    } finally {
      setBusy(false);
    }
  }

  async function fetchFromProbe() {
    setBusy(true);
    try {
      const { probes } = await api.get<{ probes: Array<{ id: number; name: string }> }>('/api/sensors/probes'), p = probes.find((x) => x.name === probe);
      if (!p) throw new Error(`The probe ${probe} is not connected`);
      const r = await api.post<{ filename: string; packets: number }>(`/api/sensors/probes/${p.id}/pcap`, { ip: a.src_ip, window_sec: 60 });
      push(`${r.packets} packets fetched from ${probe}`, 'ok', { label: 'Download', run: () => window.open(`/api/siphon/evidence/${encodeURIComponent(r.filename)}`) });
    } catch (e) {
      push(e instanceof Error ? e.message : 'The probe did not answer', 'error');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="case-detail">
      <p className="case-why">{a.description}</p>
      {(a.repeats ?? 0) > 0 && (
        <p className="case-doubt">
          <b>Goes on:</b> seen {formatNum(a.repeats! + 1)} times, the last time {formatUnixTime(a.last_at ?? 0)}
        </p>
      )}
      {(verdict || signs.length > 0) && (
        <ul className="case-signs">
          {verdict && <li data-strong>{verdict}</li>}
          {signs.map((s) => (
            <li key={s}>{s}</li>
          ))}
        </ul>
      )}
      {a.fp_reason && (
        <p className="case-doubt">
          <b>Speaks against it:</b> {a.fp_reason}
        </p>
      )}
      <div className="case-sure" role="img" aria-label={`${a.confidence} percent sure`}>
        <span className="risk-bar">
          <i style={{ width: `${a.confidence}%` }} />
        </span>
        {a.confidence}% sure
      </div>
      <dl className="dv-facts">
        {facts.map(([k, v]) => v && (
          <div key={k}>
            <dt>{k}</dt>
            <dd>{v}</dd>
          </div>
        ))}
      </dl>

      <div className="case-status" role="group" aria-label="Status of this alert">
        {STATUS.map((s, k) => (
          <button key={s} type="button" aria-pressed={a.status === k} onClick={() => a.status !== k && onStatus(k)}>
            {s}
          </button>
        ))}
      </div>
      <form
        className="case-note"
        onSubmit={(e) => {
          e.preventDefault();
          void act.run(() => api.patch(alertPath(a), { note: note.trim() }), 'Note saved');
        }}
      >
        <input className="input" value={note} maxLength={240} onChange={(e) => setNote(e.target.value)} placeholder="What you found out" aria-label="Note" />
        <button type="submit" className="btn" disabled={note.trim() === a.note}>
          Save
        </button>
      </form>

      <div className="dv-buttons case-buttons">
        <button type="button" className="btn btn-sm btn-white" onClick={() => onGo('siphon', `ip == ${a.src_ip}`)}>
          Show the packets
        </button>
        {file && (
          <a className="btn btn-sm" href={`/api/siphon/evidence/${encodeURIComponent(file)}`} download>
            Download evidence
          </a>
        )}
        {file && isAdmin && (
          <button type="button" className="btn btn-sm" disabled={busy} onClick={() => void isolate(file)}>
            Check the evidence again
          </button>
        )}
        {probe && isAdmin && (
          <button type="button" className="btn btn-sm" disabled={busy} onClick={() => void fetchFromProbe()}>
            Fetch packets from {probe}
          </button>
        )}
        <button type="button" className="btn btn-sm" onClick={() => onHunt(`src_ip:${a.src_ip} and dst_ip:${a.dst_ip}`)}>
          Hunt
        </button>
        {isAdmin && (
          <ActionMenu
            label="More for this alert"
            items={[
              { label: 'Mute this rule', onClick: onMute },
              { label: 'Suggest a rule or a hunt', onClick: () => void suggest() },
              {
                label: 'Delete the alert',
                danger: true,
                onClick: async () => {
                  if (await confirm({ title: 'Delete this alert?', effects: ['The alert and its note are gone for good.', 'To close it, set it to Resolved or False alarm instead.'], confirmLabel: 'Delete the alert', danger: true })) void act.run(() => api.del(alertPath(a)), 'Alert deleted');
                },
              },
            ]}
          />
        )}
      </div>
      {report && <p className="case-doubt">{report}</p>}
      {busy && !report && <p className="dv-note">Working</p>}
      {ideas && (
        <section className="case-ideas">
          <h3>{ideas.length ? 'Suggestions' : 'No suggestions for this alert'}</h3>
          {ideas.map((p) => (
            <div key={p.proposal_id}>
              <p>
                <b>{p.title}</b>
                <small>{p.summary || p.value}</small>
              </p>
              <button type="button" className="btn btn-sm" onClick={() => void apply(p)}>
                {p.action_type === 'telemetry_hunt' ? 'Hunt' : 'Apply'}
              </button>
            </div>
          ))}
        </section>
      )}
    </div>
  );
}
