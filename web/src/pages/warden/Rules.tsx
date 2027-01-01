import { Search } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { useConfirm } from '../../components/ConfirmContext';
import { useToast } from '../../components/ToastContext';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import { nameOf } from '../../lib/device';
import { formatNum, formatSince, formatUnixTime } from '../../lib/format';
import { LEVELS } from '../../lib/incidents';
import { useDevices } from '../../lib/live';
import type { WardenAlertsResponse, WardenRulesInfo, WardenSuppressRule, WardenVerdict } from '../../lib/types';
import { useLoad } from '../../lib/useLoad';
import { MuteDialog } from './MuteDialog';

/** What WARDEN knows, what it was told to keep quiet about, and how strict it is. */
export function Rules({ isAdmin, stats, onSettings }: { isAdmin: boolean; stats?: WardenAlertsResponse['stats']; onSettings: () => void }) {
  return (
    <div className="ward-scroll">
      <Learned isAdmin={isAdmin} />
      <Muted isAdmin={isAdmin} stats={stats} />
      <Lists isAdmin={isAdmin} onSettings={onSettings} />
      <OwnRules isAdmin={isAdmin} />
      <Tuning isAdmin={isAdmin} />
    </div>
  );
}

function Muted({ isAdmin, stats }: { isAdmin: boolean; stats?: WardenAlertsResponse['stats'] }) {
  const muted = useLoad<{ rules: WardenSuppressRule[] }>('/api/warden/suppress'), devices = useDevices(), act = useDeviceActions(), confirm = useConfirm();
  const [ask, setAsk] = useState('');
  const [open, setOpen] = useState(false);
  const list = muted.data?.rules ?? [];
  return (
    <section>
      <header className="ward-head">
        <div>
          <h2>Muted</h2>
          <p className="secondary">
            {list.length ? `${list.length} exception${list.length === 1 ? '' : 's'}.` : 'Nothing is muted.'}
            {stats && ` WARDEN checked ${formatNum(stats.packets)} packets with ${formatNum(stats.rules ?? 0)} detectors since it started and held back ${formatNum(stats.suppressed)} alert${stats.suppressed === 1 ? '' : 's'} as false alarms.`}
          </p>
        </div>
      </header>
      {muted.error && <p className="dv-note" role="alert">{muted.error}</p>}
      {list.length > 0 && (
        <div className="tablebox">
          <table className="tbl">
            <thead>
              <tr>
                <th>Rule</th>
                <th>For</th>
                <th>Why</th>
                <th>Since</th>
                {isAdmin && <th />}
              </tr>
            </thead>
            <tbody>
              {list.map((r) => {
                const d = devices.byIp.get(r.host_ip);
                return (
                  <tr key={r.id}>
                    <td>
                      <b>{r.sig_pattern || 'Every rule'}</b>
                      {r.extra && <small>only with “{r.extra}”</small>}
                    </td>
                    <td>{r.host_ip ? (d ? nameOf(d) : r.host_ip) : 'All devices'}</td>
                    <td>{r.reason || <span className="secondary">No reason given</span>}</td>
                    <td>{r.created_at ? formatUnixTime(r.created_at) : ''}</td>
                    {isAdmin && (
                      <td>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={async () => {
                            if (await confirm({ title: `Raise alerts for “${r.sig_pattern || 'every rule'}” again?`, effects: ['WARDEN raises these alerts again from now on.', 'What happened while it was muted stays unknown.'], confirmLabel: 'End the mute' }))
                              void act.run(() => api.del(`/api/warden/suppress/${r.id}`), 'WARDEN raises these alerts again');
                          }}
                        >
                          End
                        </button>
                      </td>
                    )}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {isAdmin && (
        <form
          className="rule-add"
          onSubmit={(e) => {
            e.preventDefault();
            if (ask.trim()) setOpen(true);
          }}
        >
          <input className="input" value={ask} onChange={(e) => setAsk(e.target.value)} placeholder="Name of a rule, or a part of it" aria-label="Name of the rule to mute" spellCheck={false} />
          <button type="submit" className="btn" disabled={!ask.trim()}>
            Mute it
          </button>
        </form>
      )}
      {open && (
        <MuteDialog
          sig={ask.trim()}
          host=""
          name=""
          onClose={() => {
            setOpen(false);
            setAsk('');
          }}
        />
      )}
    </section>
  );
}

/** What people called a false alarm, and what came of it. */
function Learned({ isAdmin }: { isAdmin: boolean }) {
  const learned = useLoad<{ verdicts: WardenVerdict[] }>('/api/warden/verdicts', { every: 20 }), devices = useDevices(), act = useDeviceActions(), list = learned.data?.verdicts ?? [];
  const name = (who: string) => {
    const d = devices.list.find((x) => x.mac.toLowerCase() === who.toLowerCase() || x.ip === who);
    return d ? nameOf(d) : who;
  };
  return (
    <section>
      <header className="ward-head">
        <div>
          <h2>Learned from you</h2>
          <p className="secondary">
            {list.length ? 'You called these a false alarm. The same alert of the same device comes in closed: not counted, no notification, no action by AEGIS. If it comes back worse, it is shown.' : 'Mark an alert as a false alarm, and the same one from the same device comes in closed from then on.'}
          </p>
        </div>
      </header>
      {learned.error && <p className="dv-note" role="alert">{learned.error}</p>}
      {list.length > 0 && (
        <div className="tablebox">
          <table className="tbl">
            <thead>
              <tr>
                <th>Alert</th>
                <th>Device</th>
                <th>Up to</th>
                <th>Closed since the start</th>
                <th>Until</th>
                {isAdmin && <th />}
              </tr>
            </thead>
            <tbody>
              {list.map((v) => (
                <tr key={`${v.who} ${v.sig}`}>
                  <td>
                    <b>{v.sig}</b>
                  </td>
                  <td>{name(v.who)}</td>
                  <td>{v.severity.toLowerCase()}</td>
                  <td>
                    {formatNum(v.held)}
                    {v.last > 0 && <small>the last {formatUnixTime(v.last)}</small>}
                  </td>
                  <td>{formatUnixTime(v.until)}</td>
                  {isAdmin && (
                    <td>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={async () => {
                          await act.run(() => api.del(`/api/warden/verdicts?${new URLSearchParams({ sig: v.sig, who: v.who })}`), `WARDEN shows “${v.sig}” of ${name(v.who)} again`);
                          learned.reload();
                        }}
                      >
                        Forget
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function Lists({ isAdmin, onSettings }: { isAdmin: boolean; onSettings: () => void }) {
  const info = useLoad<WardenRulesInfo>('/api/warden/rules', { every: 15 }), act = useDeviceActions(), r = info.data;
  if (!r) return info.error ? <p className="dv-note" role="alert">{info.error}</p> : null;
  const old = (t: number) => t > 0 && Date.now() / 1000 - t > 3 * 86400;
  const known = [
    [r.ti_ips, 'addresses'],
    [r.ti_cidrs, 'networks'],
    [r.ti_domains, 'domains'],
    [r.ti_ja3 + r.ti_ja3s, 'TLS fingerprints'],
    [r.ioc_count, 'entries of your own'],
  ] as const;
  return (
    <section>
      <header className="ward-head">
        <div>
          <h2>Lists of known attackers</h2>
          <p className="secondary">
            {known.filter(([n]) => n > 0).map(([n, w]) => `${formatNum(n)} ${w}`).join(', ') || 'Nothing loaded yet'}. {r.auto_update === false ? 'Automatic updates are off.' : 'Updated once a day.'} {r.ti_status}
          </p>
        </div>
        {isAdmin && (
          <button type="button" className="btn btn-sm" disabled={r.ti_syncing} onClick={() => void act.run(() => api.post('/api/warden/intel/sync'), 'The lists are being fetched')}>
            {r.ti_syncing ? 'Updating' : 'Update now'}
          </button>
        )}
      </header>
      <ul className="feeds">
        {(r.feeds ?? []).map((f) => (
          <li key={f.name} data-warn={f.state === 'failed' || f.state === 'needs_key' || old(f.updated)}>
            <b>{f.name}</b>
            <span>
              {f.state === 'off' ? (
                'Off'
              ) : f.state === 'needs_key' ? (
                <button type="button" className="link" onClick={onSettings}>
                  Needs a free key
                </button>
              ) : f.updated ? (
                `${f.entries ? `${formatNum(f.entries)} entries` : 'Empty at the source'}, ${formatSince(f.updated)} old`
              ) : f.state === 'failed' ? (
                'Failed'
              ) : (
                'Not fetched yet'
              )}
              {f.error && <small>{f.error}</small>}
            </span>
          </li>
        ))}
      </ul>
    </section>
  );
}

interface ExtRule {
  sid: number;
  sig: string;
  severity: string;
  mitre_tactic: string;
  mitre_id: string;
  enabled: boolean;
  hits: number;
}
const PAGE = 50;
const PROTO = [[6, 'TCP'], [17, 'UDP'], [1, 'ICMP']] as const;

function OwnRules({ isAdmin }: { isAdmin: boolean }) {
  const [q, setQ] = useState(''), [ask, setAsk] = useState(''), [from, setFrom] = useState(0);
  const list = useLoad<{ total: number; rules: ExtRule[] }>(`/api/warden/rules/list?${new URLSearchParams({ q: ask, offset: String(from), limit: String(PAGE) })}`);
  const act = useDeviceActions(), { push } = useToast();
  const [name, setName] = useState('own.rules'), [text, setText] = useState('');
  const [test, setTest] = useState({ sample: '', proto: 6, src: 54321, dst: 80 }), [result, setResult] = useState('');
  const file = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const t = window.setTimeout(() => {
      setAsk(q.trim());
      setFrom(0);
    }, 250);
    return () => window.clearTimeout(t);
  }, [q]);
  useEffect(() => setResult(''), [text, test]);
  const first = text.split('\n').map((l) => l.trim()).find((l) => l && !l.startsWith('#')) ?? '', total = list.data?.total ?? 0;

  async function load() {
    try {
      const r = await api.post<{ ext_rules_loaded: number; ext_rules_skipped: number }>('/api/warden/rules', { filename: name.trim(), content: text });
      push(`${r.ext_rules_loaded} rules are active${r.ext_rules_skipped ? `, ${r.ext_rules_skipped} were left out because WARDEN does not know all their options` : ''}`);
      setText('');
    } catch (e) {
      push(e instanceof Error ? e.message : 'The rules did not load', 'error');
    }
  }

  async function tryOut() {
    try {
      const r = await api.post<{ matched: boolean }>('/api/warden/rules/test', { rule: first, sample: test.sample, proto: test.proto, src_port: test.src, dst_port: test.dst });
      setResult(r.matched ? 'It would raise an alert.' : 'It would stay quiet.');
    } catch (e) {
      setResult(e instanceof Error ? e.message : 'The test did not work');
    }
  }

  return (
    <section>
      <header className="ward-head">
        <div>
          <h2>Suricata rules</h2>
          <p className="secondary">{total ? `${formatNum(total)}${ask ? ' match' : ' loaded'}, next to the rules built into WARDEN.` : ask ? 'None matches.' : 'None loaded. The rules built into WARDEN work without them.'}</p>
        </div>
        {(total > 0 || ask) && (
          <label className="dash-search">
            <Search size={15} aria-hidden="true" />
            <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Name, number or tactic" aria-label="Search the rules" spellCheck={false} />
          </label>
        )}
      </header>
      {list.error && <p className="dv-note" role="alert">{list.error}</p>}
      {(list.data?.rules.length ?? 0) > 0 && (
        <>
          <div className="tablebox">
            <table className="tbl">
              <thead>
                <tr>
                  <th>Number</th>
                  <th>Rule</th>
                  <th>ATT&CK</th>
                  <th>Hits</th>
                  <th>Severity</th>
                  <th>State</th>
                </tr>
              </thead>
              <tbody>
                {list.data!.rules.map((r) => (
                  <tr key={r.sid} className={r.enabled ? undefined : 'dim'}>
                    <td>{r.sid}</td>
                    <td>{r.sig}</td>
                    <td>{[r.mitre_tactic, r.mitre_id].filter(Boolean).join(', ')}</td>
                    <td>{formatNum(r.hits)}</td>
                    <td>
                      <select className="select" aria-label={`Severity of ${r.sig}`} disabled={!isAdmin} value={r.severity.toUpperCase()} onChange={(e) => void act.run(() => api.patch(`/api/warden/rules/${r.sid}`, { severity: e.target.value }), 'Severity changed')}>
                        {LEVELS.map((l) => (
                          <option key={l} value={l.toUpperCase()}>
                            {l[0].toUpperCase() + l.slice(1)}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td>
                      <button type="button" className="btn btn-sm" disabled={!isAdmin} onClick={() => void act.run(() => api.patch(`/api/warden/rules/${r.sid}`, { enabled: !r.enabled }), r.enabled ? `Rule ${r.sid} is off` : `Rule ${r.sid} is on`)}>
                        {r.enabled ? 'Turn off' : 'Turn on'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {total > PAGE && (
            <p className="pager">
              <button type="button" className="btn btn-sm" disabled={!from} onClick={() => setFrom(Math.max(0, from - PAGE))}>
                Previous
              </button>
              {from + 1} to {Math.min(total, from + PAGE)} of {formatNum(total)}
              <button type="button" className="btn btn-sm" disabled={from + PAGE >= total} onClick={() => setFrom(from + PAGE)}>
                Next
              </button>
            </p>
          )}
        </>
      )}
      {isAdmin && (
        <details className="rule-own">
          <summary>Add rules</summary>
          <div className="rule-cols">
            <form
              className="policy-form"
              onSubmit={(e) => {
                e.preventDefault();
                void load();
              }}
            >
              <label className="policy-field">
                Rules in the format of Suricata, one per line
                <textarea className="textarea" value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} rows={7} placeholder={'alert tcp any any -> any 4444 (msg:"Shell port"; content:"beacon"; sid:900001; rev:1;)'} />
              </label>
              <label className="policy-field">
                Saved as
                <input className="input" value={name} onChange={(e) => setName(e.target.value)} spellCheck={false} />
                <small>A file with the same name is replaced.</small>
              </label>
              <div className="dv-buttons">
                <button type="submit" className="btn btn-white" disabled={!text.trim() || !name.trim()}>
                  Load the rules
                </button>
                <button type="button" className="btn" onClick={() => file.current?.click()}>
                  Open a file
                </button>
                <input
                  ref={file}
                  type="file"
                  hidden
                  accept=".rules,.rls,.txt,.conf"
                  onChange={async (e) => {
                    const f = e.target.files?.[0];
                    e.target.value = '';
                    if (!f) return;
                    setName(f.name);
                    setText(await f.text());
                  }}
                />
              </div>
            </form>
            <form
              className="policy-form"
              onSubmit={(e) => {
                e.preventDefault();
                void tryOut();
              }}
            >
              <label className="policy-field">
                Try the first rule on this content
                <textarea className="textarea" value={test.sample} onChange={(e) => setTest({ ...test, sample: e.target.value })} spellCheck={false} rows={7} placeholder="GET /beacon HTTP/1.1" />
              </label>
              <div className="policy-pair">
                <label className="policy-field">
                  Protocol
                  <select className="select" value={test.proto} onChange={(e) => setTest({ ...test, proto: Number(e.target.value) })}>
                    {PROTO.map(([n, t]) => (
                      <option key={n} value={n}>
                        {t}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="policy-field">
                  From port
                  <input className="input" type="number" min={0} max={65535} value={test.src} onChange={(e) => setTest({ ...test, src: Number(e.target.value) })} />
                </label>
                <label className="policy-field">
                  To port
                  <input className="input" type="number" min={0} max={65535} value={test.dst} onChange={(e) => setTest({ ...test, dst: Number(e.target.value) })} />
                </label>
              </div>
              <div className="dv-buttons">
                <button type="submit" className="btn" disabled={!first}>
                  Try it
                </button>
                <span role="status">{result}</span>
              </div>
            </form>
          </div>
        </details>
      )}
    </section>
  );
}

interface Tune {
  behavior: { learning_sec: number; min_samples: number; min_exfil_mb: number };
  scan_window: { idle_gap_sec: number; max_window_sec: number; min_span_sec: number; long_unique_thr: number };
}

function Tuning({ isAdmin }: { isAdmin: boolean }) {
  const now = useLoad<Tune>('/api/warden/tuning'), act = useDeviceActions(), confirm = useConfirm();
  const [t, setT] = useState<Tune | null>(null);
  useEffect(() => {
    if (now.data) setT(now.data);
  }, [now.data]);
  if (!t) return now.error ? <p className="dv-note" role="alert">{now.error}</p> : null;
  const b = t.behavior, s = t.scan_window;
  const beh = (p: Partial<Tune['behavior']>) => setT({ ...t, behavior: { ...b, ...p } }), scan = (p: Partial<Tune['scan_window']>) => setT({ ...t, scan_window: { ...s, ...p } });
  /* the same limits as in the engine */
  const fields: Array<[label: string, unit: string, value: number, min: number, max: number, set: (n: number) => void, why: string]> = [
    ['Learn a device for', 'hours', Math.round(b.learning_sec / 3600), 0, 168, (n) => beh({ learning_sec: n * 3600 }), 'Until then nothing it does counts as unusual.'],
    ['Learn from at least', 'samples', b.min_samples, 1, 500, (n) => beh({ min_samples: n }), 'More samples, fewer false alarms.'],
    ['Report uploads from', 'MB', b.min_exfil_mb, 1, 10240, (n) => beh({ min_exfil_mb: n }), 'Smaller unusual uploads stay quiet.'],
    ['Slow scan: from', 'ports', s.long_unique_thr, 3, 500, (n) => scan({ long_unique_thr: n }), 'So many different ports are a scan.'],
    ['Slow scan: over at least', 'seconds', s.min_span_sec, 1, 3600, (n) => scan({ min_span_sec: n }), 'Faster ones are found by another rule.'],
    ['Slow scan: over at most', 'seconds', s.max_window_sec, 30, 86400, (n) => scan({ max_window_sec: n }), 'After that WARDEN counts from the start.'],
    ['Slow scan: ends after', 'quiet seconds', s.idle_gap_sec, 5, 3600, (n) => scan({ idle_gap_sec: n }), 'A longer pause begins a new scan.'],
  ];
  return (
    <section>
      <header className="ward-head">
        <div>
          <h2>How strict WARDEN is</h2>
          <p className="secondary">For what a device usually does and for slow port scans.</p>
        </div>
        {isAdmin && (
          <button
            type="button"
            className="btn btn-sm"
            onClick={async () => {
              if (await confirm({ title: 'Forget what is normal?', effects: ['All learned habits of all devices are deleted, and the list of regular connections.', 'What you called harmless stays harmless.', `For the next ${Math.round(b.learning_sec / 3600)} hours nothing counts as unusual.`, 'This cannot be undone.'], confirmLabel: 'Forget it all', danger: true }))
                void act.run(() => api.post('/api/warden/behavior/reset'), 'WARDEN learns from the start');
            }}
          >
            Learn again
          </button>
        )}
      </header>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void act.run(() => api.put('/api/warden/tuning', { behavior: { learning_sec: b.learning_sec, min_samples: b.min_samples, min_exfil_mb: b.min_exfil_mb }, scan_window: s }), 'Saved');
        }}
      >
        <div className="tune">
          {fields.map(([label, unit, value, min, max, set, why]) => (
            <label key={label} className="policy-field">
              {label}
              <span>
                <input className="input" type="number" required min={min} max={max} value={value} disabled={!isAdmin} onChange={(e) => set(Number(e.target.value))} />
                {unit}
              </span>
              <small>{why}</small>
            </label>
          ))}
        </div>
        {isAdmin && (
          <button type="submit" className="btn btn-white" disabled={JSON.stringify(t) === JSON.stringify(now.data)}>
            Save
          </button>
        )}
      </form>
    </section>
  );
}
