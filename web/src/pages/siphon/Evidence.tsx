import { useEffect, useRef, useState } from 'react';
import type { NavKey } from '../../App';
import { useConfirm } from '../../components/ConfirmContext';
import { Severity } from '../../components/Severity';
import { useToast } from '../../components/ToastContext';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import { formatBytes, formatNum } from '../../lib/format';
import type { SandboxReport } from '../../lib/packets';
import type { WardenAlertsResponse } from '../../lib/types';
import { useLoad } from '../../lib/useLoad';

type Mode = 'apart' | 'look' | 'warden';
const MODES: Array<[Mode, string, string]> = [
  ['apart', 'Sandbox check', 'WARDEN checks it apart from the live network, with the clock of the file. Nothing here changes.'],
  ['look', 'Inspect', 'Shows its packets in SIPHON instead of the live ones. No alert is raised.'],
  ['warden', 'Replay to WARDEN', 'Shows its packets as well, and WARDEN raises real alerts for what it finds.'],
];

interface Recorder {
  active: boolean;
  pre_sec: number;
  post_sec: number;
  evidence_count: number;
  pending_count: number;
  last_evidence_path: string;
}

/** Recordings: those WARDEN makes around an alert, and files from elsewhere. */
export function Evidence({ isAdmin, onGo, onOpened }: { isAdmin: boolean; onGo: (page: NavKey, param?: string) => void; onOpened: () => void }) {
  const files = useLoad<{ files: string[] }>('/api/siphon/evidence', { on: ['alerts_updated'], every: 30, gap: 5 });
  const rec = useLoad<Recorder>('/api/siphon/flight-recorder', { every: 10 });
  const alerts = useLoad<WardenAlertsResponse>('/api/warden/alerts?limit=2048', { on: ['alerts_updated'], gap: 10 });
  const act = useDeviceActions(), confirm = useConfirm(), { push } = useToast();
  const [span, setSpan] = useState<{ pre: number; post: number } | null>(null);
  const [mode, setMode] = useState<Mode>('apart'), [busy, setBusy] = useState(''), [report, setReport] = useState<(SandboxReport & { name: string }) | null>(null);
  const input = useRef<HTMLInputElement>(null), result = useRef<HTMLElement>(null);
  useEffect(() => {
    if (rec.data) setSpan((s) => s ?? { pre: rec.data!.pre_sec, post: rec.data!.post_sec });
  }, [rec.data]);
  /* The file comes some time after the alert: when the recorder has counted it. */
  const made = rec.data?.evidence_count ?? 0, again = files.reload;
  useEffect(() => {
    if (made) again();
  }, [made, again]);
  useEffect(() => {
    /* braces: newer browsers answer with a promise, and React would take it for a cleanup */
    result.current?.scrollIntoView({ block: 'nearest' });
  }, [report]);

  /** `file` from this computer, or the name of a recording on the server. */
  async function open(how: Mode, file: File | string) {
    const name = typeof file === 'string' ? file : file.name, here = typeof file === 'string';
    if (
      how === 'warden' &&
      !(await confirm({
        title: `Replay ${name} to WARDEN?`,
        effects: ['The packets held now are thrown away. SIPHON shows only this file until you close it.', 'WARDEN raises alerts for old traffic, next to those of today. AEGIS can react to them.', 'The scores of devices with the same addresses change.'],
        confirmLabel: 'Replay',
        danger: true,
      }))
    )
      return;
    if (how === 'look' && !(await confirm({ title: `Open ${name}?`, effects: ['The packets held now are thrown away. Record or export them first if you need them.', 'SIPHON shows only this file until you close it. WARDEN goes on watching the live traffic.'], confirmLabel: 'Open' }))) return;
    setBusy(name);
    try {
      if (how === 'apart') {
        const r = here ? await api.post<SandboxReport>('/api/siphon/evidence/sandbox', { filename: name }) : await api.postRaw<SandboxReport>('/api/siphon/pcap/sandbox', await (file as File).arrayBuffer());
        setReport({ ...r, name });
      } else {
        const ids = how === 'warden';
        const r = here
          ? await api.post<{ packets: number; alerts: number }>('/api/siphon/evidence/replay', { filename: name, run_ids: ids })
          : await api.postRaw<{ packets: number; alerts: number }>(`/api/siphon/pcap/upload?${new URLSearchParams({ run_ids: ids ? '1' : '0', filename: name })}`, await (file as File).arrayBuffer());
        push(`${name}: ${formatNum(r.packets)} packets${ids ? `, ${r.alerts} alert${r.alerts === 1 ? '' : 's'}` : ''}`);
        onOpened();
      }
    } catch (e) {
      push(e instanceof Error ? e.message : 'The file could not be opened', 'error');
    } finally {
      setBusy('');
    }
  }

  const list = [...(files.data?.files ?? [])].sort((a, b) => b.localeCompare(a, 'en', { numeric: true })), r = rec.data;
  return (
    <div className="ward-scroll">
      {isAdmin && (
        <section>
          <header className="ward-head">
            <div>
              <h2>A file from this computer</h2>
              <p className="secondary">From Wireshark, tcpdump or another Ashwire: .pcap, .pcapng or .cap, up to 100 MB.</p>
            </div>
          </header>
          <div className="modes" role="radiogroup" aria-label="What to do with it">
            {MODES.map(([k, name, what]) => (
              <button key={k} type="button" role="radio" aria-checked={mode === k} onClick={() => setMode(k)}>
                <b>{name}</b>
                <small>{what}</small>
              </button>
            ))}
          </div>
          <button type="button" className="btn btn-white" disabled={Boolean(busy)} onClick={() => input.current?.click()}>
            {busy ? `Reading ${busy}` : 'Choose a file'}
          </button>
          <input
            ref={input}
            type="file"
            hidden
            accept=".pcap,.pcapng,.cap"
            onChange={(e) => {
              const f = e.target.files?.[0];
              e.target.value = '';
              if (f) void open(mode, f);
            }}
          />
        </section>
      )}

      {report && (
        <section ref={result} className="report" aria-label="Result">
          <header className="ward-head">
            <div>
              <h2>{report.alert_count ? `${report.alert_count} alert${report.alert_count === 1 ? '' : 's'} in ${report.name}` : `Nothing found in ${report.name}`}</h2>
              <p className="secondary">
                {formatNum(report.packets)} packets, {formatBytes(report.bytes)}, {report.span_sec.toFixed(1)} seconds of traffic. Sandbox: no alert was added here.
              </p>
            </div>
            <button type="button" className="btn btn-sm" onClick={() => setReport(null)}>
              Close
            </button>
          </header>
          {report.beacons.length > 0 && <p>Calls home at regular times: {report.beacons.join(', ')}</p>}
          {report.alerts.length > 0 && (
            <div className="tablebox">
              <table className="tbl">
                <tbody>
                  {report.alerts.map((a, i) => (
                    <tr key={i}>
                      <td>
                        <Severity level={a.severity} word={false} />
                      </td>
                      <td>
                        <b>{a.sig_name}</b>
                        <small>{a.description}</small>
                      </td>
                      <td>
                        {a.src_ip} to {a.dst_ip}
                        {a.dst_port > 0 && `, port ${a.dst_port}`}
                      </td>
                      <td>{[a.mitre_tactic, a.mitre_id].filter(Boolean).join(', ')}</td>
                      <td>{a.ts}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      <section>
        <header className="ward-head">
          <div>
            <h2>Saved evidence (Flight Recorder)</h2>
            <p className="secondary">
              {r?.active
                ? `The recorder runs. When WARDEN raises a serious alert, it keeps what happened from ${r.pre_sec} s before to ${r.post_sec} s after.`
                : 'The recorder is not running. It starts with the capture.'}
              {r && r.pending_count > 0 && ` ${r.pending_count} recording${r.pending_count === 1 ? ' is' : 's are'} still being made.`}
              {r && r.evidence_count > 0 && ` ${r.evidence_count} made since the start.`}
            </p>
          </div>
          {isAdmin && r && r.pending_count > 0 && (
            <button type="button" className="btn btn-sm" onClick={() => void act.run(() => api.post('/api/siphon/flight-recorder/flush'), 'The recordings are written')}>
              Write them now
            </button>
          )}
        </header>
        {files.error && <p className="dv-note" role="alert">{files.error}</p>}
        {list.length > 0 ? (
          <div className="tablebox">
            <table className="tbl">
              <thead>
                <tr>
                  <th>File</th>
                  <th>Alert</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {list.map((f) => {
                  const seq = Number(/^alert_(\d+)\.pcap$/.exec(f)?.[1] ?? 0), a = seq ? alerts.data?.alerts.find((x) => x.seq === seq) : undefined;
                  return (
                    <tr key={f}>
                      <td>{f}</td>
                      <td>
                        {a ? (
                          <button type="button" className="link" onClick={() => onGo('warden', String(seq))}>
                            {a.sig_name}
                          </button>
                        ) : seq ? (
                          'No longer in WARDEN'
                        ) : (
                          'From a probe'
                        )}
                        {a && <small>{a.src_ip} to {a.dst_ip}, {a.timestamp}</small>}
                      </td>
                      <td>
                        <div className="dv-buttons row-end">
                          {isAdmin &&
                            MODES.map(([k, name]) => (
                              <button key={k} type="button" className="btn btn-sm" disabled={Boolean(busy)} onClick={() => void open(k, f)}>
                                {name}
                              </button>
                            ))}
                          <a className="btn btn-sm" href={`/api/siphon/evidence/${encodeURIComponent(f)}`} download>
                            Download
                          </a>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          files.data && <p className="dv-note">No recording yet.</p>
        )}
        {isAdmin && span && (
          <form
            className="rec-span"
            onSubmit={(e) => {
              e.preventDefault();
              void act.run(() => api.put('/api/siphon/flight-recorder', { pre_sec: span.pre, post_sec: span.post }), 'Saved');
            }}
          >
            <label>
              Keep <input className="input" type="number" required min={5} max={60} value={span.pre} onChange={(e) => setSpan({ ...span, pre: Number(e.target.value) })} aria-label="Seconds before the alert" /> s before
            </label>
            <label>
              and <input className="input" type="number" required min={5} max={300} value={span.post} onChange={(e) => setSpan({ ...span, post: Number(e.target.value) })} aria-label="Seconds after the alert" /> s after an alert
            </label>
            <button type="submit" className="btn btn-sm" disabled={!r || (span.pre === r.pre_sec && span.post === r.post_sec)}>
              Save
            </button>
          </form>
        )}
      </section>
    </div>
  );
}
