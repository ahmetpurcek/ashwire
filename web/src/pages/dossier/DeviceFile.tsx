import { ChevronDown, FileText } from 'lucide-react';
import { useEffect, useState } from 'react';
import type { NavKey } from '../../App';
import { ActionMenu } from '../../components/ActionMenu';
import { Pop } from '../../components/Pop';
import { Severity } from '../../components/Severity';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import { KIND_NAME, kindOf, nameOf, pictureOf } from '../../lib/device';
import { FORMATS, LEVEL, type Format, type Task } from '../../lib/dossier';
import { formatRate, formatSince } from '../../lib/format';
import { useDevices } from '../../lib/live';
import { useOpenDevice } from '../../lib/openDevice';
import { RISK_HIGH, RISK_MEDIUM } from '../../lib/risk';
import { levelOf } from '../../lib/scans';
import type { DossierHostItem, DossierSummary } from '../../lib/types';
import { useLoad } from '../../lib/useLoad';
import { EventRows } from './Timeline';

const since = (ts?: number) => (ts ? `${formatSince(ts)} ago` : 'never');

/** Everything Ashwire knows about one device, on one page. */
export function DeviceFile({ host: h, tasks, isAdmin, onGo, onReport, onExport, onAskAi }: {
  host: DossierHostItem;
  tasks: Task[];
  isAdmin: boolean;
  onGo: (page: NavKey, param?: string) => void;
  onReport: () => void;
  onExport: (f: Format) => void;
  onAskAi: (prompt?: string) => void;
}) {
  const d = useDevices().byIp.get(h.ip), open = useOpenDevice(), act = useDeviceActions(), name = d ? nameOf(d) : h.hostname || h.ip;
  const own = useLoad<DossierSummary>(`/api/dossier/summary?ip=${encodeURIComponent(h.ip)}&events=200`, { every: 60 }), events = own.data?.timeline ?? [];
  const [tag, setTag] = useState(h.analyst_tag), [note, setNote] = useState(h.analyst_note);
  useEffect(() => {
    setTag(h.analyst_tag);
    setNote(h.analyst_note);
  }, [h.ip, h.analyst_tag, h.analyst_note]);
  const save = (t: string, n: string) => act.run(() => api.put(`/api/dossier/notes/${encodeURIComponent(h.mac || h.ip)}`, { tag: t, note: n }), t || n ? `Saved for ${name}` : `Label and note of ${name} are gone`);
  const measured = h.measured !== false, l = !measured ? 'none' : h.risk_total >= RISK_HIGH ? 'high' : h.risk_total >= RISK_MEDIUM ? 'medium' : 'low';
  const ports = [...(h.ports ?? [])].sort((a, b) => a.port - b.port);

  return (
    <section className="panel file" aria-label={`File of ${name}`}>
      <header className="file-top">
        {d ? <img className="dev-pic" src={pictureOf(d)} alt="" width={64} height={64} /> : <span className="dev-pic inbox-net" aria-hidden="true">IP</span>}
        <div className="file-name">
          <h2 className="truncate">
            {name}
            {h.analyst_tag && <span className="act">{h.analyst_tag}</span>}
            {h.is_arp_blocked && <span className="act">cut off from the internet</span>}
          </h2>
          <p className="secondary">
            {[name !== h.ip && h.ip, h.mac, h.vendor, d ? KIND_NAME[kindOf(d)] : h.device_type, h.os_guess].filter(Boolean).join(', ')}
          </p>
          <p className="secondary">
            Known for {h.discovered_at ? formatSince(h.discovered_at) : 'an unknown time'}, seen {since(h.last_seen)}, ports scanned {since(h.scanned_at)}. {(h.bps_in || h.bps_out) ? `Now ${[h.bps_in && `${formatRate(h.bps_in)}/s in`, h.bps_out && `${formatRate(h.bps_out)}/s out`].filter(Boolean).join(', ')}.` : ''}
          </p>
        </div>
        <div className="tools-row">
          <Pop title="Report about this device" className="btn btn-white" wide={330} label={<><FileText size={15} aria-hidden="true" /> Report <ChevronDown size={14} aria-hidden="true" /></>}>
            {(close) => (
              <div className="pop-list">
                {FORMATS.map(([k, t, what]) => (
                  <button key={k} type="button" onClick={() => { close(); onExport(k); }}>
                    <b>{t}</b>
                    <small>{what}</small>
                  </button>
                ))}
                <button type="button" onClick={() => { close(); onReport(); }}>
                  <b>Choose what goes in</b>
                  <small>Title, names, chapters</small>
                </button>
              </div>
            )}
          </Pop>
          {d && (
            <button type="button" className="btn" onClick={() => open(h.ip)}>
              Open device
            </button>
          )}
          <ActionMenu
            label={`More for ${name}`}
            items={[
              { label: 'Scan its ports', onClick: () => onGo('sonar', h.ip) },
              { label: 'Its packets', onClick: () => onGo('siphon', `ip == ${h.ip}`) },
              { label: 'Its alerts', onClick: () => onGo('warden', h.ip) },
              { label: 'Block a site or limit it', onClick: () => onGo('arbiter', h.ip) },
              { label: 'Automatic response', onClick: () => onGo('aegis') },
              {
                label: 'Ask the AI Analyst',
                onClick: () => onAskAi(`Provide a concise risk triage and hardening checklist for host ${h.ip} (${h.hostname}, OS ${h.os_guess || 'unknown'}, risk ${measured ? `${h.risk_total}/100` : 'Not measured'}, ${h.alert_total} alerts, ${h.vuln_total} CVEs).`),
              },
            ]}
          />
        </div>
      </header>

      <div className="file-body">
        <section className="file-risk" data-l={l} aria-label="Risk">
          <p className="file-score">
            <strong>{measured ? h.risk_total : '?'}</strong>
            <span>
              {measured ? `of 100, ${h.risk_label.toLowerCase()}` : 'not measured'}
              <small>{(h.risk_reasons ?? '').replace(/ · /g, ', ')}</small>
            </span>
          </p>
          {([['WARDEN', 'attacks and alerts', h.risk_warden ?? 0, 65], ['SONAR', 'open ports and CVEs', h.risk_sonar ?? 0, 35]] as const).map(([k, what, v, max]) => (
            <div key={k} className="file-part">
              <span>
                <b>{k}</b> {what}
              </span>
              <span>
                {measured ? v : '?'} of {max}
              </span>
              <span className="hole-bar">
                <i style={{ width: `${(v / max) * 100}%` }} />
              </span>
            </div>
          ))}
        </section>

        <section aria-label="Label and note">
          <h3>Label and note</h3>
          {isAdmin ? (
            <form
              className="file-note"
              onSubmit={(e) => {
                e.preventDefault();
                void save(tag.trim(), note.trim());
              }}
            >
              <input className="input" maxLength={39} value={tag} onChange={(e) => setTag(e.target.value)} placeholder="Label, such as Backup server" aria-label="Label" />
              <textarea className="textarea" maxLength={1000} value={note} onChange={(e) => setNote(e.target.value)} placeholder="Who is responsible, what was agreed, what is allowed" aria-label="Note" />
              <div className="tools-row">
                <button type="submit" className="btn btn-sm btn-white" disabled={tag.trim() === h.analyst_tag && note.trim() === h.analyst_note}>
                  Save
                </button>
                {(h.analyst_tag || h.analyst_note) && (
                  <button type="button" className="btn btn-sm" onClick={() => void act.run(() => api.put(`/api/dossier/notes/${encodeURIComponent(h.mac || h.ip)}`, { tag: '', note: '' }), `Label and note of ${name} are gone`, () => void save(h.analyst_tag, h.analyst_note))}>
                    Remove
                  </button>
                )}
              </div>
            </form>
          ) : (
            <p className="secondary">{h.analyst_note || 'No note.'}</p>
          )}
        </section>

        <section aria-label="What to do">
          <h3>
            What to do <span className="count">{tasks.length}</span>
          </h3>
          {tasks.map((t) => (
            <div key={t.key} className="file-task">
              <Severity level={LEVEL[t.priority]} word={false} />
              <span>
                <b>{t.title}</b>
                {t.used && <span className="act">used in attacks now</span>}
                {t.steps.map((s) => (
                  <small key={s}>{s}</small>
                ))}
                {t.holes > 0 && <small>closes {t.holes} CVE{t.holes === 1 ? '' : 's'}, the worst rated {t.worst.toFixed(1)}</small>}
              </span>
            </div>
          ))}
          {!tasks.length && <p className="secondary">{measured ? 'Nothing: no weakness and no attack is known.' : 'Scan its ports first. Nothing was measured yet.'}</p>}
        </section>

        <section aria-label="Open ports">
          <h3>
            Open ports <span className="count">{h.port_scanned ? h.open_ports : ''}</span>
          </h3>
          {ports.map((p) => {
            const holes = (h.cves ?? []).filter((c) => c.port === p.port), top = Math.max(0, ...holes.map((c) => c.cvss));
            return (
              <details key={p.port} className="file-port">
                <summary>
                  <b>{p.port}</b>
                  <span>
                    {p.service} {[p.product, p.version].filter(Boolean).join(' ')}
                    <small className="truncate">{p.info || (p.is_ssl ? 'encrypted' : 'no banner')}</small>
                  </span>
                  <span>
                    {holes.length > 0 ? (
                      <>
                        <Severity level={levelOf(top)} word={false} /> {holes.length} CVE{holes.length === 1 ? '' : 's'}
                      </>
                    ) : (
                      <small>no known hole</small>
                    )}
                  </span>
                </summary>
                {holes.map((c) => (
                  <p key={c.cve_id}>
                    <Severity level={c.severity} word={false} /> <b>{c.cve_id}</b> {c.cvss.toFixed(1)}
                    {c.kev && <span className="act">used in attacks now</span>}
                    <small>{c.description}</small>
                    {c.recommendation && <small>Fix: {c.recommendation}</small>}
                  </p>
                ))}
                {!holes.length && <p className="secondary">Nothing is known against this version.</p>}
              </details>
            );
          })}
          {!ports.length && <p className="secondary">{h.port_scanned ? 'No port answered.' : 'Its ports were never scanned.'}</p>}
        </section>

        <section className="file-wide" aria-label="What happened">
          <h3>What happened</h3>
          <table className="tbl">
            <tbody>
              <EventRows list={events} short />
            </tbody>
          </table>
          {own.data && !events.length && <p className="secondary">Nothing worth a note happened here.</p>}
        </section>
      </div>
    </section>
  );
}
