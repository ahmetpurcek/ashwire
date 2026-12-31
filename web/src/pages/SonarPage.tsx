import * as Dialog from '@radix-ui/react-dialog';
import { ChevronDown, X } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import type { NavKey } from '../App';
import { devicesText } from '../components/ConfirmContext';
import { Pop } from '../components/Pop';
import { Severity } from '../components/Severity';
import { Skeleton, StateView } from '../components/State';
import { useToast } from '../components/ToastContext';
import { useDeviceActions } from '../lib/actions';
import { api } from '../lib/api';
import { nameOf, pictureOf } from '../lib/device';
import { formatNum, formatSince } from '../lib/format';
import { useDevices } from '../lib/live';
import { useOpenDevice } from '../lib/openDevice';
import { readRoute, replaceParam } from '../lib/route';
import { LIMIT_TEXT, byDanger, closesAll, isSure, levelOf, plain, useScanProgress, type ScanPort, type ScanState } from '../lib/scans';
import type { SonarAuditFinding, SonarTargetDetail, SystemStatus } from '../lib/types';
import { useLoad } from '../lib/useLoad';
import { Checks } from './sonar/Checks';
import { Network } from './sonar/Network';
import { ScanBar } from './sonar/ScanBar';


const worst = (p: ScanPort) => p.vulns.reduce((a, b) => (b.cvss > a.cvss ? b : a), p.vulns[0]);
const protocol = (p: ScanPort) => (p.method?.startsWith('udp') ? 'udp' : p.method === 'ip-proto' ? 'ip' : 'tcp');

/** The network by its worst hole, one device with its ports, and what is behind one port. */
export function SonarPage({ status, isAdmin, onNavigate }: { status: SystemStatus | null; isAdmin: boolean; onNavigate: (page: NavKey, param?: string) => void }) {
  const [at, setAt] = useState(() => readRoute().param);
  useEffect(() => {
    const f = () => readRoute().page === 'sonar' && setAt(readRoute().param);
    window.addEventListener('hashchange', f);
    return () => window.removeEventListener('hashchange', f);
  }, []);
  const devices = useDevices(), act = useDeviceActions(), open = useOpenDevice(), { push } = useToast(), progress = useScanProgress();
  const state = useLoad<ScanState>('/api/sonar/results', { on: ['sonar_progress'], every: 15, gap: 1 }), s = state.data;
  const audit = useLoad<{ findings: SonarAuditFinding[] }>('/api/sonar/findings', { on: ['sonar_progress'], every: 20, gap: 3 });
  const probes = useLoad<{ probes: unknown[] }>('/api/sonar/probes');
  const [picked, setPicked] = useState<Set<string>>(new Set()), [extra, setExtra] = useState(''), [tab, setTab] = useState<'all' | 'vuln' | 'findings'>('all'), [port, setPort] = useState(''), [checks, setChecks] = useState(false);
  const file = useRef<HTMLInputElement>(null);
  const name = (ip: string) => {
    const d = devices.byIp.get(ip);
    return d ? nameOf(d) : ip;
  };

  const targets = useMemo(() => new Map((s?.targets ?? []).map((t) => [t.target_ip, t])), [s]);
  /* what needs a look first, when no device is named in the address */
  const first = useMemo(() => [...targets.values()].sort((a, b) => Number(b.is_scanning) - Number(a.is_scanning) || b.crit_vulns - a.crit_vulns || b.max_cvss - a.max_cvss || b.total_vulns - a.total_vulns || b.open_count - a.open_count)[0]?.target_ip ?? '', [targets]);
  const known = s?.targets.find((x) => x.target_ip === at), ip = known?.target_ip ?? first, now = s?.targets.find((x) => x.target_ip === ip);
  const detail = useLoad<SonarTargetDetail>(ip ? `/api/sonar/results?ip=${encodeURIComponent(ip)}` : '', { on: now?.is_scanning ? ['sonar_progress'] : [], every: now?.is_scanning ? 0 : 30, gap: 1 }), d = detail.data;
  /* the last ports appear with the end of the scan, not with its progress */
  const mark = now && `${now.is_scanning}${now.open_count}/${now.total_vulns}`, again = detail.reload;
  useEffect(() => {
    if (mark) again();
  }, [mark, again]);

  const ports = [...(d?.ports ?? [])].sort((a, b) => a.port - b.port), findings = audit.data?.findings ?? [], mine = findings.filter((f) => f.target_ip === ip), bad = ports.filter((p) => p.vulns.length);
  const shown = tab === 'vuln' ? bad : ports, chosen = shown.find((p) => `${p.port}/${protocol(p)}` === port) ?? [...shown].sort((x, y) => (worst(y)?.cvss ?? 0) - (worst(x)?.cvss ?? 0))[0];
  const pick = (x: string) => {
    replaceParam('sonar', x);
    setAt(x);
    setPort('');
  };

  /* somebody came here to scan this device, and it has no result yet */
  const wanted = s && !known && devices.byIp.has(at) ? at : '';
  useEffect(() => {
    if (wanted) setPicked(new Set([wanted]));
  }, [wanted]);

  const dev = devices.byIp.get(ip), holes = bad.reduce((n, p) => n + p.vulns.length, 0);
  if (!s) return state.error ? <StateView kind="error" title="The scans did not load" action={<button type="button" className="btn btn-white" onClick={state.reload}>Try again</button>}>{state.error}</StateView> : <Skeleton rows={9} />;
  const running = Boolean(progress?.running || s.running), demo = Boolean(status?.demo_mode), rules = s.cve_rules + s.cve_user_rules;

  return (
    <div className="deck sonar">
      <section className="panel exam" aria-label="Scan">
        {dev && <img className="dev-pic" src={pictureOf(dev)} alt="" width={58} height={58} />}
        <div className="exam-say">
          <h2 className="truncate">{!ip ? 'Nothing is scanned yet' : now?.is_scanning ? `${name(ip)} is being scanned` : holes ? `${name(ip)} has ${holes} known hole${holes === 1 ? '' : 's'}` : `${name(ip)} has no known hole`}</h2>
          <p>
            {d ? (
              <>
                {d.os_guess && `${d.os_guess}, ${d.os_confidence}% sure. `}
                {d.open_count} open, {d.closed_count ?? 0} closed, {d.filtered_count ?? 0} filtered{(d.open_filtered_count ?? 0) > 0 && `, ${d.open_filtered_count} open or filtered`}. {d.total_scanned} of {d.total_target_ports} ports scanned{d.scan_time_sec ? ` in ${d.scan_time_sec.toFixed(1)} s` : ''}
                {d.actual_pps ? `, ${Math.round(d.actual_pps)} packets/s` : ''}
              </>
            ) : (
              !ip && 'Tick devices below and press Scan, or import a report.'
            )}
          </p>
        </div>
        <ScanBar targets={[...picked, ...extra.split(/[\s,;]+/).filter(Boolean)]} running={running} progress={progress} isAdmin={isAdmin} demo={demo} />
        {[...(d?.limits ?? []).map((l) => LIMIT_TEXT[l]), d?.cancelled && `The scan was stopped after ${d.total_scanned} ports. The others are not known.`, (d?.results_overflow ?? 0) > 0 && `${d!.results_overflow} more ports answered than can be kept. Scan smaller ranges to see them.`].filter(Boolean).map((t) => (
          <p key={String(t)} className="dv-warn">
            {t}
          </p>
        ))}
      </section>

        <Network targets={targets} open={ip} onOpen={pick} picked={picked} setPicked={setPicked} extra={extra} setExtra={setExtra} isAdmin={isAdmin}>
          <footer className="cve-data">
            <p>{s.cve_updating ? 'Updating the CVE data' : !(rules + s.nvd_rules) ? 'No CVE data' : s.cve_updated ? `CVE data, ${formatSince(s.cve_updated)} old` : 'CVE data: a sample, never updated'}</p>
            <Pop title="CVE data, import and own checks" wide={400} label={<>Data and checks <ChevronDown size={14} aria-hidden="true" /></>}>
              {() => (
                <div className="pop-body">
                  <section>
                    <p title={`${rules} built-in rules, ${s.nvd_rules} from NVD, ${s.kev_count} used in attacks (CISA KEV)`}>
                      {s.cve_updating ? s.cve_update_msg || 'The CVE data is being updated' : !(rules + s.nvd_rules) ? 'No CVE data: nothing can be compared' : `CVE data: ${formatNum(rules)} rules, ${formatNum(s.nvd_rules)} NVD, ${s.kev_count} KEV, ${s.cve_updated ? `${formatSince(s.cve_updated)} old` : 'a sample, never updated'}`}
                    </p>
                    {isAdmin && (
                      <div className="tools-row">
                        <button type="button" className="btn btn-sm" disabled={s.cve_updating || demo} title={demo ? 'Not in the demo network' : undefined} onClick={() => void act.run(() => api.post('/api/sonar/cve/update'), 'The CVE data is being updated')}>
                          {s.cve_updating ? 'Updating' : 'Update CVEs'}
                        </button>
                        <button type="button" className="btn btn-sm" title="Reads the CVE data again and compares all results" onClick={() => void act.run(() => api.post('/api/sonar/cve/reload'), 'All results were compared again')}>
                          Reload
                        </button>
                        <button type="button" className="btn btn-sm" onClick={() => file.current?.click()} title="A report of Nmap, Masscan or Nessus">
                          Import
                        </button>
                        <button type="button" className="btn btn-sm" onClick={() => setChecks(true)}>
                          Custom checks ({probes.data?.probes.length ?? 0})
                        </button>
                      </div>
                    )}
                  </section>
                </div>
              )}
            </Pop>
            <input
              ref={file}
              type="file"
              hidden
              accept=".xml,.json,.nessus"
              onChange={async (e) => {
                const f = e.target.files?.[0];
                e.target.value = '';
                if (!f) return;
                try {
                  const r = await api.postRaw<{ format: string; hosts: number; ports: number; vulns: number }>('/api/sonar/import', await f.text(), 'text/plain');
                  push(`${r.format}: imported ${devicesText(r.hosts)}, ${r.ports} ports, ${r.vulns} CVE`);
                } catch (err) {
                  push(err instanceof Error ? err.message : 'The file could not be read', 'error');
                }
              }}
            />
          </footer>
        </Network>

        <section className="panel" aria-label={`Ports of ${name(ip)}`}>
          <header className="bench-head">
              <div className="seg seg-small" role="group" aria-label="Show">
                {(
                  [
                    ['all', 'All ports', ports.length],
                    ['vuln', 'Vulnerable', bad.length],
                    ['findings', 'Findings', mine.length],
                  ] as const
                ).map(([k, t, c]) => (
                  <button key={k} type="button" aria-pressed={tab === k} onClick={() => setTab(k)}>
                    {t} {c}
                  </button>
                ))}
              </div>
              <div className="tools-row">
                {devices.byIp.has(ip) && (
                  <button type="button" className="btn btn-sm" onClick={() => open(ip)}>
                    Open device
                  </button>
                )}
                <button type="button" className="btn btn-sm" onClick={() => onNavigate('siphon', `ip == ${ip}`)}>
                  Packets
                </button>
              </div>
            </header>
            {detail.error && !d && <p className="dv-note bench-none" role="alert">{detail.error}</p>}
            <div className="bench-table">
              {tab === 'findings' ? (
                <table className="tbl">
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Port</th>
                      <th>Check</th>
                      <th>Evidence</th>
                      <th>Fix</th>
                    </tr>
                  </thead>
                  <tbody>
                    {mine.map((f, i) => (
                      <tr key={i}>
                        <td>
                          <Severity level={f.severity} />
                        </td>
                        <td>{f.port}</td>
                        <td>
                          <b>{f.title}</b>
                          <small>{f.id}</small>
                        </td>
                        <td className="hunt-what">{f.evidence}</td>
                        <td>{f.recommendation}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <div className="holes" role="listbox" aria-label="Ports">
                  {shown.map((p) => {
                    const w = worst(p), key = `${p.port}/${protocol(p)}`, info = [p.info, p.banner].filter((x, i, a) => x && a.indexOf(x) === i).join(' | ');
                    return (
                      <button key={key} type="button" role="option" aria-selected={chosen === p} onClick={() => setPort(key)}>
                        <span className="hole-port">
                          <b>{p.port}</b>
                          <small>{protocol(p)}</small>
                        </span>
                        <span className="hole-what">
                          <span>
                            <b>{p.service}</b> {[p.product, p.version].filter(Boolean).join(' ')}
                            {p.is_ssl && <small> encrypted</small>}
                          </span>
                          <small className="truncate" title={info}>
                            {info || 'no banner'}
                          </small>
                        </span>
                        <span className="hole-cve">
                          {w ? (
                            <>
                              <span>
                                <Severity level={w.severity} word={false} /> <b>{w.cvss.toFixed(1)}</b> {w.cve}
                                {p.vulns.length > 1 && <small> +{p.vulns.length - 1}</small>}
                              </span>
                              <span className="hole-bar" data-l={levelOf(w.cvss)}>
                                <i style={{ width: `${w.cvss * 10}%` }} />
                              </span>
                            </>
                          ) : (
                            <small>no known hole</small>
                          )}
                        </span>
                        <span className="hole-net">
                          {p.status}
                          <small>{[p.method, p.rtt_ms && `${p.rtt_ms.toFixed(1)} ms`, p.ttl && `TTL ${p.ttl}`].filter(Boolean).join(', ')}</small>
                        </span>
                      </button>
                    );
                  })}
                </div>
              )}
              {d && (tab === 'findings' ? !mine.length : !shown.length) && (
                <p className="dv-note bench-none">{tab === 'findings' ? 'No misconfiguration found. The scan looks for them when “Misconfigurations” is ticked.' : tab === 'vuln' ? 'No port with a known CVE.' : d.is_scanning ? 'Ports appear here as they are found.' : 'No port answered.'}</p>
              )}
            </div>
          </section>

        <section className="panel" aria-label="Behind the port">
          {ip && tab !== 'findings' && chosen ? (
            <>
            <header className="bench-head">
              <h3>
                {chosen.port}/{protocol(chosen)} {chosen.service}
              </h3>
              <p className="secondary truncate">
                {[chosen.product, chosen.version].filter(Boolean).join(' ') || 'Unknown program'}
                {chosen.version_confidence ? `, ${chosen.version_confidence}% sure` : ''}
                {chosen.vulns.length > 0 ? `. ${chosen.vulns.length} CVE, the worst rated ${worst(chosen).cvss.toFixed(1)}` : '. No known CVE'}
                {chosen.vulns.length > 1 && closesAll(chosen.vulns) && (
                  <>
                    . Version <b>{closesAll(chosen.vulns)}</b> closes all of them
                  </>
                )}
              </p>
            </header>
            {chosen.vulns.length > 0 && (
              <div className="bench-cves">
                {[...chosen.vulns].sort(byDanger).map((v) => (
                  <div key={v.cve} className="cve">
                    <p>
                      <Severity level={v.severity} word={false} />
                      <b>{v.cve}</b> CVSS {v.cvss.toFixed(1)}
                      {v.epss > 0 && `, EPSS ${v.epss < 0.01 ? '<1' : Math.round(v.epss * 100)}%`}
                      {v.kev && <b className="tag">CISA KEV</b>}
                      {!isSure(v) && (
                        <span className="cve-maybe" title="Linux distributions often patch without a new version number. Check the package.">
                          backport?
                        </span>
                      )}
                      <span>{plain(v)}</span>
                    </p>
                    <p className="secondary">
                      {v.recommendation && `Fix: ${isSure(v) ? v.recommendation : v.recommendation.replace(/\s*Verify distro backport patch\.?/, '')}.`.replace('..', '.')}
                      {v.affected_range && ` Affects ${v.affected_range.replace(/\|\|/g, ' or ')}.`}
                    </p>
                  </div>
                ))}
              </div>
            )}
            </>
          ) : (
            <p className="dv-note bench-none side-note">{tab === 'findings' ? 'Findings are settings that let people in without a hole: open shares, weak encryption, databases without a password.' : 'Choose a port to see what is behind it.'}</p>
          )}
        </section>

      <Dialog.Root open={checks} onOpenChange={setChecks}>
        <Dialog.Portal>
          <Dialog.Overlay className="dialog-overlay" />
          <Dialog.Content className="dialog-content bench-dialog" aria-describedby={undefined}>
            <div className="dialog-header">
              <Dialog.Title asChild>
                <h2>Custom checks</h2>
              </Dialog.Title>
              <Dialog.Close asChild>
                <button type="button" className="btn btn-ghost btn-icon" aria-label="Close">
                  <X size={15} aria-hidden="true" />
                </button>
              </Dialog.Close>
            </div>
            <Checks
              isAdmin={isAdmin}
              demo={demo}
              onFindings={() => {
                setChecks(false);
                setTab('findings');
              }}
            />
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </div>
  );
}
