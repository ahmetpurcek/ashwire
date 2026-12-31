import { Plus, Search } from 'lucide-react';
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import type { NavKey } from '../App';
import { ActionMenu } from '../components/ActionMenu';
import { devicesText } from '../components/ConfirmContext';
import { Severity } from '../components/Severity';
import { Skeleton, StateView } from '../components/State';
import { useToast } from '../components/ToastContext';
import { useDeviceActions } from '../lib/actions';
import { api } from '../lib/api';
import { nameOf, pictureOf } from '../lib/device';
import { formatNum, formatSince } from '../lib/format';
import { useDevices } from '../lib/live';
import { readRoute } from '../lib/route';
import { URGENCY, fixesOf, plain, servicesOf, useScanProgress, useScans, type Fix } from '../lib/scans';
import type { SonarTargetSummary, SystemStatus } from '../lib/types';
import { Checks, Findings } from './sonar/Checks';
import { FixPanel, ServicePanel, TargetPanel } from './sonar/Panels';
import { ScanDialog } from './sonar/ScanDialog';

const TABS = [['', 'Fix first'], ['devices', 'Devices'], ['ports', 'Ports'], ['settings', 'Bad settings'], ['checks', 'Own checks']] as const;

/** The address: a part (`#/sonar/devices`), one scanned address, `fix:<program>` or `port:<number>/tcp`. */
export function SonarPage({ status, isAdmin, device, onNavigate, onAskAi }: { status: SystemStatus | null; isAdmin: boolean; device: string; onNavigate: (page: NavKey, param?: string) => void; onAskAi: (p?: string) => void }) {
  const [at, setAt] = useState(() => readRoute().param);
  useEffect(() => {
    const f = () => readRoute().page === 'sonar' && setAt(readRoute().param);
    window.addEventListener('hashchange', f);
    return () => window.removeEventListener('hashchange', f);
  }, []);
  const ip = /^[0-9a-fA-F:.]{3,45}$/.test(at) && /[.:]/.test(at) ? at : '';
  const [part, setPart] = useState('');   /* where one was when a device was opened */
  const tab = TABS.some(([k]) => k && k === at) ? at : at.startsWith('port:') ? 'ports' : at.startsWith('fix:') || !at ? '' : part;
  useEffect(() => setPart(tab), [tab]);

  const { state, details } = useScans(), progress = useScanProgress(), devices = useDevices(), act = useDeviceActions(), { push } = useToast();
  const [q, setQ] = useState(''), [scan, setScan] = useState<string[] | null>(null);
  const [first, setFirst] = useState(() => window.matchMedia('(min-width: 1371px)').matches);
  const file = useRef<HTMLInputElement>(null);
  const ask = q.trim().toLowerCase();
  const name = (x: string) => {
    const d = devices.byIp.get(x);
    return d ? nameOf(d) : x;
  };

  const fixes = useMemo(() => fixesOf(details.values()), [details]), services = useMemo(() => servicesOf(details.values()), [details]);
  const has = (...t: string[]) => !ask || t.some((x) => x?.toLowerCase().includes(ask));
  const shownFixes = fixes.filter((f) => has(f.name, f.service, ...f.vulns.map((v) => v.cve), ...f.places.flatMap((p) => [p.ip, name(p.ip)])));
  const fix = at.startsWith('fix:') ? fixes.find((f) => f.key === at.slice(4)) : !at && first ? shownFixes[0] : undefined;
  const service = at.startsWith('port:') ? services.find((s) => s.key === at.slice(5)) : undefined;

  const go = (param: string) => onNavigate('sonar', param);
  const close = () => {
    setFirst(false);
    go(tab);
  };
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && (fix || service || ip) && !device && !(e.target as HTMLElement).closest?.('input, textarea, [role="menu"]') && !document.querySelector('[role="dialog"], [role="alertdialog"]')) close();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  });

  const s = state.data;
  if (!s) return state.error ? <StateView kind="error" title="The scans did not load" action={<button type="button" className="btn btn-white" onClick={state.reload}>Try again</button>}>{state.error}</StateView> : <Skeleton rows={9} />;

  const scanned = new Set(s.targets.map((t) => t.target_ip)), never = devices.list.filter((d) => !scanned.has(d.ip) && d.visibility !== 'absent');
  const urgent = fixes.filter((f) => ['used', 'likely', 'grave'].includes(f.urgency)).length;
  const head = tab ? TABS.find(([k]) => k === tab)![1] : !s.target_count ? 'Nothing scanned yet' : urgent ? `${urgent} to fix first` : fixes.length ? 'Nothing urgent' : 'No known weakness';
  const running = progress?.running || s.running;

  const rows = (list: Fix[]) =>
    list.map((f) => {
      const ips = [...new Set(f.places.map((p) => p.ip))];
      return (
        <div key={f.key} className="fix" role="listitem" data-chosen={fix?.key === f.key} onClick={() => go(`fix:${f.key}`)}>
          <Severity level={f.vulns.reduce((a, b) => (b.cvss > a.cvss ? b : a)).severity} word={false} />
          <span className="inbox-what">
            <button type="button" className="dt-name">{f.name}</button>
            <small>
              {f.vulns.length} weakness{f.vulns.length === 1 ? '' : 'es'}, {f.worst.cve}: {plain(f.worst)}
            </small>
          </span>
          <span className="fix-pics">
            {ips.slice(0, 4).map((x) => {
              const d = devices.byIp.get(x);
              return d ? <img key={x} className="dev-pic" src={pictureOf(d)} alt="" title={nameOf(d)} width={30} height={30} loading="lazy" /> : null;
            })}
            <span className="truncate">{ips.length === 1 ? name(ips[0]) : devicesText(ips.length)}</span>
          </span>
          <span className="fix-num" title="How likely an attack within 30 days is (EPSS)">
            {f.worst.epss > 0 ? `${f.worst.epss < 0.01 ? '<1' : Math.round(f.worst.epss * 100)}%` : '?'}
          </span>
          <span className="fix-num" title="How bad the worst weakness is (CVSS, up to 10)">
            {Math.max(...f.vulns.map((v) => v.cvss)).toFixed(1)}
          </span>
        </div>
      );
    });

  const stateOf = (t: SonarTargetSummary): ReactNode =>
    t.is_scanning ? `${Math.round((t.total_scanned / Math.max(1, t.total_target_ports)) * 100)}% done` : t.cancelled ? 'Stopped early' : t.limits.length || t.results_overflow ? 'Limited' : 'Complete';

  return (
    <div className="ward-row">
      <section className="panel ward sonar" aria-label="SONAR">
        <header className="ward-top">
          <h2>{head}</h2>
          {!tab && s.target_count > 0 && (
            <p className="secondary">
              on {devicesText(s.target_count)}
              {s.target_count > s.targets.length && `, the ${s.targets.length} worst are shown`}
            </p>
          )}
          <nav className="seg" aria-label="Parts of SONAR">
            {TABS.map(([k, t]) => (
              <button key={k} type="button" aria-pressed={tab === k} onClick={() => go(k)}>
                {t}
              </button>
            ))}
          </nav>
        </header>

        <div className="ward-tools">
          {isAdmin && (
            <button type="button" className="btn btn-white" disabled={running} onClick={() => setScan([])}>
              <Plus size={15} aria-hidden="true" />
              New scan
            </button>
          )}
          {never.length > 0 && s.target_count > 0 && isAdmin && (
            <button type="button" className="fchip" disabled={running} onClick={() => setScan(never.map((d) => d.ip))} title="Choose them for a scan">
              Never scanned <span>{never.length}</span>
            </button>
          )}
          <span className="secondary sonar-db">
            {s.cve_updating
              ? s.cve_update_msg || 'The list of weaknesses is being updated'
              : !(s.cve_rules + s.cve_user_rules + s.nvd_rules)
                ? 'The list of known weaknesses is missing, so none can be found'
                : `Compared with ${formatNum(s.cve_rules + s.cve_user_rules + s.nvd_rules)} known weaknesses, ${s.cve_updated ? `${formatSince(s.cve_updated)} old` : 'only a sample so far'}`}
          </span>
          {isAdmin && !s.cve_updated && !s.cve_updating && !status?.demo_mode && (
            <button type="button" className="btn btn-sm" onClick={() => void act.run(() => api.post('/api/sonar/cve/update'), 'The full list is being fetched')}>
              Fetch the full list
            </button>
          )}
          {tab !== 'checks' && (
            <label className="dash-search">
              <Search size={15} aria-hidden="true" />
              <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Program, CVE, device or port" aria-label="Search the results" spellCheck={false} />
            </label>
          )}
          {isAdmin && (
            <ActionMenu
              label="More"
              items={[
                { label: 'Bring in a scan of Nmap, Masscan or Nessus', onClick: () => file.current?.click() },
                { label: 'Update the list of weaknesses', disabled: s.cve_updating || status?.demo_mode, title: status?.demo_mode ? 'Not in the demo network' : undefined, onClick: () => void act.run(() => api.post('/api/sonar/cve/update'), 'The list is being updated') },
                { label: 'Compare all results again', onClick: () => void act.run(() => api.post('/api/sonar/cve/reload'), 'All results were compared again') },
              ]}
            />
          )}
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
                push(`${r.format}: ${r.hosts} devices, ${r.ports} ports and ${r.vulns} weaknesses brought in`);
              } catch (err) {
                push(err instanceof Error ? err.message : 'The file could not be read', 'error');
              }
            }}
          />
        </div>

        {running && (
          <div className="scan-run" role="status">
            <p>
              <b>The scan runs</b>
              {progress && ` on ${devicesText(progress.targets)}, ${formatNum(progress.scanned)} of ${formatNum(progress.total)} ports, ${formatNum(progress.open)} open`}
            </p>
            <span className="risk-bar">
              <i style={{ width: `${progress ? (progress.scanned / Math.max(1, progress.total)) * 100 : 0}%` }} />
            </span>
            {isAdmin && (
              <button type="button" className="btn btn-sm" onClick={() => void act.run(() => api.del('/api/sonar/scan'), 'The scan was stopped. What it found stays')}>
                Stop
              </button>
            )}
          </div>
        )}

        {!s.target_count && tab !== 'checks' && tab !== 'settings' ? (
          <StateView
            kind="empty"
            title="No device was scanned yet"
            action={
              isAdmin && (
                <button type="button" className="btn btn-white" onClick={() => setScan(devices.list.map((d) => d.ip))}>
                  Scan all {devicesText(devices.list.length)}
                </button>
              )
            }
          >
            SONAR asks each device which ports are open and what runs there, and compares it with known weaknesses.
          </StateView>
        ) : (
          <>
            {!tab && (
              <div className="fixes" role="list" aria-label="What to fix">
                {shownFixes.length > 0 && (
                  <div className="fix fix-head" aria-hidden="true">
                    <span />
                    <span>Update</span>
                    <span>Where</span>
                    <span className="fix-num">Likely</span>
                    <span className="fix-num">Harm</span>
                  </div>
                )}
                {URGENCY.map(([k, title, why]) => {
                  const list = shownFixes.filter((f) => f.urgency === k);
                  return (
                    list.length > 0 && (
                      <section key={k} aria-label={title}>
                        <header>
                          <h3>{title}</h3>
                          <p className="secondary">{why}</p>
                        </header>
                        {rows(list)}
                      </section>
                    )
                  );
                })}
                {!shownFixes.length && <StateView kind="empty" title={fixes.length ? 'Nothing matches' : 'No known weakness'}>{fixes.length ? '' : details.size || !s.targets.some((t) => t.total_vulns) ? 'None of the programs found is on the list. That does not prove they are safe.' : 'The results are loading.'}</StateView>}
              </div>
            )}
            {tab === 'devices' && (
              <div className="ward-scroll">
                <div className="tablebox">
                  <table className="tbl">
                    <thead>
                      <tr>
                        <th>Device</th>
                        <th>Open ports</th>
                        <th>Weaknesses</th>
                        <th>Worst</th>
                        <th>System</th>
                        <th>Scan</th>
                      </tr>
                    </thead>
                    <tbody>
                      {s.targets
                        .filter((t) => has(t.target_ip, name(t.target_ip), details.get(t.target_ip)?.os_guess ?? '', ...(details.get(t.target_ip)?.ports.flatMap((p) => [String(p.port), p.service, p.product]) ?? [])))
                        .map((t) => {
                          const d = devices.byIp.get(t.target_ip);
                          return (
                            <tr key={t.target_ip} data-chosen={ip === t.target_ip} className="tr-open" onClick={() => go(t.target_ip)}>
                              <td>
                                <span className="talk-end">
                                  {d ? <img className="dev-pic" src={pictureOf(d)} alt="" width={36} height={36} loading="lazy" /> : <span className="dev-pic inbox-net" aria-hidden="true">IP</span>}
                                  <button type="button" className="dt-name">
                                    {name(t.target_ip)}
                                    <small>{t.target_ip}</small>
                                  </button>
                                </span>
                              </td>
                              <td>{t.open_count}</td>
                              <td>
                                {t.total_vulns || 'None'}
                                {t.crit_vulns > 0 && <small>{t.crit_vulns} critical</small>}
                              </td>
                              <td>{t.total_vulns ? t.max_cvss.toFixed(1) : ''}</td>
                              <td>{details.get(t.target_ip)?.os_guess ?? ''}</td>
                              <td>
                                {stateOf(t)}
                                <small>{t.scan_type}</small>
                              </td>
                            </tr>
                          );
                        })}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
            {tab === 'ports' && (
              <div className="ward-scroll">
                <div className="tablebox">
                  <table className="tbl">
                    <thead>
                      <tr>
                        <th>Port</th>
                        <th>Service</th>
                        <th>Open on</th>
                        <th>What runs there</th>
                        <th>Weaknesses</th>
                      </tr>
                    </thead>
                    <tbody>
                      {services
                        .filter((x) => has(String(x.port), x.service, ...x.places.flatMap((p) => [p.ip, name(p.ip), p.port.product])))
                        .map((x) => {
                          const runs = [...new Set(x.places.map((p) => [p.port.product, p.port.version].filter(Boolean).join(' ')).filter(Boolean))], bad = x.places.filter((p) => p.port.vulns.length).length;
                          return (
                            <tr key={x.key} className="tr-open" data-chosen={service?.key === x.key} onClick={() => go(`port:${x.key}`)}>
                              <td>
                                <button type="button" className="dt-name">
                                  {x.port}
                                  {x.protocol !== 'tcp' && ` ${x.protocol}`}
                                </button>
                              </td>
                              <td>{x.service || 'Unknown'}</td>
                              <td>
                                <span className="score">
                                  <b>{x.places.length}</b>
                                  <span className="risk-bar">
                                    <i style={{ width: `${(x.places.length / Math.max(1, services[0].places.length)) * 100}%` }} />
                                  </span>
                                </span>
                              </td>
                              <td>
                                {runs.slice(0, 3).join(', ')}
                                {runs.length > 3 && ` and ${runs.length - 3} more`}
                              </td>
                              <td>{bad ? `On ${bad === x.places.length ? 'all' : bad}` : 'None known'}</td>
                            </tr>
                          );
                        })}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
            {tab === 'settings' && <Findings q={ask} onTarget={go} />}
            {tab === 'checks' && <Checks isAdmin={isAdmin} demo={Boolean(status?.demo_mode)} onFindings={() => go('settings')} />}
          </>
        )}
      </section>

      {!device && fix && <FixPanel key={fix.key} fix={fix} isAdmin={isAdmin && !running} onTarget={go} onScan={setScan} onClose={close} onAskAi={onAskAi} />}
      {!device && service && <ServicePanel s={service} isAdmin={isAdmin && !running} onTarget={go} onScan={setScan} onClose={close} />}
      {!device && ip && <TargetPanel key={ip} ip={ip} isAdmin={isAdmin && !running} onScan={setScan} onClose={close} onGo={onNavigate} />}
      {scan && <ScanDialog first={scan} scanned={scanned} demo={Boolean(status?.demo_mode)} onClose={() => setScan(null)} />}
    </div>
  );
}
