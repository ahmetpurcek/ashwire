import { useCallback, useEffect, useState } from 'react';
import { Copy, ExternalLink, Plus } from 'lucide-react';
import { ActionMenu } from '../components/ActionMenu';
import { useConfirm } from '../components/ConfirmContext';
import { useToast } from '../components/ToastContext';
import { api } from '../lib/api';
import { formatSince } from '../lib/format';

interface SiteAlert {
  seq: number;
  name: string;
  severity: string;
  src: string;
  dst: string;
  time: string;
}

/** Written by another machine: every field may be missing. */
interface SiteReport {
  url?: string;
  network?: string;
  devices?: number;
  watched?: number;
  monitoring?: boolean;
  waiting?: number;
  critical?: number;
  high?: number;
  medium?: number;
  low?: number;
  alerts?: SiteAlert[];
}

interface Site {
  id: number;
  name: string;
  last_seen: number;
  state: 'waiting' | 'ok' | 'silent';
  report: SiteReport | null;
}

interface SitesResponse {
  sites: Site[];
  centre: { joined: boolean; url?: string; last_ok?: number; problem?: string };
}

const TONE: Record<string, string> = { CRITICAL: 'pill-critical', HIGH: 'pill-high', MEDIUM: 'pill-amber' };

/** Trouble first: silent sites, then the most serious open alerts. */
function weight(s: Site): number {
  const r = s.report;
  return (s.state === 'silent' ? 1e9 : 0) + (r?.critical ?? 0) * 1e6 + (r?.high ?? 0) * 1e3 + (r?.medium ?? 0);
}

function stateText(s: Site): string {
  if (s.state === 'waiting') return 'Waiting for the first report';
  if (s.state === 'silent') return `No report for ${formatSince(s.last_seen)}`;
  return s.report?.monitoring ? 'Monitoring' : 'Monitoring is stopped there';
}

function SiteCard({ site, isAdmin, onRemove }: { site: Site; isAdmin: boolean; onRemove: () => void }) {
  const [open, setOpen] = useState(false);
  const r = site.report;
  const alerts = Array.isArray(r?.alerts) ? r.alerts : [];
  const total = (r?.critical ?? 0) + (r?.high ?? 0) + (r?.medium ?? 0) + (r?.low ?? 0);
  const url = r?.url?.startsWith('https://') ? r.url : '';
  const dot = site.state === 'silent' ? 'dot-ember' : site.state === 'ok' && r?.monitoring ? 'dot-signal' : 'dot-amber';

  return (
    <article className="panel site-card">
      <div className="settings-title-row">
        <span className={`dot ${dot}`} aria-hidden="true" />
        <span className="panel-title truncate">{site.name}</span>
        <span className="site-card-end">
          {isAdmin && <ActionMenu label={`Actions for ${site.name}`} items={[{ label: 'Remove site', danger: true, onClick: onRemove }]} />}
        </span>
      </div>
      <span className="muted settings-desc">{stateText(site)}</span>
      {r && (
        <>
          <div className="site-counts">
            {(
              [
                ['Critical', r.critical, 'var(--color-accent-text)'],
                ['High', r.high, 'var(--color-high)'],
                ['Medium', r.medium, ''],
                ['Low', r.low, ''],
              ] as const
            ).map(([label, n, color]) => (
              <div key={label}>
                <div className="mono site-count" style={n && color ? { color } : undefined}>{n ?? 0}</div>
                <div className="muted settings-desc">{label}</div>
              </div>
            ))}
          </div>
          <span className="muted settings-desc">
            {r.devices ?? 0} devices, {r.watched ?? 0} watched{r.network ? ` · ${r.network}` : ''}
            {r.waiting ? ` · ${r.waiting} responses waiting for approval` : ''}
          </span>
          {open && (
            <ul className="site-alerts">
              {alerts.map((a) => (
                <li key={a.seq}>
                  <span className={`pill ${TONE[a.severity] ?? 'pill-steel'}`}>{a.severity}</span>
                  <span>
                    {a.name}
                    <span className="mono muted site-alert-line">{a.src} → {a.dst} · {a.time}</span>
                  </span>
                  {url && (
                    <a href={`${url}/#/warden/${a.seq}`} target="_blank" rel="noreferrer" aria-label={`Open ${a.name} at ${site.name}`}>
                      <ExternalLink size={14} aria-hidden="true" />
                    </a>
                  )}
                </li>
              ))}
              {total > alerts.length && <li className="muted">and {total - alerts.length} more, see the console of the site</li>}
            </ul>
          )}
          <div className="settings-btn-row">
            {total > 0 && (
              <button type="button" className="btn btn-sm" aria-expanded={open} onClick={() => setOpen(!open)}>
                {open ? 'Hide alerts' : `Show ${total} open alerts`}
              </button>
            )}
            {url && (
              <a className="btn btn-sm" href={url} target="_blank" rel="noreferrer">
                <ExternalLink size={13} aria-hidden="true" /> Open console
              </a>
            )}
          </div>
        </>
      )}
    </article>
  );
}

export function SitesPage({ isAdmin }: { isAdmin: boolean }) {
  const { push } = useToast();
  const confirm = useConfirm();
  const [data, setData] = useState<SitesResponse | null>(null);
  const [name, setName] = useState('');
  const [address, setAddress] = useState(window.location.origin);
  const [made, setMade] = useState<{ name: string; token: string; key_pin: string } | null>(null);
  const [code, setCode] = useState('');

  const load = useCallback(() => {
    api.get<SitesResponse>('/api/sites').then(setData).catch(() => {});
  }, []);
  useEffect(() => {
    load();
    const t = window.setInterval(load, 10000);
    return () => window.clearInterval(t);
  }, [load]);

  async function run(call: Promise<unknown>, done: string) {
    try {
      await call;
      push(done);
      load();
      return true;
    } catch (err) {
      push(err instanceof Error ? err.message : 'That did not work', 'error');
      return false;
    }
  }

  const sites = [...(data?.sites ?? [])].sort((a, b) => weight(b) - weight(a) || a.name.localeCompare(b.name));
  const centre = data?.centre;
  const joinCode = made ? `${address.trim().replace(/\/+$/, '')}/site/${made.token}/${made.key_pin}` : '';

  return (
    <div className="page-scroll sites-page">
      {sites.length > 0 ? (
        <div className="sites-grid">
          {sites.map((s) => (
            <SiteCard
              key={s.id}
              site={s}
              isAdmin={isAdmin}
              onRemove={async () => {
                if (
                  await confirm({
                    title: `Remove ${s.name}?`,
                    description: 'Its reports are no longer accepted and it disappears from this page. The Ashwire at the site keeps working.',
                    confirmLabel: 'Remove site',
                    danger: true,
                  })
                )
                  await run(api.del(`/api/sites?id=${s.id}`), 'Site removed');
              }}
            />
          ))}
        </div>
      ) : (
        <div className="panel">
          <span className="panel-title">All your sites on one page</span>
          <span className="muted">
            Each branch, building or dormitory runs its own Ashwire, detects on its own and keeps its own data. It sends a
            summary here every 30 seconds: how it is doing and its most urgent alerts. The sites may use the same address
            ranges, and none of them needs an open port.
          </span>
        </div>
      )}

      {isAdmin && (
        <div className="grid-2">
          <div className="panel">
            <span className="panel-title">Add a site</span>
            {made ? (
              <>
                <span className="muted settings-desc">
                  At {made.name}, open Ashwire → Sites → “Report to a central Ashwire” and paste this code. It is shown only once.
                </span>
                <div className="field">
                  <label className="field-label" htmlFor="site-address">Address at which the site reaches this machine</label>
                  <input id="site-address" className="input mono" value={address} onChange={(e) => setAddress(e.target.value)} />
                </div>
                <code className="mono site-code">{joinCode}</code>
                <div className="settings-btn-row">
                  <button
                    type="button"
                    className="btn btn-white"
                    onClick={() =>
                      navigator.clipboard.writeText(joinCode).then(
                        () => push('Join code copied'),
                        () => push('Copying is not allowed here, please select the code', 'error'),
                      )
                    }
                  >
                    <Copy size={13} aria-hidden="true" /> Copy code
                  </button>
                  <button type="button" className="btn" onClick={() => setMade(null)}>Done</button>
                </div>
              </>
            ) : (
              <form
                className="settings-stack"
                onSubmit={async (e) => {
                  e.preventDefault();
                  try {
                    const r = await api.post<{ token: string; key_pin: string }>('/api/sites', { name: name.trim() });
                    setMade({ name: name.trim(), ...r });
                    setName('');
                    load();
                  } catch (err) {
                    push(err instanceof Error ? err.message : 'That did not work', 'error');
                  }
                }}
              >
                <div className="field">
                  <label className="field-label" htmlFor="site-name">Name of the site</label>
                  <input id="site-name" className="input" maxLength={63} value={name} onChange={(e) => setName(e.target.value)} placeholder="Dormitory North" required />
                </div>
                <button type="submit" className="btn btn-white settings-submit-btn">
                  <Plus size={13} aria-hidden="true" /> Make a join code
                </button>
              </form>
            )}
          </div>

          <div className="panel">
            <span className="panel-title">Report to a central Ashwire</span>
            {centre?.joined ? (
              <>
                <span className="muted settings-desc">
                  This Ashwire sends its summary to <span className="mono secondary">{centre.url}</span>.
                </span>
                {centre.problem ? (
                  <div className="callout callout-danger" role="alert">{centre.problem}</div>
                ) : (
                  <span className="muted settings-desc">{centre.last_ok ? `Last report ${formatSince(centre.last_ok)} ago` : 'Connecting...'}</span>
                )}
                <button
                  type="button"
                  className="btn settings-submit-btn"
                  onClick={async () => {
                    if (
                      await confirm({
                        title: 'Stop reporting?',
                        description: 'The central Ashwire will show this site as silent until it is removed there.',
                        confirmLabel: 'Stop reporting',
                      })
                    )
                      await run(api.del('/api/sites/centre'), 'This site no longer reports');
                  }}
                >
                  Stop reporting
                </button>
              </>
            ) : (
              <form
                className="settings-stack"
                onSubmit={async (e) => {
                  e.preventDefault();
                  if (await run(api.put('/api/sites/centre', { code: code.trim() }), 'Joined. The first report is on its way')) {
                    setCode('');
                    window.setTimeout(load, 2000);
                  }
                }}
              >
                <span className="muted settings-desc">
                  For a branch: paste the join code from the central Ashwire. The centre can read the summary, it cannot
                  change anything here.
                </span>
                <div className="field">
                  <label className="field-label" htmlFor="site-code">Join code</label>
                  <input id="site-code" className="input mono" autoComplete="off" value={code} onChange={(e) => setCode(e.target.value)} placeholder="https://.../site/..." required />
                </div>
                <button type="submit" className="btn btn-white settings-submit-btn">Join</button>
              </form>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
