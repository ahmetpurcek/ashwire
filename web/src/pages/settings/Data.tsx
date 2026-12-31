import { Download, Upload } from 'lucide-react';
import { useState } from 'react';
import { useConfirm } from '../../components/ConfirmContext';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import { formatBytes, formatNum } from '../../lib/format';
import type { Settings } from '../../lib/settings';
import type { WardenRulesInfo } from '../../lib/types';
import { useLoad } from '../../lib/useLoad';
import { Toggle } from './parts';

const age = (t: number) => {
  const d = Math.floor((Date.now() / 1000 - t) / 86400);
  return d < 1 ? 'today' : d === 1 ? 'yesterday' : `${d} days ago`;
};

/** How long records are kept, the backup, the names on reports, and what is fetched from the internet. */
export function Data({ settings: s, dbBytes, demo, isAdmin }: { settings: Settings; dbBytes: number; demo: boolean; isAdmin: boolean }) {
  const act = useDeviceActions(), confirm = useConfirm(), [days, setDays] = useState(String(s.retention_days)), [names, setNames] = useState({ company: s.whitelabel_company ?? '', client: s.whitelabel_client ?? '' }), [key, setKey] = useState(''), [busy, setBusy] = useState(false);
  const pending = useLoad<{ pending: boolean }>(isAdmin ? '/api/system/restore' : ''), lists = useLoad<WardenRulesInfo>('/api/warden/rules', { every: 6 }), cve = useLoad<{ nvd_rules: number; kev_count: number; cve_updated?: number; cve_updating?: boolean; cve_update_msg?: string }>('/api/sonar/results', { every: 6 }), geo = useLoad<{ summary?: { mmdb_loaded?: boolean; dbip_busy?: boolean; dbip_msg?: string } }>('/api/atlas/graph', { every: 15 });
  const save = (body: Record<string, unknown>, done: string) => act.run(() => api.put('/api/settings', body), done), n = Number(days), off = demo ? 'Not in the demo network' : undefined;

  async function keep() {
    if (n < s.retention_days && !(await confirm({ title: `Keep records for ${n} days only?`, effects: [`Alerts, connections and reports older than ${n} days are deleted now.`, 'This cannot be undone. A backup from before still has them.'], confirmLabel: 'Delete the older ones', danger: true }))) return;
    await act.run(() => api.post('/api/system/retention', { keep_days: n }), `Records are kept for ${n} days`);
  }

  async function restore(file: File) {
    if (!(await confirm({ title: `Go back to ${file.name}?`, effects: ['At the next start of Ashwire, users, alerts, devices, rules, blocks and reports are replaced by those in the file.', 'What was recorded since then is no longer shown.', 'The database of today is kept as ashwire.db.before-restore.'], confirmLabel: 'Use this backup', danger: true }))) return;
    setBusy(true);
    await act.run(() => api.postRaw('/api/system/restore', file), 'The backup is accepted. Restart Ashwire to use it');
    setBusy(false);
    pending.reload();
  }

  const w = lists.data, c = cve.data, g = geo.data?.summary, feeds = (w?.feeds ?? []).filter((f) => f.updated), newest = Math.max(0, ...feeds.map((f) => f.updated)), known = w ? w.ti_ips + w.ti_cidrs + w.ti_domains + w.ti_ja3 + w.ti_ja3s : 0;
  /* why the last try did not work: an old list must not look like a fresh one */
  const broken = (w?.feeds ?? []).filter((f) => f.state === 'failed'), cveBad = /failed: (.+)/i.exec(c?.cve_update_msg ?? '')?.[1], geoBad = /fail/i.test(g?.dbip_msg ?? '') ? g!.dbip_msg : undefined;
  const sources = [
    { name: 'Known attackers', text: !w ? '' : w.ti_syncing ? 'Being fetched' : known ? `${formatNum(known)} entries${newest ? `, fetched ${age(newest)}` : ''}` : 'Nothing here yet', bad: broken.length ? `${broken.length} of ${w!.feeds!.length} lists could not be fetched: ${broken[0].error || broken[0].name}` : undefined, busy: Boolean(w?.ti_syncing), go: () => act.run(() => api.post('/api/warden/intel/sync'), 'The lists are being fetched') },
    { name: 'Vulnerabilities (NVD, KEV, EPSS)', text: !c ? '' : c.cve_updating ? c.cve_update_msg || 'Being fetched' : c.cve_updated ? `${formatNum(c.nvd_rules)} from NVD, ${formatNum(c.kev_count)} used in attacks, fetched ${age(c.cve_updated)}` : 'Only the built-in sample', bad: cveBad && `The last try failed: ${cveBad}`, busy: Boolean(c?.cve_updating), go: () => act.run(() => api.post('/api/sonar/cve/update'), 'The CVE data is being fetched') },
    { name: 'Countries and owners of addresses', text: !g ? '' : g.dbip_busy ? g.dbip_msg || 'Being fetched' : g.mmdb_loaded ? 'The offline list is here' : 'The offline list is not here', bad: geoBad, busy: Boolean(g?.dbip_busy), go: () => act.run(() => api.post('/api/atlas/geoip-db/download', {}), 'The list is being fetched') },
  ];

  return (
    <div className="set">
      <section className="panel set-panel" aria-label="Records">
        <h3>Records</h3>
        <form
          className="set-line"
          onSubmit={(e) => {
            e.preventDefault();
            void keep();
          }}
        >
          <label className="policy-field">
            Keep them for so many days
            <input className="input" type="number" min={1} max={3650} value={days} disabled={!isAdmin} onChange={(e) => setDays(e.target.value)} required />
          </label>
          <button type="submit" className="btn" disabled={!isAdmin || n === s.retention_days || !(n >= 1 && n <= 3650)}>
            Save
          </button>
        </form>
        <p className="secondary">{dbBytes > 0 && `The database has ${formatBytes(dbBytes)}. `}Older alerts, connections and reports are deleted.</p>

        {isAdmin && (
          <>
            <h3>Backup</h3>
            <p className="secondary">One file with users, alerts, devices, rules and reports. Keep it safe: password hashes and the secrets of two-step sign-in are in it. Settings, certificates and API keys are not, so on a new computer agents and probes have to be connected again.</p>
            {pending.data?.pending && (
              <div className="set-note" role="status">
                <span>
                  A backup waits for the next start: <code>sudo systemctl restart ashwire</code>
                </span>
                <button type="button" className="btn btn-sm" onClick={() => void act.run(() => api.del('/api/system/restore'), 'The backup will not be used').then(() => pending.reload())}>
                  Do not use it
                </button>
              </div>
            )}
            <div className="tools-row">
              <a className="btn" href="/api/system/backup">
                <Download size={15} aria-hidden="true" />
                Download a backup
              </a>
              <label className="btn" aria-disabled={busy || demo} title={off}>
                <Upload size={15} aria-hidden="true" />
                {busy ? 'Checking the file' : 'Go back to a backup'}
                <input
                  type="file"
                  accept=".db"
                  hidden
                  disabled={busy || demo}
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    e.target.value = '';
                    if (f) void restore(f);
                  }}
                />
              </label>
            </div>
          </>
        )}

        <h3>Names on reports</h3>
        <form
          className="set-form"
          onSubmit={(e) => {
            e.preventDefault();
            void save({ whitelabel_company: names.company.trim(), whitelabel_client: names.client.trim() }, 'New reports carry these names');
          }}
        >
          <div className="set-pair">
            <label className="policy-field">
              Prepared by
              <input className="input" maxLength={63} value={names.company} disabled={!isAdmin} onChange={(e) => setNames({ ...names, company: e.target.value })} placeholder="Your company" />
            </label>
            <label className="policy-field">
              Prepared for
              <input className="input" maxLength={63} value={names.client} disabled={!isAdmin} onChange={(e) => setNames({ ...names, client: e.target.value })} placeholder="Who gets the reports" />
            </label>
          </div>
          <button type="submit" className="btn" disabled={!isAdmin || (names.company.trim() === (s.whitelabel_company ?? '') && names.client.trim() === (s.whitelabel_client ?? ''))}>
            Save the names
          </button>
        </form>
      </section>

      <section className="panel set-panel" aria-label="From the internet">
        <h3>From the internet</h3>
        <Toggle title="Fetch new data once a day" on={s.auto_update} disabled={!isAdmin} onChange={(v) => void save({ auto_update: v }, v ? 'Ashwire fetches new data every day' : 'Ashwire fetches nothing by itself')}>
          Known attackers and vulnerabilities. Only downloads: nothing about your network is sent.
        </Toggle>
        {sources.map((x) => (
          <div key={x.name} className="set-row">
            <span>
              <b>{x.name}</b>
              <small>{x.text || 'Loading'}</small>
              {x.bad && !x.busy && <small className="set-bad">{x.bad}</small>}
            </span>
            {isAdmin && (
              <button type="button" className="btn btn-sm" disabled={x.busy || demo} title={off} onClick={() => void x.go()}>
                {x.busy ? 'Fetching' : 'Fetch now'}
              </button>
            )}
          </div>
        ))}
        <Toggle title="Ask online for unknown addresses" on={s.geoip_online} disabled={!isAdmin} onChange={(v) => void save({ geoip_online: v }, v ? 'Unknown addresses are looked up online' : 'Nothing is looked up online')}>
          When the offline list does not know an address. The address is then sent to a service on the internet.
        </Toggle>
        <h3>Key for ThreatFox and URLhaus</h3>
        <p className="secondary">
          Two more lists of attackers. The key is free, from{' '}
          <a href="https://auth.abuse.ch/" target="_blank" rel="noreferrer">
            auth.abuse.ch
          </a>
          . {s.abusech_key_set ? 'One is saved.' : 'Without it, both stay off.'}
        </p>
        {isAdmin && (
          <form
            className="set-line"
            onSubmit={async (e) => {
              e.preventDefault();
              if (await save({ abusech_key: key.trim() }, 'The key is saved and the lists are being fetched')) setKey('');
            }}
          >
            <input className="input" type="password" autoComplete="off" value={key} onChange={(e) => setKey(e.target.value)} placeholder={s.abusech_key_set ? 'Type a new one to replace it' : 'Auth-Key'} aria-label="Auth-Key of abuse.ch" />
            <button type="submit" className="btn" disabled={!key.trim()}>
              Save
            </button>
            {s.abusech_key_set && (
              <button type="button" className="btn" onClick={async () => { if (await confirm({ title: 'Remove the key?', effects: ['ThreatFox and URLhaus are no longer fetched.'], confirmLabel: 'Remove' })) await save({ abusech_key: '' }, 'The key is removed'); }}>
                Remove
              </button>
            )}
          </form>
        )}
      </section>
    </div>
  );
}
