import { useEffect, useMemo, useState } from 'react';
import type { NavKey } from '../App';
import { devicesText } from '../components/ConfirmContext';
import { Skeleton, StateView } from '../components/State';
import { useToast } from '../components/ToastContext';
import { api } from '../lib/api';
import { fileName, tasksOf, type Format } from '../lib/dossier';
import { formatNum } from '../lib/format';
import { readRoute } from '../lib/route';
import type { DossierSummary } from '../lib/types';
import { useLoad } from '../lib/useLoad';
import { Builder } from './dossier/Builder';
import { Controls } from './dossier/Controls';
import { DeviceFile } from './dossier/DeviceFile';
import { Devices } from './dossier/Devices';
import { History } from './dossier/History';
import { Timeline } from './dossier/Timeline';
import { Todo } from './dossier/Todo';

const TABS = [['', 'Devices'], ['todo', 'What to do'], ['timeline', 'Timeline'], ['history', 'History'], ['controls', 'Controls'], ['report', 'Report']] as const;

/** What the network is worth and what to do about it. `#/dossier/10.0.0.5` the file of a device, `/todo`, `/timeline`, `/history`, `/controls`, `/report`, `/report:10.0.0.5`. */
export function DossierPage({ isAdmin, onNavigate, onAskAi }: { isAdmin: boolean; onNavigate: (page: NavKey, param?: string) => void; onAskAi: (prompt?: string) => void }) {
  const [at, setAt] = useState(() => readRoute().param);
  useEffect(() => {
    const f = () => readRoute().page === 'dossier' && setAt(readRoute().param);
    window.addEventListener('hashchange', f);
    return () => window.removeEventListener('hashchange', f);
  }, []);
  const about = at.startsWith('report:') ? at.slice(7) : '', tab = about ? 'report' : TABS.some(([k]) => k === at) ? at : '', go = (p: string) => onNavigate('dossier', p);
  const load = useLoad<DossierSummary>('/api/dossier/summary?events=0', { every: 60 }), s = load.data, { push } = useToast(), [busy, setBusy] = useState('');
  const tasks = useMemo(() => (s ? tasksOf(s.hosts, s.recommendations) : []), [s]);
  const host = s?.hosts.find((h) => h.ip === at) ?? s?.hosts[0], mine = useMemo(() => (host && s ? tasksOf([host], s.recommendations.filter((r) => r.host_ip === host.ip)) : []), [host, s]);

  if (!s) return load.error ? <StateView kind="error" title="DOSSIER did not load" action={<button type="button" className="btn btn-white" onClick={load.reload}>Try again</button>}>{load.error}</StateView> : <Skeleton rows={9} />;

  async function make(format: Format, body: Record<string, unknown>) {
    const ip = String(body.host_ip ?? '');
    setBusy(format);
    try {
      const name = await api.downloadPost('/api/dossier/export', { format, ...body }, fileName(format, ip));
      if (name === 'ashwire-device-list.pdf') push('Only the device list was made: the computer of Ashwire has no program for full PDFs. Install chromium or weasyprint there, or make an HTML report and print it.', 'error');
      else push('The report is in your downloads');
    } catch (e) {
      push(e instanceof Error ? e.message : 'The report was not written', 'error');
    } finally {
      setBusy('');
    }
  }

  const none = s.posture_grade === 'N/A', count = ([['critical', s.cnt_critical], ['high', s.cnt_high], ['medium', s.cnt_medium], ['low', s.cnt_low], ['clean', s.cnt_clean], ['not measured', s.cnt_unmeasured ?? 0]] as const).filter(([, n]) => n > 0).map(([w, n]) => `${n} ${w}`).join(', ');
  const bad = s.cnt_critical + s.cnt_high, urgent = tasks.filter((t) => t.priority >= 4).length, n: Record<string, number> = { '': s.hosts.length, todo: tasks.length };
  return (
    <div className="deck tabbed dossier">
      <section className="panel exam" aria-label="Grade">
        {!none && (
          <span className="grade" data-bad={/^[DF]/.test(s.posture_grade) || undefined} title="From A, the best, to F">
            {s.posture_grade}
          </span>
        )}
        <div className="exam-say" title={s.posture_basis}>
          <h2>{none ? 'Too little is measured for a grade' : bad ? `${devicesText(bad)} at high risk${urgent ? `, ${urgent} thing${urgent === 1 ? '' : 's'} to do now` : ''}` : 'No device is at high risk'}</h2>
          <p>
            Average risk {s.risk_avg} of 100, the highest {s.risk_max}. Devices: {count}. {formatNum(s.total_open_ports)} open ports, {formatNum(s.total_vulns)} CVEs, {formatNum(s.total_alerts)} alerts.
          </p>
          {s.posture_basis && <p className="basis">{s.posture_basis}</p>}
        </div>
        <nav className="seg tabs" aria-label="Parts of DOSSIER">
          {TABS.map(([k, name]) => (
            <button key={k} type="button" aria-pressed={tab === k} onClick={() => go(k)}>
              {name}
              {n[k] > 0 && <span className="count">{n[k]}</span>}
            </button>
          ))}
        </nav>
      </section>
      {tab === '' && (
        <Devices hosts={s.hosts} open={host?.ip ?? ''} onOpen={go}>
          {host ? (
            <DeviceFile key={host.ip} host={host} tasks={mine} isAdmin={isAdmin} onGo={onNavigate} onReport={() => go(`report:${host.ip}`)} onExport={(f) => void make(f, { host_ip: host.ip })} onAskAi={onAskAi} />
          ) : (
            <section className="panel">
              <StateView kind="empty" title="No device yet">Ashwire writes a file for every device it finds.</StateView>
            </section>
          )}
        </Devices>
      )}
      {tab === 'todo' && <Todo tasks={tasks} onGo={onNavigate} />}
      {tab === 'timeline' && <Timeline onGo={onNavigate} />}
      {tab === 'history' && <History />}
      {tab === 'controls' && <Controls />}
      {tab === 'report' && <Builder about={about} busy={busy} onAbout={(ip) => go(ip ? `report:${ip}` : 'report')} onMake={(f, b) => void make(f, b)} />}
    </div>
  );
}
