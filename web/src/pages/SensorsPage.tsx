import { useEffect, useState } from 'react';
import type { NavKey } from '../App';
import { Skeleton, StateView } from '../components/State';
import { formatNum } from '../lib/format';
import { readRoute } from '../lib/route';
import { flowsOf, type Flows, type Listener, type Pki, type Probe, type LogSource, type ClosedPort, type NetSwitch } from '../lib/sensors';
import type { AgentExecItem, AgentHost, SystemStatus } from '../lib/types';
import { useLoad } from '../lib/useLoad';
import { Certificates } from './sensors/Certificates';
import { Computers } from './sensors/Computers';
import { Logs } from './sensors/Logs';
import { Probes } from './sensors/Probes';
import { Programs } from './sensors/Programs';
import { Routers } from './sensors/Routers';
import { Switches } from './sensors/Switches';

const TABS = [['', 'Computers'], ['programs', 'Programs'], ['certificates', 'Certificates'], ['routers', 'Routers'], ['probes', 'Probes'], ['logs', 'Suricata and Zeek'], ['switches', 'Switches']] as const;

/** What tells Ashwire more than its own cable. `#/sensors/programs`, `/certificates`, `/routers`, `/probes`. */
export function SensorsPage({ status, isAdmin, onNavigate }: { status: SystemStatus | null; isAdmin: boolean; onNavigate: (page: NavKey, param?: string) => void }) {
  const [at, setAt] = useState(() => readRoute().param);
  useEffect(() => {
    const f = () => readRoute().page === 'sensors' && setAt(readRoute().param);
    window.addEventListener('hashchange', f);
    return () => window.removeEventListener('hashchange', f);
  }, []);
  const tab = TABS.some(([k]) => k === at) ? at : '';
  const listener = useLoad<Listener>('/api/sensors/agent-server', { every: 4 }), agents = useLoad<{ agents: AgentHost[] }>('/api/sensors/agents', { every: 4 }), flows = useLoad<Flows>('/api/sensors/flows', { every: 5 }), probes = useLoad<{ probes: Probe[] }>('/api/sensors/probes', { every: 5 });
  const logs = useLoad<{ logs: LogSource[] }>('/api/sensors/logs', { every: 5 });
  const sw = useLoad<{ switches: NetSwitch[]; closed: ClosedPort[] }>('/api/sensors/switches', { every: 10 });
  const pki = useLoad<Pki>('/api/sensors/pki', { every: 20 }), programs = useLoad<{ events: AgentExecItem[] }>('/api/sensors/agents/events', { every: tab === 'programs' ? 4 : 20 });
  const all = [listener, agents, flows, probes, pki, programs], l = listener.data, f = flows.data, ps = probes.data?.probes ?? [], pcs = agents.data?.agents ?? [];
  if (!l || !f || !agents.data || !probes.data || !pki.data) {
    const bad = all.find((x) => x.error);
    return bad ? <StateView kind="error" title="The sensors did not load" action={<button type="button" className="btn btn-white" onClick={() => all.forEach((x) => x.reload())}>Try again</button>}>{bad.error}</StateView> : <Skeleton rows={9} />;
  }
  const on = pcs.filter((a) => a.connected).length, up = ps.filter((p) => p.connected).length, seen = flowsOf(f) > 0, some = (n: number, w: string) => `${formatNum(n)} ${w}${n === 1 ? '' : 's'}`;
  const parts = [on > 0 && some(on, 'computer'), up > 0 && some(up, 'probe'), f.running && seen && 'a router'].filter(Boolean) as string[], count = on + up;
  const headline = parts.length ? `${parts.join(' and ').replace(/ and (?=.* and )/, ', ')} report${parts.length === 1 && (count === 1 || !count) ? 's' : ''} in` : 'Only this computer watches the network';
  const said = headline[0].toUpperCase() + headline.slice(1), facts = [
    l.running ? `Computers connect on port ${l.port}: ${some(l.events_rx, 'report')}, ${some(l.alerts_raised, 'alert')}` : 'Ashwire does not listen for computers',
    f.running ? `Routers report on ports ${f.netflow_port} and ${f.sflow_port}` : 'It does not listen for routers',
    ps.length ? `${up} of ${ps.length} probes connected` : 'There is no probe',
    ...((logs.data?.logs.length ?? 0) > 0 ? [`Reads ${logs.data!.logs.length} log${logs.data!.logs.length === 1 ? '' : 's'} of other tools`] : []),
  ];
  const events = programs.data?.events ?? [], n: Record<string, number> = { '': pcs.length, programs: events.length, certificates: pki.data.ca.active_count, probes: ps.length, logs: logs.data?.logs.length ?? 0, switches: sw.data?.switches.length ?? 0 };
  return (
    <div className="deck tabbed sensors">
      <section className="panel exam" aria-label="Sensors">
        <div className="exam-say">
          <h2>{said}</h2>
          <p>{facts.join('. ')}.</p>
        </div>
        <nav className="seg tabs" aria-label="Parts of Sensors">
          {TABS.map(([k, name]) => (
            <button key={k} type="button" aria-pressed={tab === k} onClick={() => onNavigate('sensors', k)}>
              {name}
              {n[k] > 0 && <span className="count">{n[k]}</span>}
            </button>
          ))}
        </nav>
      </section>
      {tab === '' && <Computers listener={l} agents={pcs} host={status?.lan_ip || window.location.hostname} isAdmin={isAdmin} onGo={onNavigate} />}
      {tab === 'programs' && <Programs events={events} />}
      {tab === 'certificates' && <Certificates pki={pki.data} agents={pcs} keyPin={status?.key_pin ?? ''} isAdmin={isAdmin} />}
      {tab === 'routers' && <Routers flows={f} isAdmin={isAdmin} />}
      {tab === 'probes' && <Probes probes={ps} isAdmin={isAdmin} onGo={onNavigate} />}
      {tab === 'switches' && <Switches switches={sw.data?.switches ?? []} closed={sw.data?.closed ?? []} isAdmin={isAdmin} reload={sw.reload} />}
      {tab === 'logs' && <Logs logs={logs.data?.logs ?? []} isAdmin={isAdmin} reload={logs.reload} />}
    </div>
  );
}
