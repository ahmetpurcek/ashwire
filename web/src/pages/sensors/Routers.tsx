import { Plus, X } from 'lucide-react';
import { useState } from 'react';
import { useConfirm } from '../../components/ConfirmContext';
import { Code } from '../../components/Copyable';
import { Skeleton } from '../../components/State';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import { formatNum } from '../../lib/format';
import { flowsOf, type Flows } from '../../lib/sensors';
import { useLoad } from '../../lib/useLoad';

/** Routers and switches that tell who talks to whom (NetFlow, IPFIX, sFlow). */
export function Routers({ flows: f, isAdmin }: { flows: Flows; isAdmin: boolean }) {
  const act = useDeviceActions(), confirm = useConfirm(), how = useLoad<{ snippets: Array<{ vendor: string; config: string }> }>('/api/sensors/router-snippets');
  const [nf, setNf] = useState(String(f.netflow_port || 2055)), [sf, setSf] = useState(String(f.sflow_port || 6343)), [ip, setIp] = useState(''), [vendor, setVendor] = useState('');
  const list = how.data?.snippets ?? [], shown = list.find((s) => s.vendor === vendor) ?? list[0], allow = f.allowlist ?? [], refused = f.dropped_unauthorized ?? 0;
  const kinds = ([['NetFlow 5', f.flows_v5], ['NetFlow 9', f.flows_v9], ['IPFIX', f.flows_ipfix], ['sFlow', f.flows_sflow], ['of them IPv6', f.flows_ipv6 ?? 0]] as const);
  return (
    <div className="with-devices routers">
      <section className="panel router-state" aria-label="Collector">
        <h3>{f.running ? (flowsOf(f) ? `${formatNum(flowsOf(f))} reports from routers` : 'Waiting for the first report') : 'Not listening for routers'}</h3>
        <p className="secondary">
          {f.running ? `On ports ${f.netflow_port} (NetFlow, IPFIX) and ${f.sflow_port} (sFlow).${f.last_exporter ? ` The last one came from ${f.last_exporter}.` : ''} ${f.observed_hosts} devices seen this way.` : 'A router that reports its connections shows the whole network, without redirecting anything.'}
        </p>
        {f.running && (
          <dl className="flow-kinds">
            {kinds.map(([k, n]) => (
              <div key={k}>
                <dt>{k}</dt>
                <dd>{formatNum(n)}</dd>
              </div>
            ))}
          </dl>
        )}
        {isAdmin && (
          <form
            className="step-row"
            onSubmit={async (e) => {
              e.preventDefault();
              if (f.running && !(await confirm({ title: 'Stop listening for routers?', effects: ['Devices that only a router sees are no longer watched.', 'The settings of the routers stay as they are.'], confirmLabel: 'Stop listening' }))) return;
              await act.run(() => api.post('/api/sensors/flows', { start: !f.running, netflow_port: Number(nf) || 2055, sflow_port: Number(sf) || 6343 }), f.running ? 'Ashwire no longer listens for routers' : 'Ashwire listens for routers');
            }}
          >
            {!f.running && (
              <>
                <label className="policy-field">
                  NetFlow port
                  <input className="input" type="number" min={1} max={65535} value={nf} onChange={(e) => setNf(e.target.value)} />
                </label>
                <label className="policy-field">
                  sFlow port
                  <input className="input" type="number" min={1} max={65535} value={sf} onChange={(e) => setSf(e.target.value)} />
                </label>
              </>
            )}
            <button type="submit" className={`btn ${f.running ? '' : 'btn-white'}`}>
              {f.running ? 'Stop listening' : 'Start listening'}
            </button>
          </form>
        )}
        <h3>Who may report</h3>
        <p className="secondary">
          {allow.length ? 'Only these addresses. Everything else is thrown away.' : 'Everybody. Anyone on the network could send false reports, so name your routers here.'}
          {refused > 0 && ` ${formatNum(refused)} report${refused === 1 ? ' was' : 's were'} refused.`}
        </p>
        {allow.length > 0 && (
          <ul className="allow">
            {allow.map((x) => (
              <li key={x}>
                {x}
                {isAdmin && (
                  <button type="button" className="btn btn-icon btn-ghost" aria-label={`Remove ${x}`} title="Remove" onClick={() => void act.run(() => api.del(`/api/sensors/flows/allowlist?entry=${encodeURIComponent(x)}`), `${x} may no longer report`, () => void act.run(() => api.post('/api/sensors/flows/allowlist', { entry: x }), `${x} may report again`))}>
                    <X size={14} aria-hidden="true" />
                  </button>
                )}
              </li>
            ))}
          </ul>
        )}
        {isAdmin && (
          <form
            className="allow-add"
            onSubmit={async (e) => {
              e.preventDefault();
              if (await act.run(() => api.post('/api/sensors/flows/allowlist', { entry: ip.trim() }), `${ip.trim()} may report`)) setIp('');
            }}
          >
            <input className="input" value={ip} onChange={(e) => setIp(e.target.value)} placeholder="192.168.1.1 or fd00::/64" aria-label="Address of a router" spellCheck={false} />
            <button type="submit" className="btn" disabled={!ip.trim()}>
              <Plus size={14} aria-hidden="true" />
              Allow
            </button>
          </form>
        )}
      </section>
      <section className="panel router-how" aria-label="Set up the router">
        <h3>Set up your router</h3>
        <p className="secondary">Choose what you have. The address and the port of this Ashwire are already in it.</p>
        {!how.data && (how.error ? <p className="dv-note" role="alert">{how.error}</p> : <Skeleton rows={5} />)}
        <div className="dash-chips" role="group" aria-label="Router">
          {list.map((s) => (
            <button key={s.vendor} type="button" className="fchip" aria-pressed={s === shown} onClick={() => setVendor(s.vendor)}>
              {s.vendor}
            </button>
          ))}
        </div>
        {shown && <Code text={shown.config} what={`The settings for ${shown.vendor}`} />}
      </section>
    </div>
  );
}
