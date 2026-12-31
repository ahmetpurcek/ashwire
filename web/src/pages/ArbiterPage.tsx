import { ChevronRight } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import type { NavKey } from '../App';
import { useConfirm } from '../components/ConfirmContext';
import { DevicePicker } from '../components/DevicePicker';
import { Skeleton, StateView } from '../components/State';
import { useDeviceActions } from '../lib/actions';
import { api } from '../lib/api';
import { formatNum } from '../lib/format';
import { readRoute } from '../lib/route';
import type { ArbiterRateLimit, ArbiterRule, DeviceItem } from '../lib/types';
import { useDevices } from '../lib/live';
import { useLoad } from '../lib/useLoad';
import { Blocks } from './arbiter/Blocks';
import { Limits } from './arbiter/Limits';
import { RouterDns } from './arbiter/RouterDns';
import { Visited } from './arbiter/Visited';

export interface ArbiterState {
  stats: {
    enabled: boolean; raw_ready: boolean; fw_ready: boolean; mitm_running: boolean; capture_mode: number;
    sinkholed: number; rst_sent: number; icmp_sent: number; observed: number; sent_total: number; fw_ip_rules: number; fw_dns_rules: number; sinkhole_ip: string; max_rules: number;
  };
  rules: ArbiterRule[];
}

const TABS = [['', 'Block websites'], ['limits', 'Speed limits'], ['visited', 'Visited sites'], ['router', 'Router and DNS']] as const;
const short = (k: number) => (k >= 1000 ? `${Number((k / 1000).toFixed(1))}M` : `${k}k`);

/** Site blocks and speed limits. `#/arbiter/limits`, `/visited`, `/router`; `#/arbiter/10.0.0.5` with that device chosen. */
export function ArbiterPage({ isAdmin, onNavigate }: { isAdmin: boolean; onNavigate: (page: NavKey, param?: string) => void }) {
  const [at, setAt] = useState(() => readRoute().param);
  useEffect(() => {
    const f = () => readRoute().page === 'arbiter' && setAt(readRoute().param);
    window.addEventListener('hashchange', f);
    return () => window.removeEventListener('hashchange', f);
  }, []);
  const tab = TABS.some(([k]) => k === at) ? at : '', ip = tab !== at ? at : '';
  const [picked, setPicked] = useState<Set<string>>(new Set()), [shown, setShown] = useState<DeviceItem[]>([]);
  useEffect(() => {
    if (ip) setPicked(new Set([ip]));
  }, [ip]);

  const devices = useDevices(), act = useDeviceActions(), confirm = useConfirm();
  const state = useLoad<ArbiterState>('/api/arbiter/rules', { every: 5 }), caps = useLoad<{ ratelimits: ArbiterRateLimit[] }>('/api/arbiter/ratelimits', { every: 10 });
  const s = state.data, rules = useMemo(() => s?.rules ?? [], [s]), limits = caps.data?.ratelimits ?? [];
  const chosen = useMemo(() => [...picked].map((x) => devices.byIp.get(x)).filter((d): d is DeviceItem => Boolean(d)), [picked, devices]);
  const count = useMemo(() => {
    const m = new Map<string, number>();
    for (const r of rules) m.set(r.ip, (m.get(r.ip) ?? 0) + 1);
    return m;
  }, [rules]);

  if (!s) return state.error ? <StateView kind="error" title="ARBITER did not load" action={<button type="button" className="btn btn-white" onClick={state.reload}>Try again</button>}>{state.error}</StateView> : <Skeleton rows={9} />;
  const st = s.stats, all = count.get('*') ?? 0;

  async function pause() {
    if (
      st.enabled &&
      !(await confirm({
        title: 'Pause all site blocks?',
        effects: [`${rules.length} rule${rules.length === 1 ? '' : 's'} have no effect until you resume. Every blocked site can be reached at once.`, 'Speed limits stay in force.', 'When AEGIS blocks a site by itself, the blocks are switched on again.'],
        confirmLabel: 'Pause the blocks',
        danger: true,
      }))
    )
      return;
    await act.run(() => api.post('/api/arbiter/toggle', { enabled: !st.enabled }), st.enabled ? 'Site blocks are paused' : 'Site blocks are in force again');
  }

  return (
    <div className="bench">
      <aside className="panel rail" aria-label="Policy">
        <section>
          <header>
            <h3>Site blocks</h3>
            <small>{st.enabled ? 'in force' : 'paused'}</small>
          </header>
          <div className="tools-row">
            {isAdmin && (
              <button type="button" className={`btn btn-sm ${st.enabled ? '' : 'btn-white'}`} onClick={() => void pause()}>
                {st.enabled ? 'Pause blocking' : 'Resume blocking'}
              </button>
            )}
            <small>
              {formatNum(st.sinkholed)} names and {formatNum(st.rst_sent + st.icmp_sent)} connections stopped
            </small>
          </div>
          {!st.enabled && <p className="dv-warn">None of the {rules.length} rules is enforced.</p>}
        </section>

        <details className="rail-more">
          <summary>
            <ChevronRight size={14} aria-hidden="true" />
            <b>How it is enforced</b>
            <small>{st.fw_ready ? 'firewall' : st.raw_ready ? 'packets' : 'not ready'}</small>
          </summary>
          <dl className="facts">
            <dt>Firewall</dt>
            <dd>{st.fw_ready ? `${formatNum(st.fw_ip_rules)} addresses, ${formatNum(st.fw_dns_rules)} names` : 'not in use'}</dd>
            <dt>Answers sent</dt>
            <dd>{st.raw_ready ? formatNum(st.sent_total) : 'cannot send packets'}</dd>
            <dt>Traffic</dt>
            <dd>{st.mitm_running ? 'redirected through Ashwire' : st.capture_mode > 0 ? 'read here' : 'no capture'}</dd>
            <dt>Names seen</dt>
            <dd>{formatNum(st.observed)}</dd>
            <dt>Sinkhole</dt>
            <dd>{st.sinkhole_ip}</dd>
          </dl>
        </details>

        <section className="rail-grow">
          <header>
            <h3>Devices</h3>
            <small>{picked.size ? `${picked.size} chosen` : 'none chosen: all'}</small>
          </header>
          <DevicePicker
            many
            chosen={picked}
            onShown={setShown}
            onChoose={(d) => {
              setPicked((p) => {
                const next = new Set(p);
                if (!next.delete(d.ip)) next.add(d.ip);
                return next;
              });
            }}
            note={(d) => {
              const n = count.get(d.ip), l = limits.find((x) => x.ip === d.ip), text = [n && `${n} blocked`, l && short(l.down_kbps || l.up_kbps)].filter(Boolean).join(', ');
              return text ? <small className="picker-note">{text}</small> : null;
            }}
          />
          <div className="tools-row">
            <button type="button" className="btn btn-sm" onClick={() => setPicked(new Set([...picked, ...shown.map((d) => d.ip)]))}>
              All {shown.length}
            </button>
            <button type="button" className="btn btn-sm" disabled={!picked.size} onClick={() => setPicked(new Set())}>
              Clear
            </button>
            {all > 0 && <small>{all} rule{all === 1 ? '' : 's'} for all</small>}
          </div>
        </section>
      </aside>

      <section className="panel bench-main" aria-label="ARBITER">
        <header className="bench-head">
          <div className="seg" role="group" aria-label="Parts of ARBITER">
            {TABS.map(([k, t]) => {
              const n = k === '' ? rules.length : k === 'limits' ? limits.length : 0;
              return (
                <button key={k} type="button" aria-pressed={tab === k} onClick={() => onNavigate('arbiter', k)}>
                  {t} {n > 0 && <span className="count">{n}</span>}
                </button>
              );
            })}
          </div>
          <div id="bench-tools" className="tools-row bench-tools" />
        </header>
        {tab === '' && <Blocks state={s} chosen={chosen} isAdmin={isAdmin} />}
        {tab === 'limits' && <Limits limits={limits} error={caps.error} chosen={chosen} isAdmin={isAdmin} />}
        {tab === 'visited' && <Visited rules={rules} chosen={chosen} isAdmin={isAdmin} onClear={() => setPicked(new Set())} />}
        {tab === 'router' && <RouterDns isAdmin={isAdmin} />}
      </section>
    </div>
  );
}
