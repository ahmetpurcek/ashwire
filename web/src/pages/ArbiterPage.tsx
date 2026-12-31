import { useEffect, useMemo, useState } from 'react';
import type { NavKey } from '../App';
import { devicesText, useConfirm } from '../components/ConfirmContext';
import { Skeleton, StateView } from '../components/State';
import { useDeviceActions } from '../lib/actions';
import { api } from '../lib/api';
import { formatNum } from '../lib/format';
import { readRoute } from '../lib/route';
import type { ArbiterRateLimit, ArbiterRule, DeviceItem } from '../lib/types';
import { useDevices } from '../lib/live';
import { useLoad } from '../lib/useLoad';
import { BlockBar } from './arbiter/BlockBar';
import { Blocks } from './arbiter/Blocks';
import { LimitForm, Limits } from './arbiter/Limits';
import { RouterDns } from './arbiter/RouterDns';
import { Visited } from './arbiter/Visited';
import { ChooseDevices, Whom, type Choice } from './arbiter/Whom';

export interface ArbiterState {
  stats: {
    enabled: boolean; raw_ready: boolean; fw_ready: boolean; mitm_running: boolean; capture_mode: number;
    sinkholed: number; rst_sent: number; icmp_sent: number; observed: number; sent_total: number; fw_ip_rules: number; fw_dns_rules: number; sinkhole_ip: string; max_rules: number;
  };
  rules: ArbiterRule[];
}

const TABS = [['', 'Blocked sites'], ['visited', 'Visited sites'], ['limits', 'Speed limits'], ['router', 'Router and DNS']] as const;

/** Site blocks and speed limits. `#/arbiter/visited`, `/limits`, `/router`; `#/arbiter/10.0.0.5` where that device goes. */
export function ArbiterPage({ isAdmin, onNavigate }: { isAdmin: boolean; onNavigate: (page: NavKey, param?: string) => void }) {
  const [at, setAt] = useState(() => readRoute().param);
  useEffect(() => {
    const f = () => readRoute().page === 'arbiter' && setAt(readRoute().param);
    window.addEventListener('hashchange', f);
    return () => window.removeEventListener('hashchange', f);
  }, []);
  const ip = /^[0-9a-fA-F:.]{3,45}$/.test(at) ? at : '';
  const tab = ip ? 'visited' : TABS.some(([k]) => k === at) ? at : '';
  const [picked, setPicked] = useState<Set<string>>(new Set());
  useEffect(() => {
    if (ip) setPicked(new Set([ip]));
  }, [ip]);

  const devices = useDevices(), act = useDeviceActions(), confirm = useConfirm();
  const state = useLoad<ArbiterState>('/api/arbiter/rules', { every: 5 }), caps = useLoad<{ ratelimits: ArbiterRateLimit[] }>('/api/arbiter/ratelimits', { every: 10 });
  const s = state.data, rules = useMemo(() => s?.rules ?? [], [s]), limits = caps.data?.ratelimits ?? [];
  const chosen = useMemo(() => [...picked].map((x) => devices.byIp.get(x)).filter((d): d is DeviceItem => Boolean(d)), [picked, devices]);

  if (!s) return state.error ? <StateView kind="error" title="ARBITER did not load" action={<button type="button" className="btn btn-white" onClick={state.reload}>Try again</button>}>{state.error}</StateView> : <Skeleton rows={9} />;
  const st = s.stats;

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

  const choice: Choice = { picked, setPicked, chosen, rules, limits }, n: Record<string, number> = { '': rules.length, limits: limits.length };

  return (
    <div className="deck tabbed arbiter">
      <section className="panel exam" aria-label="Policy">
        <div className="exam-say">
          <h2>{!st.enabled ? 'Site blocks are paused' : rules.length ? `${new Set(rules.map((r) => r.domain)).size} sites are blocked` : 'No site is blocked'}{limits.length > 0 && `, ${devicesText(limits.length)} slowed down`}</h2>
          <p>
            {formatNum(st.sinkholed)} names and {formatNum(st.rst_sent + st.icmp_sent)} connections stopped, by {st.fw_ready ? `the firewall (${formatNum(st.fw_ip_rules)} addresses, ${formatNum(st.fw_dns_rules)} names)` : 'packets only'}. {st.raw_ready ? `${formatNum(st.sent_total)} answers sent` : 'Ashwire cannot send packets here'}. {st.mitm_running ? 'Traffic is redirected through Ashwire' : st.capture_mode > 0 ? 'Traffic is only read here' : 'No capture runs'}, {formatNum(st.observed)} names seen.
          </p>
        </div>
        <nav className="seg tabs" aria-label="Parts of ARBITER">
          {TABS.map(([k, name]) => (
            <button key={k} type="button" aria-pressed={tab === k} onClick={() => onNavigate('arbiter', k)}>
              {name}
              {n[k] > 0 && <span className="count">{n[k]}</span>}
            </button>
          ))}
        </nav>
      </section>

      {tab === '' && (
        <section className="panel" aria-label="Blocked sites">
          {isAdmin && (
            <BlockBar state={s} chosen={chosen}>
              <Whom choice={choice} />
            </BlockBar>
          )}
          <Blocks state={s} chosen={chosen} isAdmin={isAdmin} onPause={() => void pause()} />
        </section>
      )}
      {tab === 'visited' && (
        <div className="with-devices">
          <section className="panel choose" aria-label="Devices">
            <h3>Whose sites</h3>
            <ChooseDevices {...choice} />
          </section>
          <section className="panel" aria-label="Visited sites">
            <Visited rules={rules} chosen={chosen} isAdmin={isAdmin} onClear={() => setPicked(new Set())} />
          </section>
        </div>
      )}
      {tab === 'limits' && (
        <div className={isAdmin ? 'with-devices' : 'with-devices alone'}>
          {isAdmin && (
            <section className="panel choose" aria-label="Devices">
              <h3>Slow down</h3>
              <ChooseDevices {...choice} />
              <LimitForm chosen={chosen} />
            </section>
          )}
          <section className="panel arb-limits" aria-label="Speed limits">
            <Limits limits={limits} error={caps.error} isAdmin={isAdmin} />
          </section>
        </div>
      )}
      {tab === 'router' && (
        <section className="panel router" aria-label="Router and DNS">
          <RouterDns isAdmin={isAdmin} />
        </section>
      )}
    </div>
  );
}
