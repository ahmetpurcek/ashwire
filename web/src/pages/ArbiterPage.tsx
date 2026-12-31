import * as Dialog from '@radix-ui/react-dialog';
import { X } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import type { NavKey } from '../App';
import { devicesText, useConfirm } from '../components/ConfirmContext';
import { DevicePicker } from '../components/DevicePicker';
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

export interface ArbiterState {
  stats: {
    enabled: boolean; raw_ready: boolean; fw_ready: boolean; mitm_running: boolean; capture_mode: number;
    sinkholed: number; rst_sent: number; icmp_sent: number; observed: number; sent_total: number; fw_ip_rules: number; fw_dns_rules: number; sinkhole_ip: string; max_rules: number;
  };
  rules: ArbiterRule[];
}

const short = (k: number) => (k >= 1000 ? `${Number((k / 1000).toFixed(1))}M` : `${k}k`);

/** Choose devices, see where they go, stop it or slow them down, and what is in force beside it. `#/arbiter/10.0.0.5` with that device chosen, `#/arbiter/router`. */
export function ArbiterPage({ isAdmin, onNavigate }: { isAdmin: boolean; onNavigate: (page: NavKey, param?: string) => void }) {
  const [at, setAt] = useState(() => readRoute().param);
  useEffect(() => {
    const f = () => readRoute().page === 'arbiter' && setAt(readRoute().param);
    window.addEventListener('hashchange', f);
    return () => window.removeEventListener('hashchange', f);
  }, []);
  const ip = /^[0-9a-fA-F:.]{3,45}$/.test(at) ? at : '';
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

  return (
    <div className="deck arbiter">
      <section className="panel exam" aria-label="Policy">
        <div className="exam-say">
          <h2>{!st.enabled ? 'Site blocks are paused' : rules.length ? `${new Set(rules.map((r) => r.domain)).size} sites are blocked` : 'No site is blocked'}{limits.length > 0 && `, ${devicesText(limits.length)} slowed down`}</h2>
          <p>
            {formatNum(st.sinkholed)} names and {formatNum(st.rst_sent + st.icmp_sent)} connections stopped, by {st.fw_ready ? `the firewall (${formatNum(st.fw_ip_rules)} addresses, ${formatNum(st.fw_dns_rules)} names)` : 'packets only'}. {st.raw_ready ? `${formatNum(st.sent_total)} answers sent` : 'Ashwire cannot send packets here'}. {st.mitm_running ? 'Traffic is redirected through Ashwire' : st.capture_mode > 0 ? 'Traffic is only read here' : 'No capture runs'}, {formatNum(st.observed)} names seen.
          </p>
        </div>
        <div className="tools-row">
          {isAdmin && (
            <button type="button" className={`btn btn-sm ${st.enabled ? '' : 'btn-white'}`} onClick={() => void pause()}>
              {st.enabled ? 'Pause blocking' : 'Resume blocking'}
            </button>
          )}
          <button type="button" className="btn btn-sm" onClick={() => onNavigate('arbiter', 'router')}>
            Router and DNS
          </button>
        </div>
        {isAdmin && <BlockBar state={s} chosen={chosen} />}
      </section>

      <section className="panel arb-devices" aria-label="Devices">
        <header className="bench-head">
          <h3>Devices</h3>
          <p className="secondary">{picked.size ? `${picked.size} chosen` : 'none chosen: all'}</p>
          <div className="tools-row">
            <button type="button" className="btn btn-sm" onClick={() => setPicked(new Set([...picked, ...shown.map((d) => d.ip)]))}>
              All {shown.length}
            </button>
            <button type="button" className="btn btn-sm" disabled={!picked.size} onClick={() => setPicked(new Set())}>
              Clear
            </button>
          </div>
        </header>
        <DevicePicker
          many
          chosen={picked}
          onShown={setShown}
          onChoose={(d) =>
            setPicked((p) => {
              const next = new Set(p);
              if (!next.delete(d.ip)) next.add(d.ip);
              return next;
            })
          }
          note={(d) => {
            const n = count.get(d.ip), l = limits.find((x) => x.ip === d.ip), text = [n && `${n} blocked`, l && short(l.down_kbps || l.up_kbps)].filter(Boolean).join(', ');
            return text ? <small className="picker-note">{text}</small> : null;
          }}
        />
        {isAdmin && <LimitForm chosen={chosen} />}
      </section>

      <section className="panel" aria-label="Visited sites">
        <Visited rules={rules} chosen={chosen} isAdmin={isAdmin} onClear={() => setPicked(new Set())} />
      </section>

      <div className="deck-side">
        <section className="panel" aria-label="Blocked sites">
          <Blocks state={s} chosen={chosen} isAdmin={isAdmin} />
        </section>
        <section className="panel arb-limits" aria-label="Speed limits">
          <Limits limits={limits} error={caps.error} isAdmin={isAdmin} />
        </section>
      </div>

      <Dialog.Root open={at === 'router'} onOpenChange={(o) => !o && onNavigate('arbiter')}>
        <Dialog.Portal>
          <Dialog.Overlay className="dialog-overlay" />
          <Dialog.Content className="dialog-content bench-dialog" aria-describedby={undefined}>
            <div className="dialog-header">
              <Dialog.Title asChild>
                <h2>Router and DNS</h2>
              </Dialog.Title>
              <Dialog.Close asChild>
                <button type="button" className="btn btn-ghost btn-icon" aria-label="Close">
                  <X size={15} aria-hidden="true" />
                </button>
              </Dialog.Close>
            </div>
            <RouterDns isAdmin={isAdmin} />
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </div>
  );
}
