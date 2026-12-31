import { ChevronDown } from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { devicesText } from '../../components/ConfirmContext';
import { Pop } from '../../components/Pop';
import { useDeviceActions } from '../../lib/actions';
import { METHODS, isSite, methodName, sitesOf } from '../../lib/arbiter';
import { api } from '../../lib/api';
import { nameOf } from '../../lib/device';
import type { DeviceItem } from '../../lib/types';
import type { ArbiterState } from '../ArbiterPage';
import { useBlock } from './useBlock';

/** Block these sites, for these devices, in this way. */
export function BlockBar({ state, chosen, children }: { state: ArbiterState; chosen: DeviceItem[]; children: ReactNode }) {
  const { rules, stats } = state, act = useDeviceActions(), { block } = useBlock(rules);
  const [text, setText] = useState(''), [mode, setMode] = useState(3), [sink, setSink] = useState(stats.sinkhole_ip), [busy, setBusy] = useState(false);
  const sites = sitesOf(text), wrong = sites.filter((x) => !isSite(x)), who = chosen.length === 0 ? 'all devices' : chosen.length === 1 ? nameOf(chosen[0]) : devicesText(chosen.length);
  return (
    <form
      className="new-block"
      onSubmit={async (e) => {
        e.preventDefault();
        setBusy(true);
        if (await block(sites, chosen, mode)) setText('');
        setBusy(false);
      }}
    >
      <label className="dash-search" data-bad={wrong.length > 0}>
        <input value={text} onChange={(e) => setText(e.target.value)} placeholder="Block a site: instagram.com, *.youtube.com, *tiktok*" aria-label="Sites to block" spellCheck={false} />
      </label>
      {children}
      <Pop
        title="How to block"
        className="btn"
        wide={390}
        label={
          <>
            {methodName(mode)} <ChevronDown size={14} aria-hidden="true" />
          </>
        }
      >
        {() => (
          <div className="pop-body">
            <section>
              {METHODS.map(([k, t, what]) => (
                <label key={k} className="rail-check way">
                  <input type="radio" name="method" checked={mode === k} onChange={() => setMode(k)} />
                  <span>
                    <b>{t}</b>
                    <small>{what}</small>
                  </span>
                </label>
              ))}
            </section>
            <section>
              <label className="policy-field">
                Sinkhole address
                <span className="tools-row">
                  <input className="input" value={sink} onChange={(e) => setSink(e.target.value)} placeholder="0.0.0.0" spellCheck={false} />
                  <button type="button" className="btn btn-sm" disabled={sink.trim() === stats.sinkhole_ip} onClick={() => void act.run(() => api.post('/api/arbiter/toggle', { sinkhole_ip: sink.trim() }), `Blocked names lead to ${sink.trim()} now`)}>
                    Save
                  </button>
                </span>
                <small>Where blocked names lead, for all rules. 0.0.0.0 leads nowhere</small>
              </label>
            </section>
          </div>
        )}
      </Pop>
      <button type="submit" className="btn btn-white" title={`Block for ${who}`} disabled={busy || !sites.length || wrong.length > 0 || rules.length >= stats.max_rules}>
        Block
      </button>
      {wrong.length > 0 && <p className="dv-warn">{wrong[0]} is not a site. Write a name such as example.com, or a pattern with stars.</p>}
    </form>
  );
}
