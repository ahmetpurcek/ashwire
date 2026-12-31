import { Search } from 'lucide-react';
import { useState } from 'react';
import { devicesText } from '../../components/ConfirmContext';
import { LongList } from '../../components/LongList';
import { Who } from '../../components/Who';
import { ACT } from '../../lib/aegis';
import { useDeviceActions, type PolicyReply } from '../../lib/actions';
import { api } from '../../lib/api';
import { nameOf } from '../../lib/device';
import { formatRate } from '../../lib/format';
import { useAegisEvents, useDevices } from '../../lib/live';
import type { ArbiterRateLimit, DeviceItem } from '../../lib/types';
import { SPEEDS } from '../../lib/speeds';
import { Left } from '../../shell/Interventions';
import { OnlyChosen } from './ChooseDevices';

const set = (ip: string, d: number, u: number) => api.post<PolicyReply>('/api/arbiter/ratelimits', { ip, down_kbps: d, up_kbps: u });
const speed = (k: number) => (!k ? 'no limit' : k < 1000 ? `${k} kbit/s` : `${Number((k / 1000).toFixed(1))} Mbit/s`);

const now = (d: DeviceItem) => [d.bps_in && `${formatRate(d.bps_in)}/s in`, d.bps_out && `${formatRate(d.bps_out)}/s out`].filter(Boolean).join(', ') || 'nothing';

/** Who is held to which speed. */
export function Limits({ limits, chosen, error, isAdmin, onClear }: { limits: ArbiterRateLimit[]; chosen: DeviceItem[]; error?: string; isAdmin: boolean; onClear: () => void }) {
  const devices = useDevices(), events = useAegisEvents(), act = useDeviceActions(), [q, setQ] = useState('');
  const t = q.trim().toLowerCase(), ips = new Set(chosen.map((d) => d.ip)), list = limits.filter((l) => (!ips.size || ips.has(l.ip)) && (!t || l.ip.includes(t) || devices.byIp.get(l.ip)?.hostname?.toLowerCase().includes(t)));
  return (
    <>
      {error && <p className="dv-note bench-none" role="alert">{error}</p>}
      <div className="tab-head">
        <label className="dash-search">
          <Search size={15} aria-hidden="true" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Device" aria-label="Search the limits" spellCheck={false} />
        </label>
        <OnlyChosen chosen={chosen} onClear={onClear} />
        <p className="secondary">{list.length} limited</p>
      </div>
      <div className="bench-table">
        <table className="tbl roomy">
          <thead>
            <tr>
              <th>Device</th>
              <th>Download</th>
              <th>Upload</th>
              <th>Uses now</th>
              <th>State</th>
              <th aria-label="Remove" />
            </tr>
          </thead>
          <tbody>
            <LongList items={list} colSpan={6}>
              {(l) => {
                const d = devices.byIp.get(l.ip), e = events.find((x) => x.status === 2 && x.target_ip === l.ip && x.applied & ACT.limit);
                return (
                  <tr key={l.ip}>
                    <td>
                      <Who ip={l.ip} />
                    </td>
                    <td>{speed(l.down_kbps)}</td>
                    <td>{speed(l.up_kbps)}</td>
                    <td className="when">{d ? now(d) : ''}</td>
                    <td>
                      <span className="state" data-s={l.applied ? 'running' : 'failed'}>
                        {l.applied ? 'In force' : 'Not in force'}
                      </span>
                      {!l.applied && <small>{l.error_text}</small>}
                      {e && (
                        <small>
                          by AEGIS {e.expires_ts > 0 && <Left until={e.expires_ts} />}
                        </small>
                      )}
                    </td>
                    <td>
                      {isAdmin && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => void act.run(() => api.del(`/api/arbiter/ratelimits/${encodeURIComponent(l.ip)}`), `${d ? nameOf(d) : l.ip} has its full speed again`, () => void act.run(() => set(l.ip, l.down_kbps, l.up_kbps), 'The limit is back'))}
                        >
                          Remove
                        </button>
                      )}
                    </td>
                  </tr>
                );
              }}
            </LongList>
          </tbody>
        </table>
        {!list.length && <p className="dv-note bench-none">{q ? 'No limit matches.' : chosen.length ? 'The chosen devices have their full speed.' : 'No device is limited.'}</p>}
      </div>
    </>
  );
}

/** How fast the chosen devices may be. */
export function LimitForm({ chosen }: { chosen: DeviceItem[] }) {
  const act = useDeviceActions(), [down, setDown] = useState('10000'), [up, setUp] = useState('2000'), who = chosen.length === 1 ? nameOf(chosen[0]) : devicesText(chosen.length);
  return (
      <form
        className="new-limit"
        onSubmit={(e) => {
          e.preventDefault();
          void act.policy(chosen, (d) => set(d.ip, Number(down) || 0, Number(up) || 0), `Speed of ${who} limited`);
        }}
      >
        <div className="chip-group">
          {SPEEDS.map(([name, d, u]) => (
            <button
              key={name}
              type="button"
              className="chip"
              data-active={down === String(d) && up === String(u)}
              onClick={() => {
                setDown(String(d));
                setUp(String(u));
              }}
            >
              {name}
            </button>
          ))}
        </div>
          <label className="policy-field">
            Download, kbit/s
            <input className="input" type="number" min={0} max={100000000} value={down} onChange={(e) => setDown(e.target.value)} />
          </label>
          <label className="policy-field">
            Upload, kbit/s
            <input className="input" type="number" min={0} max={100000000} value={up} onChange={(e) => setUp(e.target.value)} />
          </label>
          <button type="submit" className="btn btn-white" disabled={!chosen.length || !(Number(down) || Number(up))}>
            {chosen.length ? `Limit ${who}` : 'Limit the speed'}
          </button>
        <p className="secondary">{chosen.length ? '0 means no limit in that direction. A limit that a device has already is replaced.' : 'Choose devices on the left first.'}</p>
      </form>
  );
}
