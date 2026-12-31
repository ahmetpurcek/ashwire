import { ChevronRight, Clock } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { DevicePicker } from '../../components/DevicePicker';
import { useToast } from '../../components/ToastContext';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import { ATTACKING, measured, nameOf } from '../../lib/device';
import { formatBytes, formatNum } from '../../lib/format';
import { useDevices } from '../../lib/live';
import { useOpenDevice } from '../../lib/openDevice';
import type { PacketsAnswer } from '../../lib/packets';
import { RISK_HIGH } from '../../lib/risk';
import type { DeviceItem } from '../../lib/types';

const MIX = [['tcp', 'TCP'], ['udp', 'UDP'], ['dns', 'DNS'], ['tls', 'TLS'], ['http', 'HTTP'], ['arp', 'ARP'], ['icmp', 'ICMP'], ['dhcp', 'DHCP']] as const;
const stamp = () => `ashwire_${new Date().toISOString().slice(0, 19).replace(/[-:]/g, '').replace('T', '_')}.pcap`;

/** Whose traffic, how it is captured, where it is saved, what it consists of. Always in view. */
export function Rail({ now, isAdmin, demo, target, blind, paused, hideArp, proto, onTarget, onToggle, onPause, onClear, onHideArp, onProto }: {
  now: PacketsAnswer;
  isAdmin: boolean;
  demo: boolean;
  target: string;
  /** the chosen device sends most of its traffic past this computer */
  blind: DeviceItem | null;
  paused: boolean;
  hideArp: boolean;
  proto: string;
  onTarget: (ip: string) => void;
  onToggle: () => void;
  onPause: () => void;
  onClear: () => void;
  onHideArp: (on: boolean) => void;
  onProto: (p: string) => void;
}) {
  const devices = useDevices(), act = useDeviceActions(), open = useOpenDevice(), { push } = useToast();
  const [file, setFile] = useState('ashwire.pcap'), [bpf, setBpf] = useState(now.bpf);
  const keys = useRef<HTMLInputElement>(null);
  useEffect(() => setBpf(now.bpf), [now.bpf]);
  const on = now.capture_mode > 0, lost = now.stats.pcap_drop + now.stats.pcap_ifdrop, pcap = now.loaded_pcap;
  const slots = now.activity_slots.split(',').filter(Boolean).slice(0, 12).map((s) => s.split('|'));
  const source = pcap ? ['A file is open', pcap.filename] : now.mirror_suspected ? ['Mirror port', 'Sees what the switch copies'] : now.arp_spoof_running ? ['Redirecting', `${now.arp_spoof_targets} devices, ${[now.ipv4_fwd && 'IPv4', now.ipv6_fwd && 'IPv6'].filter(Boolean).join(' and ') || 'nothing'} passed on`] : on ? ['Listening only', 'Sees this computer and broadcasts'] : ['Not capturing', 'Press Start'];

  return (
    <aside className="panel rail" aria-label="Capture">
      <section className="rail-grow">
        <header>
          <h3>Device</h3>
          <small className="truncate">{target ? (devices.byIp.has(target) ? nameOf(devices.byIp.get(target)!) : target) : 'All devices'}</small>
        </header>
        <DevicePicker
          chosen={new Set([target])}
          onChoose={(d) => onTarget(d.ip === target ? '' : d.ip)}
          first={
            <button type="button" role="option" aria-selected={!target} className="picker-row" onClick={() => onTarget('')}>
              <span className="dev-pic inbox-net" aria-hidden="true">All</span>
              <span>
                <b>All devices</b>
                <small>{devices.list.length} on this network</small>
              </span>
            </button>
          }
          note={(d) => ((d.attack_score ?? 0) >= ATTACKING || d.arp_blocked || (measured(d) && d.risk >= RISK_HIGH) ? <small className="picker-note">{d.arp_blocked ? 'cut off' : (d.attack_score ?? 0) >= ATTACKING ? 'attacks' : 'high risk'}</small> : null)}
        />
      </section>

      <section>
        <header>
          <h3>Capture</h3>
          <small>{paused ? 'list paused' : on ? 'running' : 'off'}</small>
        </header>
        <div className="tools-row">
          {isAdmin && (
            <button type="button" className={`btn btn-sm ${on ? '' : 'btn-white'}`} onClick={onToggle}>
              {on ? 'Stop' : 'Start'}
            </button>
          )}
          <button type="button" className="btn btn-sm" aria-pressed={paused} onClick={onPause} title="Space">
            {paused ? 'Resume' : 'Pause'}
          </button>
          {isAdmin && (
            <button type="button" className="btn btn-sm" onClick={onClear}>
              {pcap ? 'Close file' : 'Clear'}
            </button>
          )}
        </div>
        <label className="rail-check">
          <input type="checkbox" checked={hideArp} onChange={(e) => onHideArp(e.target.checked)} />
          Hide background ARP
        </label>
        <p className="rail-state">
          <b>{source[0]}</b>
          <small className="truncate">{source[1]}</small>
        </p>
        {on && now.capture_mode === 1 && <p className="dv-warn">Only connections of this computer, without content. Start Ashwire as root to see packets.</p>}
        {now.dai_warning && <p className="dv-warn">The switch seems to drop the redirection (DAI or client isolation). Use a mirror port.</p>}
        {blind && (
          <div className="dv-warn">
            Most traffic of {nameOf(blind)} does not pass here.
            {isAdmin && (
              <button type="button" className="btn btn-sm btn-white" onClick={() => void act.redirect(blind, true)}>
                Redirect it
              </button>
            )}
          </div>
        )}
      </section>

      {isAdmin && (
        <section>
          <header>
            <h3>Save capture</h3>
            <small>{now.recording ? `recording, ${formatBytes(now.record_bytes)}` : demo ? 'not in the demo' : on ? 'ready' : 'needs a capture'}</small>
          </header>
          <form
            className="tools-row"
            onSubmit={(e) => {
              e.preventDefault();
              void act.run(() => api.post('/api/siphon/record', { start: !now.recording, path: file.trim() }), now.recording ? `Saved: ${now.record_path}` : `Recording to ${file.trim()}`);
            }}
          >
            <input className="input" value={now.recording ? now.record_path.split('/').pop() : file} disabled={now.recording} onChange={(e) => setFile(e.target.value)} aria-label="File name" spellCheck={false} />
            <button type="button" className="btn btn-icon" disabled={now.recording} onClick={() => setFile(stamp())} aria-label="Name it after the time" title="Name it after the time">
              <Clock size={14} aria-hidden="true" />
            </button>
            <button type="submit" className={`btn btn-sm ${now.recording ? 'btn-white' : ''}`} disabled={!now.recording && (demo || now.capture_mode !== 2 || !file.trim())}>
              {now.recording ? 'Finish' : 'Record'}
            </button>
          </form>
        </section>
      )}

      {isAdmin && (
        <details className="rail-more">
          <summary>
            <ChevronRight size={14} aria-hidden="true" />
            <b>Advanced capture</b>
            <small>{now.bpf ? 'BPF on' : 'BPF, TLS keys'}</small>
          </summary>
          <form
            className="tools-row"
            onSubmit={(e) => {
              e.preventDefault();
              void act.run(() => api.post('/api/siphon/bpf', { bpf: bpf.trim() }), bpf.trim() ? 'Capture filter on. WARDEN still sees everything' : 'Capture filter off');
            }}
          >
            <input className="input code" value={bpf} onChange={(e) => setBpf(e.target.value)} placeholder="BPF: host 10.0.0.5 and not port 22" aria-label="Capture filter (BPF)" title="For the list and recordings. WARDEN still sees everything" spellCheck={false} />
            <button type="submit" className="btn btn-sm" disabled={bpf.trim() === now.bpf}>
              Set
            </button>
            {now.bpf && (
              <button type="button" className="btn btn-sm" onClick={() => void act.run(() => api.post('/api/siphon/bpf', { bpf: '' }), 'Capture filter off')}>
                Off
              </button>
            )}
          </form>
          <button type="button" className="btn btn-sm" onClick={() => keys.current?.click()}>
            Load TLS keys (SSLKEYLOGFILE)
          </button>
          <input
            ref={keys}
            type="file"
            hidden
            onChange={async (e) => {
              const f = e.target.files?.[0];
              e.target.value = '';
              if (!f) return;
              try {
                const r = await api.postRaw<{ entries_loaded: number }>('/api/siphon/keylog', await f.text(), 'text/plain');
                push(r.entries_loaded > 0 ? `${r.entries_loaded} TLS key${r.entries_loaded === 1 ? '' : 's'} loaded` : 'There are no TLS keys in this file', r.entries_loaded > 0 ? 'ok' : 'error');
              } catch (err) {
                push(err instanceof Error ? err.message : 'The keys did not load', 'error');
              }
            }}
          />
        </details>
      )}

      <section>
        <header>
          <h3>Protocols</h3>
          <small title={now.stats.pcap_recv ? `${formatNum(now.stats.pcap_drop)} by the system, ${formatNum(now.stats.pcap_ifdrop)} by the network card` : undefined}>
            {formatNum(now.stats.total)} packets{lost > 0 && `, ${formatNum(lost)} lost`}
          </small>
        </header>
        <div className="rail-mix">
          {MIX.map(([k, name]) => (
            <button key={k} type="button" aria-pressed={proto === name} onClick={() => onProto(proto === name ? '' : name)} title={`Only ${name}`}>
              {name} <b>{formatNum(now.stats[k])}</b>
            </button>
          ))}
        </div>
      </section>

      <section>
        <header>
          <h3>Last senders</h3>
          <small>{now.own_mac}</small>
        </header>
        <div className="rail-slots">
          {Array.from({ length: 12 }, (_, i) => {
            const [ip, , p] = slots[i] ?? [];
            return <button key={i} type="button" data-on={Boolean(ip)} disabled={!devices.byIp.has(ip ?? '')} aria-label={ip ? `${ip}, ${p}` : 'Nothing'} title={ip ? `${devices.byIp.has(ip) ? nameOf(devices.byIp.get(ip)!) : ip}, ${p}` : undefined} onClick={() => open(ip!)} />;
          })}
        </div>
      </section>
    </aside>
  );
}
