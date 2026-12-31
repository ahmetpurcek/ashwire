import { useEffect, useRef, useState } from 'react';
import { useToast } from '../../components/ToastContext';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import { nameOf } from '../../lib/device';
import { formatBytes, formatNum } from '../../lib/format';
import { useDevices } from '../../lib/live';
import { useOpenDevice } from '../../lib/openDevice';
import type { PacketsAnswer } from '../../lib/packets';

const MODE = ['Off', 'Only the connections of this computer', 'Packets'];
const MIX = [['tcp', 'TCP'], ['udp', 'UDP'], ['dns', 'DNS'], ['tls', 'TLS'], ['http', 'HTTP'], ['arp', 'ARP'], ['icmp', 'ICMP'], ['dhcp', 'DHCP']] as const;

const stamp = () => `ashwire_${new Date().toISOString().slice(0, 19).replace(/[-:]/g, '').replace('T', '_')}.pcap`;

/** How the packets get here, what is left out, and what is written to disk. */
export function Capture({ now, isAdmin, demo }: { now: PacketsAnswer; isAdmin: boolean; demo: boolean }) {
  const act = useDeviceActions(), { push } = useToast(), devices = useDevices(), open = useOpenDevice();
  const [bpf, setBpf] = useState(now.bpf), [file, setFile] = useState(stamp);
  const keys = useRef<HTMLInputElement>(null);
  useEffect(() => setBpf(now.bpf), [now.bpf]);
  const s = now.stats, lost = s.pcap_drop + s.pcap_ifdrop, max = Math.max(1, ...MIX.map(([k]) => s[k]));
  const facts: Array<[string, string]> = [
    ['Sees', now.loaded_pcap ? `The file ${now.loaded_pcap.filename}` : MODE[now.capture_mode] ?? ''],
    ['Comes from', now.mirror_suspected ? 'A mirror port of the switch' : now.arp_spoof_running ? `Redirection of ${now.arp_spoof_targets} device${now.arp_spoof_targets === 1 ? '' : 's'}` : 'The network card of this computer'],
    ['Network card', now.own_mac || 'Unknown'],
    ...(now.arp_spoof_running ? ([['Passes on', [now.ipv4_fwd && 'IPv4', now.ipv6_fwd && 'IPv6'].filter(Boolean).join(' and ') || 'Nothing: redirected devices are offline']] as Array<[string, string]>) : []),
    ['Since the start', `${formatNum(s.total)} packets`],
    ['Lost', s.pcap_recv ? `${formatNum(lost)} of ${formatNum(s.pcap_recv)}${lost ? `: ${formatNum(s.pcap_drop)} by the system, ${formatNum(s.pcap_ifdrop)} by the network card` : ''}` : 'Not measured'],
  ];
  const last = [...new Map(now.activity_slots.split(',').filter(Boolean).map((x) => [x.split('|')[0], x.split('|')])).values()];

  return (
    <div className="ward-scroll">
      <div className="cap-cols">
        <section>
          <h2>Now</h2>
          <dl className="dv-facts">
            {facts.map(([k, v]) => (
              <div key={k}>
                <dt>{k}</dt>
                <dd>{v}</dd>
              </div>
            ))}
          </dl>
        </section>
        <section>
          <h2>What it consists of</h2>
          <ul className="mix">
            {MIX.map(([k, name]) => (
              <li key={k}>
                <span>{name}</span>
                <span className="risk-bar">
                  <i style={{ width: `${(s[k] / max) * 100}%` }} />
                </span>
                <b>{formatNum(s[k])}</b>
              </li>
            ))}
          </ul>
        </section>
      </div>

      {last.length > 0 && (
        <section>
          <h2>Last heard</h2>
          <div className="dash-chips">
            {last.map(([ip, mac, proto]) => {
              const d = devices.byIp.get(ip);
              return (
                <button key={ip} type="button" className="fchip" disabled={!d} title={mac} onClick={() => open(ip)}>
                  {d ? nameOf(d) : ip} <span>{proto}</span>
                </button>
              );
            })}
          </div>
        </section>
      )}

      {isAdmin && (
        <div className="cap-cols">
          <section>
            <h2>Write to a file</h2>
            <p className="secondary">Every packet from now on, also those SIPHON has no room to hold. {now.recording ? `${now.record_path} has ${formatBytes(now.record_bytes)}.` : demo ? 'The demo network has no real packets to write.' : now.capture_mode !== 2 ? 'It needs a running capture.' : 'Look at the free space from time to time.'}</p>
            <form
              className="rule-add"
              onSubmit={(e) => {
                e.preventDefault();
                void act.run(() => api.post('/api/siphon/record', { start: !now.recording, path: file.trim() }), now.recording ? `Saved in ${now.record_path}` : `Recording to ${file.trim()}`);
                if (now.recording) setFile(stamp());
              }}
            >
              {!now.recording && <input className="input" value={file} onChange={(e) => setFile(e.target.value)} aria-label="Name of the file" spellCheck={false} />}
              <button type="submit" className={`btn ${now.recording ? 'btn-white' : ''}`} disabled={!now.recording && (!file.trim() || demo || now.capture_mode !== 2)}>
                {now.recording ? 'Stop recording' : 'Record'}
              </button>
            </form>
          </section>
          <section>
            <h2>Capture less</h2>
            <p className="secondary">Packets that do not match are neither shown nor recorded. WARDEN still sees all of them. In the language of tcpdump (BPF).</p>
            <form
              className="rule-add"
              onSubmit={(e) => {
                e.preventDefault();
                void act.run(() => api.post('/api/siphon/bpf', { bpf: bpf.trim() }), bpf.trim() ? 'The capture filter is on' : 'The capture filter is off');
              }}
            >
              <input className="input" value={bpf} onChange={(e) => setBpf(e.target.value)} placeholder="host 10.0.0.5 and not port 22" aria-label="Capture filter" spellCheck={false} />
              <button type="submit" className="btn" disabled={bpf.trim() === now.bpf}>
                Set
              </button>
              {now.bpf && (
                <button type="button" className="btn" onClick={() => void act.run(() => api.post('/api/siphon/bpf', { bpf: '' }), 'The capture filter is off')}>
                  Off
                </button>
              )}
            </form>
          </section>
          <section>
            <h2>Read encrypted traffic</h2>
            <p className="secondary">With the TLS keys of a browser or program (its SSLKEYLOGFILE), streams are shown as plain text. WARDEN then checks them as well.</p>
            <button type="button" className="btn" onClick={() => keys.current?.click()}>
              Load the keys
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
                  push(r.entries_loaded > 0 ? `${r.entries_loaded} keys loaded` : 'There are no TLS keys in this file', r.entries_loaded > 0 ? 'ok' : 'error');
                } catch (err) {
                  push(err instanceof Error ? err.message : 'The keys did not load', 'error');
                }
              }}
            />
          </section>
        </div>
      )}
    </div>
  );
}
