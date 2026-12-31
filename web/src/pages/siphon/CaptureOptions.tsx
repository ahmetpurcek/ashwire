import { Clock } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { useToast } from '../../components/ToastContext';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import { formatBytes, formatNum } from '../../lib/format';
import type { PacketsAnswer } from '../../lib/packets';

const stamp = () => `ashwire_${new Date().toISOString().slice(0, 19).replace(/[-:]/g, '').replace('T', '_')}.pcap`;

/** How the traffic is captured, where it is saved, and what the capture knows about itself. */
export function CaptureOptions({ now, isAdmin, demo, hideArp, onHideArp }: { now: PacketsAnswer; isAdmin: boolean; demo: boolean; hideArp: boolean; onHideArp: (on: boolean) => void }) {
  const act = useDeviceActions(), { push } = useToast();
  const [file, setFile] = useState('ashwire.pcap'), [bpf, setBpf] = useState(now.bpf);
  const keys = useRef<HTMLInputElement>(null);
  useEffect(() => setBpf(now.bpf), [now.bpf]);
  const on = now.capture_mode > 0, lost = now.stats.pcap_drop + now.stats.pcap_ifdrop, pcap = now.loaded_pcap;
  const source = pcap ? ['A file is open', pcap.filename] : now.mirror_suspected ? ['Mirror port', 'Sees what the switch copies'] : now.arp_spoof_running ? ['Redirecting', `${now.arp_spoof_targets} devices, ${[now.ipv4_fwd && 'IPv4', now.ipv6_fwd && 'IPv6'].filter(Boolean).join(' and ') || 'nothing'} passed on`] : on ? ['Listening only', 'Sees this computer and broadcasts'] : ['Not capturing', 'Press Start'];

  return (
    <div className="pop-body">
      <section>
        <header>
          <h3>{source[0]}</h3>
        </header>
        <p className="secondary">{source[1]}.</p>
        {on && now.capture_mode === 1 && <p className="dv-warn">Only connections of this computer, without content. Start Ashwire as root to see packets.</p>}
        {now.dai_warning && <p className="dv-warn">The switch seems to drop the redirection (DAI or client isolation). Use a mirror port.</p>}
        <label className="rail-check">
          <input type="checkbox" checked={hideArp} onChange={(e) => onHideArp(e.target.checked)} />
          Hide background ARP
        </label>
        <dl className="facts">
          <dt>Packets held</dt>
          <dd>{formatNum(now.stats.total)}</dd>
          {lost > 0 && (
            <>
              <dt>Lost</dt>
              <dd>
                {formatNum(now.stats.pcap_drop)} by the system, {formatNum(now.stats.pcap_ifdrop)} by the network card
              </dd>
            </>
          )}
          <dt>This computer</dt>
          <dd>{now.own_mac}</dd>
        </dl>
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
        <section>
          <header>
            <h3>Capture filter and TLS keys</h3>
            <small>{now.bpf ? 'BPF on' : ''}</small>
          </header>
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
        </section>
      )}
    </div>
  );
}
