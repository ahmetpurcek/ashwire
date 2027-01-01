import { useEffect, useState } from 'react';
import { api, onChanged } from '../lib/api';
import { formatNum } from '../lib/format';
import { useScanProgress } from '../lib/scans';
import type { SystemStatus } from '../lib/types';
import { LOSS_PCT, MODE_TEXT } from './SystemHealth';

/** Parts of the state that only other endpoints know. */
export interface Extras {
  arbiterOn?: boolean;
  recording: boolean;
  recordBytes: number;
  bpf: string;
}

export function useExtras(): Extras {
  const [x, setX] = useState<Extras>({ recording: false, recordBytes: 0, bpf: '' });
  useEffect(() => {
    const load = () => {
      if (document.hidden) return;
      api
        .get<{ recording: boolean; record_bytes: number; bpf: string }>('/api/siphon/packets?limit=1')
        .then((r) => setX((p) => ({ ...p, recording: r.recording, recordBytes: r.record_bytes, bpf: r.bpf })))
        .catch(() => {});
      api
        .get<{ stats: { enabled: boolean } }>('/api/arbiter/rules')
        .then((r) => setX((p) => ({ ...p, arbiterOn: r.stats.enabled })))
        .catch(() => {});
    };
    load();
    const t = window.setInterval(load, 20000);
    const off = onChanged((path) => {
      if (/^\/api\/(siphon|arbiter)/.test(path)) load();
    });
    return () => {
      window.clearInterval(t);
      off();
    };
  }, []);
  return x;
}

/** One line on how Ashwire is doing. The details open on a click. */
export function StatusStrip({
  status: s,
  extras,
  live,
  onOpen,
}: {
  status: SystemStatus | null;
  extras: Extras;
  live: boolean;
  onOpen: () => void;
}) {
  const scan = useScanProgress();
  if (!s) return null;
  const lost = s.capture_mode === 2 && s.capture?.state === 'lost', seeing = (s.capture_mode > 0 && !lost) || s.demo_mode;
  const notes = [
    scan && `Scanning ports, ${Math.floor((scan.scanned / Math.max(1, scan.total)) * 100)}%`,
    s.capture_mode === 2 && (s.capture?.drop_pct ?? 0) >= LOSS_PCT && 'Packets are lost',
    extras.arbiterOn === false && 'Site blocks paused',
    s.redirect_skipped > 0 && `${s.redirect_skipped} devices not redirected`,
    s.mitm_running && 'Redirecting traffic',
    extras.recording && 'Recording',
    extras.bpf && 'Capture filter on',
  ].filter((t): t is string => Boolean(t));
  return (
    <button type="button" className="status-strip glass" onClick={onOpen} title="Open system health">
      <span className="status-main" data-light={!live ? 'off' : seeing ? 'on' : 'off'}>
        {!live ? 'Not live' : s.demo_mode ? 'Demo network' : seeing ? `Watching ${s.local_iface || 'the network'}` : lost ? 'Network card lost' : 'Not watching'}
      </span>
      <span>{formatNum(s.device_count)} devices</span>
      <span className="status-wide">AEGIS {MODE_TEXT[s.aegis_mode] ?? s.aegis_mode}</span>
      {notes.slice(0, 2).map((n) => (
        <span key={n} className="status-note">
          {n}
        </span>
      ))}
      {notes.length > 2 && <span className="status-note">+{notes.length - 2}</span>}
    </button>
  );
}
