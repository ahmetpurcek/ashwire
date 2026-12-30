import * as Dialog from '@radix-ui/react-dialog';
import { X } from 'lucide-react';
import { useState } from 'react';
import type { ScanStatsInfo } from '../lib/types';

export interface ScanOptions {
  iface?: string;
  cidr?: string;
  pps?: number;
}

/** Scan another range or another interface, and how the last scan went. */
export function ScanDialog({
  iface,
  range,
  stats,
  log,
  busy,
  isAdmin,
  onScan,
  onClose,
}: {
  iface: string;
  range: string;
  stats?: ScanStatsInfo;
  log: string[];
  busy: boolean;
  isAdmin: boolean;
  onScan: (o: ScanOptions) => void;
  onClose: () => void;
}) {
  const [card, setCard] = useState(iface);
  const [cidr, setCidr] = useState(range);
  const [pps, setPps] = useState('');
  const good = /^\d{1,3}(\.\d{1,3}){3}(\/(1[6-9]|2\d|3[0-2]))?$/.test(cidr.trim());
  return (
    <Dialog.Root open onOpenChange={(o) => !o && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="dialog-overlay" />
        <Dialog.Content className="dialog-content" aria-describedby={undefined}>
          <div className="dialog-header">
            <Dialog.Title asChild>
              <h2>Scan for devices</h2>
            </Dialog.Title>
            <Dialog.Close asChild>
              <button type="button" className="btn btn-ghost btn-icon" aria-label="Close">
                <X size={15} aria-hidden="true" />
              </button>
            </Dialog.Close>
          </div>
          {isAdmin && (
            <form
              className="policy-form"
              onSubmit={(e) => {
                e.preventDefault();
                if (good) onScan({ iface: card.trim(), cidr: cidr.trim(), pps: Number(pps) || undefined });
              }}
            >
              <div className="policy-pair">
                <label className="policy-field">
                  Address range
                  <input className="input" value={cidr} onChange={(e) => setCidr(e.target.value)} placeholder="192.168.1.0/24" spellCheck={false} />
                </label>
                <label className="policy-field">
                  Network interface
                  <input className="input" value={card} onChange={(e) => setCard(e.target.value)} spellCheck={false} />
                </label>
              </div>
              <label className="policy-field">
                Packets per second
                <input className="input" type="number" min={1} max={10000} value={pps} onChange={(e) => setPps(e.target.value)} placeholder="Automatic" />
                <small>Range, interface and speed stay in use for later scans until Ashwire restarts or they are changed here.</small>
              </label>
              <div className="dialog-footer">
                <button type="submit" className="btn btn-white" disabled={busy || !good}>
                  {busy ? 'Scanning' : 'Scan this range'}
                </button>
              </div>
            </form>
          )}
          {stats && (
            <section className="scan-last">
              <h3>Last scan</h3>
              <p>
                {stats.sent > 0 ? `${stats.sent} requests in ${stats.rounds} rounds, ${stats.replies} answers, ${(stats.elapsed_ms / 1000).toFixed(1)} s at ${stats.pps} packets per second. ` : ''}
                {stats.neighbors > 0 && `${stats.neighbors} from the table of this computer. `}
                {stats.passive_hosts > 0 && `${stats.passive_hosts} by listening. `}
                {stats.send_errors > 0 && `${stats.send_errors} requests could not be sent. `}
                {stats.used_fallback && 'Direct requests were not possible, so only devices this computer already talked to were found. '}
                {stats.last_error}
              </p>
              {log.length > 0 && (
                <ol className="scan-log" tabIndex={0} aria-label="Log of the last scan">
                  {log.map((l, i) => (
                    <li key={i}>{l}</li>
                  ))}
                </ol>
              )}
            </section>
          )}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
