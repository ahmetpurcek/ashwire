import * as Dialog from '@radix-ui/react-dialog';
import { X } from 'lucide-react';
import { useState } from 'react';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';

/** Muting hides attacks as well, so it asks for whom and why. */
export function MuteDialog({ sig, host, name, onClose }: { sig: string; host: string; name: string; onClose: () => void }) {
  const { run } = useDeviceActions();
  const [all, setAll] = useState(!host);
  const [why, setWhy] = useState('');
  return (
    <Dialog.Root open onOpenChange={(o) => !o && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="dialog-overlay" />
        <Dialog.Content className="dialog-content" aria-describedby={undefined}>
          <form
            className="policy-form"
            onSubmit={async (e) => {
              e.preventDefault();
              if (await run(() => api.post('/api/warden/suppress', { sig_pattern: sig, host_ip: all ? '' : host, reason: why.trim() }), `${sig} is muted ${all ? 'for all devices' : `for ${name}`}`)) onClose();
            }}
          >
            <div className="dialog-header">
              <Dialog.Title asChild>
                <h2>Mute “{sig}”</h2>
              </Dialog.Title>
              <Dialog.Close asChild>
                <button type="button" className="btn btn-ghost btn-icon" aria-label="Close">
                  <X size={15} aria-hidden="true" />
                </button>
              </Dialog.Close>
            </div>
            {host && (
              <div className="seg" role="group" aria-label="For">
                <button type="button" aria-pressed={!all} onClick={() => setAll(false)}>
                  Only {name}
                </button>
                <button type="button" aria-pressed={all} onClick={() => setAll(true)}>
                  All devices
                </button>
              </div>
            )}
            <ul className="dialog-effects">
              <li>WARDEN raises no alert with this rule {all ? 'any more' : `for ${name} any more`}, not even for a real attack.</li>
              <li>Alerts that are here already stay.</li>
              <li>It stays until somebody ends it under Rules.</li>
            </ul>
            <label className="policy-field">
              Why
              <input className="input" autoFocus value={why} maxLength={90} onChange={(e) => setWhy(e.target.value)} placeholder="Backup job of the IT team, every night" />
              <small>Whoever looks at this list next year will need it.</small>
            </label>
            <div className="dialog-footer">
              <button type="submit" className="btn btn-white" disabled={!why.trim()}>
                Mute {all ? 'for all devices' : `for ${name}`}
              </button>
              <Dialog.Close asChild>
                <button type="button" className="btn">
                  Cancel
                </button>
              </Dialog.Close>
            </div>
          </form>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
