import * as Dialog from '@radix-ui/react-dialog';
import { X } from 'lucide-react';
import { useState } from 'react';
import { api } from '../lib/api';
import { useDeviceActions } from '../lib/actions';
import { nameOf } from '../lib/device';
import { SPEEDS } from '../lib/speeds';
import type { DeviceItem } from '../lib/types';
import { devicesText } from './ConfirmContext';

/** Block a site or limit the speed, for one device or for many. */
export function PolicyDialog({ kind, devices, site = '', onClose }: { kind: 'site' | 'limit'; devices: DeviceItem[]; site?: string; onClose: (done: boolean) => void }) {
  const { policy } = useDeviceActions();
  const [domain, setDomain] = useState(site);
  const [down, setDown] = useState('5000');
  const [up, setUp] = useState('2000');
  const who = devices.length === 1 ? nameOf(devices[0]) : devicesText(devices.length);
  const host = domain.trim().toLowerCase().replace(/^[a-z]+:\/\//, '').replace(/[/?#].*$/, '');
  const ok = kind === 'site' ? /^(\*\.)?[^\s.]+(\.[^\s.]+)+$/.test(host) : Number(down) > 0 || Number(up) > 0;

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (!ok) return;
    onClose(true);
    if (kind === 'site') await policy(devices, (d) => api.post('/api/arbiter/rules', { ip: d.ip, domain: host, mode: 3 }), `${who} may not reach ${host}`);
    else await policy(devices, (d) => api.post('/api/arbiter/ratelimits', { ip: d.ip, down_kbps: Number(down) || 0, up_kbps: Number(up) || 0 }), `Speed of ${who} limited`);
  }

  return (
    <Dialog.Root open onOpenChange={(o) => !o && onClose(false)}>
      <Dialog.Portal>
        <Dialog.Overlay className="dialog-overlay" />
        <Dialog.Content className="dialog-content" aria-describedby={undefined}>
          <form className="policy-form" onSubmit={submit}>
            <div className="dialog-header">
              <Dialog.Title asChild>
                <h2>{kind === 'site' ? `Block a site for ${who}` : `Limit the speed of ${who}`}</h2>
              </Dialog.Title>
              <Dialog.Close asChild>
                <button type="button" className="btn btn-ghost btn-icon" aria-label="Close">
                  <X size={15} aria-hidden="true" />
                </button>
              </Dialog.Close>
            </div>
            {kind === 'site' ? (
              <label className="policy-field">
                Site
                <input className="input" autoFocus value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="example.com" spellCheck={false} />
                <small>Its subdomains are blocked as well. It stays until somebody removes it in ARBITER or here. An address that other sites use as well stays open, there only the name is blocked.</small>
              </label>
            ) : (
              <>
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
                <div className="policy-pair">
                  <label className="policy-field">
                    Download, kbit/s
                    <input className="input" type="number" min={0} value={down} onChange={(e) => setDown(e.target.value)} />
                  </label>
                  <label className="policy-field">
                    Upload, kbit/s
                    <input className="input" type="number" min={0} value={up} onChange={(e) => setUp(e.target.value)} />
                  </label>
                </div>
                <small className="secondary">0 means no limit in that direction. Meanwhile the device uses IPv4 only, because IPv6 would lead around the limit.</small>
              </>
            )}
            <div className="dialog-footer">
              <button type="submit" className="btn btn-white" disabled={!ok}>
                {kind === 'site' ? (host && ok ? `Block ${host}` : 'Block the site') : 'Limit the speed'}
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
