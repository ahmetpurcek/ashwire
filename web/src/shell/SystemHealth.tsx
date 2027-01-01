import * as Dialog from '@radix-ui/react-dialog';
import { Copy, X } from 'lucide-react';
import { useEffect, useState, type ReactNode } from 'react';
import { restartGap } from '../components/RestoreNotice';
import { useToast } from '../components/ToastContext';
import { serverNow } from '../lib/api';
import { copyToClipboard, formatBytes, formatNum, formatUptime } from '../lib/format';
import type { SystemStatus } from '../lib/types';
import type { Extras } from './StatusStrip';

const CAPTURE = ['Off', 'Connection list only, no packets', 'Packets'];
const POLICY = { passive: 'Only devices you chose', mirror: 'None, a switch port sends a copy', redirect: 'Watched devices without an agent' };
const RESTORED = { ok: 'back in force', waiting: 'not back yet', off: 'was off', failed: 'not restored' };

function Row({ name, children, warn }: { name: string; children: ReactNode; warn?: boolean }) {
  return (
    <div className="hl-row" data-warn={warn || undefined}>
      <dt>{name}</dt>
      <dd>{children}</dd>
    </div>
  );
}

function Clock() {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const t = window.setInterval(() => setNow(new Date()), 1000);
    return () => window.clearInterval(t);
  }, []);
  return <>{now.toLocaleString('en-GB', { hour12: false })}</>;
}

/** Percent. More than this is lost: attacks can be among it. */
export const LOSS_PCT = 1;
/** Even a small network says something in this time: ARP, DHCP, announcements. */
export const SILENT_SEC = 300;
export const silentFor = (s: SystemStatus) => (s.capture?.last_frame_ts ? serverNow() - s.capture.last_frame_ts : 0);

/** Everything about this Ashwire itself. */
export function SystemHealth({
  open,
  onOpenChange,
  status: s,
  extras,
  live,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  status: SystemStatus | null;
  extras: Extras;
  live: boolean;
}) {
  const { push } = useToast();
  const eyes = Boolean(s && !s.demo_mode && s.capture_mode === 2);
  const copy = (text: string, what: string) => (
    <button
      type="button"
      className="btn btn-ghost btn-sm btn-icon"
      aria-label={`Copy ${what}`}
      onClick={async () => push((await copyToClipboard(text)) ? `Copied the ${what}` : 'Could not copy', 'ok')}
    >
      <Copy size={13} aria-hidden="true" />
    </button>
  );

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="dialog-overlay" />
        <Dialog.Content className="drawer-panel health" aria-describedby={undefined}>
          <div className="dialog-header">
            <Dialog.Title asChild>
              <h2>System health</h2>
            </Dialog.Title>
            <Dialog.Close asChild>
              <button type="button" className="btn btn-ghost btn-icon" aria-label="Close">
                <X size={15} aria-hidden="true" />
              </button>
            </Dialog.Close>
          </div>
          {s && (
            <div className="health-body">
              <h3>Watching</h3>
              <dl>
                <Row name="Capture" warn={!s.demo_mode && (s.capture_mode < 2 || s.capture?.state === 'lost')}>
                  {s.demo_mode ? 'Sample traffic' : s.capture_mode === 2 && s.capture?.state === 'lost' ? `Lost: ${s.capture.error}. Ashwire tries again by itself` : CAPTURE[s.capture_mode] ?? s.capture_mode}
                </Row>
                {eyes && s.capture && (
                  <>
                    <Row name="Last packet" warn={silentFor(s) > SILENT_SEC}>
                      {s.capture.last_frame_ts ? `${formatUptime(Math.max(0, silentFor(s)))} ago, from another device` : 'none from another device yet'}
                    </Row>
                    <Row name="Lost in the last minute" warn={s.capture.drop_pct >= LOSS_PCT}>
                      {s.capture.drop_pct < 0.01 ? 'nothing' : `${s.capture.drop_pct.toFixed(s.capture.drop_pct < 1 ? 2 : 1)} % of the packets`}
                    </Row>
                    <Row name="Load of the inspection" warn={s.capture.load_pct >= 85}>
                      {Math.round(s.capture.load_pct)} % of one processor core
                    </Row>
                    {s.capture.restarts > 0 && <Row name="Reconnected">{s.capture.restarts} times since the start</Row>}
                  </>
                )}
                <Row name="Interface">{s.local_iface || 'none'}</Row>
                {s.capture?.more?.map((c) => (
                  <Row key={c.iface} name={`Also on ${c.iface}`} warn={c.state === 'lost'}>
                    {c.state === 'lost' ? `Not listening: ${c.error}` : c.state === 'ok' ? `${formatNum(c.packets)} packets` : 'when monitoring is on'}
                  </Row>
                ))}
                <Row name="Network">{s.network_range || 'not known yet'}</Row>
                <Row name="Router" warn={Boolean(s.gateway && s.gateway.state !== 'ok')}>
                  {s.gateway_ip || 'not found yet'}
                  {s.gateway?.mac && `, ${s.gateway.mac}`}
                  {s.gateway && s.gateway.state !== 'ok' && ' (not confirmed)'}
                </Row>
                <Row name="Packets seen">{formatNum(s.packets_processed)}</Row>
                <Row name="Capture filter">{extras.bpf || 'none'}</Row>
                <Row name="Recording">{extras.recording ? formatBytes(extras.recordBytes) : 'off'}</Row>
              </dl>
              <h3>Redirection</h3>
              <dl>
                <Row name="Who may be redirected">{POLICY[s.capture_policy]}</Row>
                <Row name="Now">{s.mitm_running ? `on, for up to ${s.redirect_limit} devices` : 'nobody'}</Row>
                {s.redirect_skipped > 0 && (
                  <Row name="Over the limit" warn>
                    {s.redirect_skipped} devices. Site blocks and limits have no effect on them; use a mirror port or agents.
                  </Row>
                )}
                {s.mirror_suspected && <Row name="Mirror port">traffic of other devices arrives by itself</Row>}
              </dl>
              <h3>Response</h3>
              <dl>
                <Row name="AEGIS">{MODE_TEXT[s.aegis_mode] ?? s.aegis_mode}</Row>
                <Row name="ARBITER" warn={extras.arbiterOn === false}>
                  {extras.arbiterOn === false ? 'paused, no site block is enforced' : 'enforcing'}
                </Row>
              </dl>
              <h3>Connected</h3>
              <dl>
                <Row name="Agents">{s.agents_online}</Row>
                <Row name="Probes">{s.probes_online}</Row>
                <Row name="Router flow data">{s.netflow_running ? 'receiving' : 'off'}</Row>
                <Row name="Open consoles">{s.ws_clients}</Row>
                <Row name="This console" warn={!live}>
                  {live ? 'live' : 'not live'}
                </Row>
              </dl>
              <h3>This Ashwire</h3>
              <dl>
                <Row name="Version">
                  {s.version} on {s.platform}
                </Row>
                <Row name="Running for">{formatUptime(s.uptime_sec)}</Row>
                <Row name="Address">
                  {s.lan_ip}:{s.https_port}
                </Row>
                <Row name="Database" warn={!s.storage_ready && !s.demo_mode}>
                  {s.storage_ready ? formatBytes(s.db_bytes) : 'not available, nothing is kept after a restart'}
                </Row>
                <Row name="Your clock">
                  <Clock />
                </Row>
                <Row name="Certificate">
                  <code>{s.cert_fp}</code>
                  {copy(s.cert_fp, 'certificate fingerprint')}
                </Row>
                <Row name="Key pin">
                  <code>{s.key_pin}</code>
                  {copy(s.key_pin, 'key pin')}
                </Row>
              </dl>
              {s.restore && s.restore.last_alive_ts > 0 && (
                <>
                  <h3>After the last start</h3>
                  <dl>
                    <Row name="Before it" warn={!s.restore.clean_stop}>
                      {s.restore.clean_stop ? 'stopped normally' : 'stopped unexpectedly'}
                    </Row>
                    {restartGap(s.restore) > 0 && <Row name="Nothing monitored for">{formatUptime(restartGap(s.restore))}</Row>}
                    {s.restore.items.map((i) => (
                      <Row key={i.what} name={i.what} warn={i.state === 'failed'}>
                        {i.state !== 'ok' && i.total > 1 ? `${i.done} of ${i.total} ` : ''}
                        {RESTORED[i.state]}
                        {i.detail && `: ${i.detail}`}
                      </Row>
                    ))}
                  </dl>
                </>
              )}
            </div>
          )}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

export const MODE_TEXT: Record<string, string> = {
  OFF: 'switched off',
  SIMULATE: 'only simulates',
  'ASK ME': 'asks before acting',
  AUTO: 'acts by itself',
};
