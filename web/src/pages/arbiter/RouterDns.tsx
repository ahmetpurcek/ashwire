import * as Switch from '@radix-ui/react-switch';
import { useEffect, useState } from 'react';
import { useConfirm } from '../../components/ConfirmContext';
import { Skeleton } from '../../components/State';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import { formatNum, formatSince } from '../../lib/format';
import { useLoad } from '../../lib/useLoad';

interface Backend {
  active: boolean; type: string; doh_block: boolean;
  nft_available: boolean; nft_ready: boolean; nft_named_sets: boolean; nft_v4_elements: number; nft_v6_elements: number; nft_pair_elements: number; nft_table: string;
  /* only for an admin */
  endpoint?: string; username?: string; has_password?: boolean; has_token?: boolean; tls_verify?: boolean; calls_ok?: number; calls_failed?: number; last_ok?: number; last_failed?: number;
}
const ROUTERS = [['local', 'None, only this computer'], ['opnsense', 'OPNsense'], ['pfsense', 'pfSense'], ['mikrotik', 'MikroTik RouterOS'], ['unifi', 'Ubiquiti UniFi'], ['openwrt', 'OpenWrt']];

/** Where the blocks are enforced besides here, and the way around them. */
export function RouterDns({ isAdmin }: { isAdmin: boolean }) {
  const load = useLoad<Backend>('/api/arbiter/backend', { every: 15 }), act = useDeviceActions(), confirm = useConfirm(), b = load.data;
  const saved = b?.active ? b.type.toLowerCase() : 'local';
  const [f, setF] = useState({ type: 'local', endpoint: '', username: '', password: '', token: '', tls: true }), [ready, setReady] = useState(false);
  useEffect(() => {
    if (!b || ready) return;
    setF({ type: saved, endpoint: b.endpoint ?? '', username: b.username ?? '', password: '', token: '', tls: b.tls_verify ?? true });
    setReady(true);
  }, [b, ready, saved]);
  if (!b) return load.error ? <p className="dv-note bench-none" role="alert">{load.error}</p> : <Skeleton rows={5} />;
  const label = ROUTERS.find(([k]) => k === saved)?.[1] ?? b.type, same = f.type === saved && f.endpoint.trim() === (b.endpoint ?? '');

  return (
    <div className="ward-scroll">
      <section>
        <h2>This computer</h2>
        <dl className="facts">
          <dt>Firewall</dt>
          <dd>
            {!b.nft_available
              ? 'iptables, because nftables is not installed'
              : b.nft_named_sets
                ? `nftables, table ${b.nft_table}: ${formatNum(b.nft_v4_elements)} IPv4 and ${formatNum(b.nft_v6_elements)} IPv6 addresses for all, ${formatNum(b.nft_pair_elements)} for single devices`
                : 'nftables, ready. It fills with the first rule'}
          </dd>
        </dl>
        <label className="dv-switch">
          <span>
            <b>Block encrypted name lookups (DoH and DoT)</b>
            <small>Browsers can ask a server of their own for names, past every site block. This closes the known ones and port 853, for IPv4 and IPv6.</small>
          </span>
          <Switch.Root
            className="switch-root"
            checked={b.doh_block}
            disabled={!isAdmin}
            aria-label="Block encrypted name lookups"
            onCheckedChange={async (on) => {
              if (on && !(await confirm({ title: 'Block encrypted name lookups?', effects: ['Devices whose traffic passes through Ashwire use the normal name lookup again, so site blocks hold.', 'An app that insists on its own server can stop working.'], confirmLabel: 'Block them' }))) return;
              await act.run(() => api.put('/api/arbiter/backend', { doh_block: on }), on ? 'Encrypted name lookups are blocked' : 'Encrypted name lookups are allowed');
            }}
          >
            <Switch.Thumb className="switch-thumb" />
          </Switch.Root>
        </label>
      </section>

      <section>
        <h2>Your router</h2>
        <p className="secondary">With a router, blocks hold for every device without redirecting its traffic. Ashwire sends it each address of a blocked site.</p>
        {b.active && (
          <p className={b.calls_failed ? 'dv-warn' : 'dv-note'} role="status">
            {label}
            {b.endpoint && ` at ${b.endpoint}`}.{' '}
            {b.calls_ok || b.calls_failed
              ? `${formatNum(b.calls_ok ?? 0)} blocks accepted${b.last_ok ? `, the last ${formatSince(b.last_ok)} ago` : ''}${b.calls_failed ? `. ${formatNum(b.calls_failed)} refused or without an answer, the last ${formatSince(b.last_failed!)} ago: check the address and the login` : ''}.`
              : isAdmin ? 'Nothing was sent yet. The first new block shows whether the login works.' : ''}
          </p>
        )}
        {isAdmin && (
          <form
            className="router-form"
            onSubmit={async (e) => {
              e.preventDefault();
              if (f.type === 'local' && b.active && !(await confirm({ title: `Stop using ${label}?`, effects: ['New blocks are only enforced by this computer, for traffic that passes through it.', 'What the router blocks already stays there until you remove it in the router.', 'The saved login is deleted here.'], confirmLabel: 'Stop using it', danger: true }))) return;
              if (await act.run(() => api.put('/api/arbiter/backend', { type: f.type, endpoint: f.endpoint.trim(), username: f.username.trim(), password: f.password, token: f.token.trim(), tls_verify: f.tls }), f.type === 'local' ? 'Only this computer enforces the blocks now' : 'Saved. The next new block goes to the router as well')) setReady(false);
            }}
          >
            <div className="rule-grid">
              <label className="policy-field">
                Kind
                <select className="select" value={f.type} onChange={(e) => setF({ ...f, type: e.target.value })}>
                  {ROUTERS.map(([k, t]) => (
                    <option key={k} value={k}>
                      {t}
                    </option>
                  ))}
                </select>
              </label>
              {f.type !== 'local' && (
                <>
                  <label className="policy-field">
                    Address
                    <input className="input" type="url" required value={f.endpoint} onChange={(e) => setF({ ...f, endpoint: e.target.value })} placeholder="https://192.168.1.1" />
                  </label>
                  <label className="policy-field">
                    User or key
                    <input className="input" autoComplete="off" value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} />
                  </label>
                  <label className="policy-field">
                    Password or secret
                    <input className="input" type="password" autoComplete="new-password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} placeholder={same && b.has_password ? 'Saved. Leave empty to keep it' : ''} />
                  </label>
                  <label className="policy-field">
                    API token, if it uses one
                    <input className="input" type="password" autoComplete="off" value={f.token} onChange={(e) => setF({ ...f, token: e.target.value })} placeholder={same && b.has_token ? 'Saved. Leave empty to keep it' : ''} />
                  </label>
                </>
              )}
            </div>
            {f.type !== 'local' && (
              <>
                <label className="rail-check">
                  <input type="checkbox" checked={f.tls} onChange={(e) => setF({ ...f, tls: e.target.checked })} />
                  Check the certificate of the router
                </label>
                {!f.tls && <p className="dv-warn">Without this check somebody in between can read the login of your router. Only for a router with a certificate of its own, on a network you trust.</p>}
                {!same && (b.has_password || b.has_token) && <p className="dv-note">Another router: enter its password or token again. The saved one is not sent to a new address.</p>}
              </>
            )}
            <button type="submit" className="btn btn-white" disabled={f.type === 'local' && !b.active}>
              Save
            </button>
          </form>
        )}
      </section>
    </div>
  );
}
