import * as Switch from '@radix-ui/react-switch';
import { Download, Plus, Search } from 'lucide-react';
import { useState } from 'react';
import { useConfirm } from '../../components/ConfirmContext';
import { Code, Value } from '../../components/Copyable';
import { LongList } from '../../components/LongList';
import { Sheet } from '../../components/Sheet';
import { useDeviceActions } from '../../lib/actions';
import { api, serverNow } from '../../lib/api';
import type { Cert, Pki } from '../../lib/sensors';
import type { AgentHost } from '../../lib/types';
import { Left } from '../../shell/Interventions';

const day = (ts: number) => (ts ? new Date(ts * 1000).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' }) : '');
interface Bundle {
  cn: string;
  serial: string;
  cert_pem: string;
  key_pem?: string;
  ca_pem: string;
}

/** Saves a text as a file, without a server in between. */
function save(name: string, text: string) {
  const a = document.createElement('a'), url = URL.createObjectURL(new Blob([text], { type: 'application/x-pem-file' }));
  a.href = url;
  a.download = name;
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function NewCertificate({ keyPin, onClose }: { keyPin: string; onClose: () => void }) {
  const act = useDeviceActions(), [name, setName] = useState(''), [way, setWay] = useState<'pair' | 'token' | 'csr'>('pair'), [csr, setCsr] = useState(''), [made, setMade] = useState<Bundle | null>(null), [token, setToken] = useState<{ token: string; until: number } | null>(null);
  const cn = name.trim(), origin = window.location.origin;
  async function go() {
    if (way === 'token') await act.run(async () => {
      const r = await api.post<{ token: string; ttl_sec: number }>('/api/sensors/pki/token', { label: cn, ttl_sec: 900 });
      setToken({ token: r.token, until: serverNow() + r.ttl_sec });
    }, `${cn} can fetch its certificate once`);
    else await act.run(async () => setMade(await api.post<Bundle>('/api/sensors/pki/enroll', { cn, ...(way === 'csr' && { csr_pem: csr.trim() }) })), `The certificate of ${cn} is ready`);
  }
  return (
    <Sheet title="New certificate" onClose={onClose} wide>
      {made ? (
        <div className="steps">
          <section>
            <h3>The certificate of {made.cn}</h3>
            <p className="secondary">Put these files next to the agent and start it with --cert client.pem --key client.key --ca ashwire-sensor-ca.crt</p>
            <div className="tools-row">
              <button type="button" className="btn" onClick={() => save('client.pem', made.cert_pem)}>
                <Download size={14} aria-hidden="true" /> client.pem
              </button>
              {made.key_pem && (
                <button type="button" className="btn" onClick={() => save('client.key', made.key_pem!)}>
                  <Download size={14} aria-hidden="true" /> client.key
                </button>
              )}
              <button type="button" className="btn" onClick={() => save('ashwire-sensor-ca.crt', made.ca_pem)}>
                <Download size={14} aria-hidden="true" /> ashwire-sensor-ca.crt
              </button>
            </div>
            <p className="secondary">
              Or copy: <Value text={made.cert_pem} what="The certificate" show="certificate" /> {made.key_pem && <Value text={made.key_pem} what="The key" show="key" />} <Value text={made.ca_pem} what="The root certificate" show="root certificate" />
            </p>
            {made.key_pem && <p className="dv-warn">Ashwire does not keep the key. Save it now: it cannot be shown again.</p>}
          </section>
        </div>
      ) : token ? (
        <div className="steps">
          <section>
            <h3>Run this on {cn}</h3>
            <p className="secondary">
              It fetches the certificate by itself. It works once, for <Left until={token.until} />
            </p>
            <Code text={`curl -kfsS${keyPin ? ` --pinnedpubkey '${keyPin}'` : ''} -X POST ${origin}/api/sensors/pki/enroll -H 'Content-Type: application/json' -d '{"enroll_token":"${token.token}"}'`} what="The command" />
            <p className="secondary">
              Only the one-time password: <Value text={token.token} what="The one-time password" show={`${token.token.slice(0, 12)}…`} />
            </p>
          </section>
        </div>
      ) : (
        <form
          className="steps"
          onSubmit={(e) => {
            e.preventDefault();
            void go();
          }}
        >
          <section>
            <label className="policy-field">
              Name of the computer
              <input className="input" autoFocus maxLength={63} value={name} onChange={(e) => setName(e.target.value)} placeholder="prod-01" spellCheck={false} />
            </label>
          </section>
          <section>
            <h3>How does it get there?</h3>
            {([
              ['pair', 'As files', 'Ashwire makes the certificate and its key. You carry them over.'],
              ['token', 'It fetches them itself', 'You get a command that works once within 15 minutes.'],
              ['csr', 'It made its own key', 'Paste its request (CSR). The key never leaves the computer.'],
            ] as const).map(([k, t, what]) => (
              <label key={k} className="rail-check way">
                <input type="radio" name="way" checked={way === k} onChange={() => setWay(k)} />
                <span>
                  <b>{t}</b>
                  <small>{what}</small>
                </span>
              </label>
            ))}
            {way === 'csr' && <textarea className="textarea code" value={csr} onChange={(e) => setCsr(e.target.value)} placeholder="-----BEGIN CERTIFICATE REQUEST-----" aria-label="Certificate request" spellCheck={false} />}
          </section>
          <div className="dialog-footer">
            <button type="submit" className="btn btn-white" disabled={!cn || (way === 'csr' && !csr.includes('BEGIN'))}>
              {way === 'token' ? 'Make the command' : 'Make the certificate'}
            </button>
          </div>
        </form>
      )}
    </Sheet>
  );
}

function Revoke({ cert, onClose }: { cert: Cert; onClose: () => void }) {
  const act = useDeviceActions(), [why, setWhy] = useState('');
  return (
    <Sheet title={`Revoke the certificate of ${cert.cn}?`} onClose={onClose}>
      <form
        className="steps"
        onSubmit={async (e) => {
          e.preventDefault();
          if (await act.run(() => api.post('/api/sensors/pki/revoke', { target: cert.serial, reason: why.trim() || 'Revoked from console' }), `The certificate of ${cert.cn} is no longer valid`)) onClose();
        }}
      >
        <ul className="dialog-effects">
          <li>The computer is disconnected at once, and cannot report with this certificate again.</li>
          <li>This cannot be undone. It needs a new certificate to come back.</li>
        </ul>
        <label className="policy-field">
          Why
          <input className="input" autoFocus maxLength={63} value={why} onChange={(e) => setWhy(e.target.value)} placeholder="Laptop was stolen" />
        </label>
        <div className="dialog-footer">
          <button type="submit" className="btn btn-ember">
            Revoke it
          </button>
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
        </div>
      </form>
    </Sheet>
  );
}

/** Which computers can prove who they are. */
export function Certificates({ pki, agents, keyPin, isAdmin }: { pki: Pki; agents: AgentHost[]; keyPin: string; isAdmin: boolean }) {
  const act = useDeviceActions(), confirm = useConfirm(), [q, setQ] = useState(''), [make, setMake] = useState(false), [gone, setGone] = useState<Cert | null>(null), { ca } = pki;
  const without = agents.filter((a) => a.connected && !a.mtls_verified).length, t = q.trim().toLowerCase(), list = pki.certs.filter((c) => !t || `${c.cn} ${c.serial} ${c.reason}`.toLowerCase().includes(t)), now = serverNow();
  return (
    <section className="panel" aria-label="Certificates">
      <header className="tab-head">
        <label className="dash-search">
          <Search size={15} aria-hidden="true" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Name or serial" aria-label="Search the certificates" spellCheck={false} />
        </label>
        <p className="secondary">
          {ca.active_count} valid, {ca.revoked_count} revoked{ca.pending_tokens > 0 && `, ${ca.pending_tokens} waiting to be fetched`}
        </p>
        <div className="tools-row tab-end">
          <a className="btn" href="/api/sensors/pki/ca.crt" download="ashwire-sensor-ca.crt" title={`The root certificate of Ashwire. Fingerprint ${ca.ca_fp}`}>
            <Download size={14} aria-hidden="true" />
            Root certificate
          </a>
          {isAdmin && (
            <button type="button" className="btn btn-white" disabled={!ca.ready} onClick={() => setMake(true)}>
              <Plus size={15} aria-hidden="true" />
              New certificate
            </button>
          )}
        </div>
      </header>
      <div className="must">
        <Switch.Root
          className="switch-root"
          checked={ca.mtls_required}
          disabled={!isAdmin}
          aria-label="Require a certificate"
          onCheckedChange={async (on) => {
            if (on && !(await confirm({ title: 'Require a certificate from every computer?', effects: [without ? `${without} connected computer${without === 1 ? ' has' : 's have'} none and cannot connect any more.` : 'Every connected computer has one.', 'The Windows program cannot show one yet, so Windows computers are turned away.', 'You can switch it off again at any time.'], confirmLabel: 'Require it', danger: without > 0 }))) return;
            await act.run(() => api.post('/api/sensors/pki/config', { mtls_required: on }), on ? 'Only computers with a certificate may report' : 'The secret is enough again');
          }}
        >
          <Switch.Thumb className="switch-thumb" />
        </Switch.Root>
        <span>
          <b>Require a certificate</b>
          <small>{ca.mtls_required ? 'Only computers with a valid certificate may report.' : 'Now the shared secret is enough. A certificate proves which computer it is, and can be taken back for that one alone.'}</small>
        </span>
      </div>
      <div className="bench-table">
        <table className="tbl roomy">
          <thead>
            <tr>
              <th>Computer</th>
              <th>State</th>
              <th>Made</th>
              <th>Valid until</th>
              <th>Serial</th>
              <th aria-label="Revoke" />
            </tr>
          </thead>
          <tbody>
            <LongList items={list} colSpan={6}>
              {(c) => (
                <tr key={c.serial}>
                  <td>
                    <b>{c.cn}</b>
                  </td>
                  <td>
                    <span className="state" data-s={c.revoked ? 'failed' : c.expires_at && c.expires_at < now ? 'past' : 'running'}>
                      {c.revoked ? 'Revoked' : c.expires_at && c.expires_at < now ? 'Expired' : 'Valid'}
                    </span>
                    {c.revoked && <small>{[day(c.revoked_at), c.reason].filter(Boolean).join(', ')}</small>}
                  </td>
                  <td>{day(c.issued_at)}</td>
                  <td>{day(c.expires_at)}</td>
                  <td>
                    <Value text={c.serial} what="The serial" show={`${c.serial.slice(0, 16)}…`} />
                  </td>
                  <td>
                    {isAdmin && !c.revoked && (
                      <button type="button" className="btn btn-sm" onClick={() => setGone(c)}>
                        Revoke
                      </button>
                    )}
                  </td>
                </tr>
              )}
            </LongList>
          </tbody>
        </table>
        {!list.length && <p className="dv-note bench-none">{pki.certs.length ? 'No certificate matches.' : 'No certificate was made yet.'}</p>}
      </div>
      {make && <NewCertificate keyPin={keyPin} onClose={() => setMake(false)} />}
      {gone && <Revoke cert={gone} onClose={() => setGone(null)} />}
    </section>
  );
}
