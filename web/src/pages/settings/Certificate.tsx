import { Download } from 'lucide-react';
import { useState } from 'react';
import { Value } from '../../components/Copyable';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import type { SystemStatus } from '../../lib/types';

function Pem({ label, value, begin, onChange }: { label: string; value: string; begin: string; onChange: (t: string) => void }) {
  return (
    <div className="policy-field">
      <div className="set-title">
        <label htmlFor={`pem-${begin}`}>{label}</label>
        <label className="btn btn-sm">
          Choose a file
          <input
            type="file"
            accept=".pem,.crt,.cer,.key"
            hidden
            onChange={(e) => {
              const f = e.target.files?.[0];
              e.target.value = '';
              void f?.text().then(onChange);
            }}
          />
        </label>
      </div>
      <textarea id={`pem-${begin}`} className="textarea code" value={value} onChange={(e) => onChange(e.target.value)} placeholder={`-----BEGIN ${begin}-----`} spellCheck={false} />
    </div>
  );
}

/** How a browser knows that this is Ashwire. */
export function Certificate({ status, isAdmin }: { status: SystemStatus | null; isAdmin: boolean }) {
  const act = useDeviceActions(), [cert, setCert] = useState(''), [key, setKey] = useState(''), [done, setDone] = useState(false);
  const at = `https://${status?.lan_ip || window.location.hostname}:${status?.https_port || window.location.port}`;
  return (
    <div className="set">
      <section className="panel set-panel" aria-label="Certificate of Ashwire">
        <h3>The certificate of Ashwire</h3>
        <p className="secondary">Ashwire made it itself, so browsers warn about it. Install it once on each computer that opens this page, under the trusted root authorities, and the warning is gone.</p>
        <a className="btn btn-white" href="/api/system/ca.crt">
          <Download size={15} aria-hidden="true" />
          Download ashwire-root-ca.crt
        </a>
        <dl className="set-facts">
          <div>
            <dt>Address on your network</dt>
            <dd>
              <Value text={at} what="The address" />
            </dd>
          </div>
          <div>
            <dt>Fingerprint (SHA-256)</dt>
            <dd>{status?.cert_fp ? <Value text={status.cert_fp} what="The fingerprint" /> : 'not known'}</dd>
          </div>
        </dl>
        <p className="secondary">When a browser asks whether to trust the page, compare the fingerprint it shows with this one.</p>
      </section>
      {isAdmin && (
        <form
          className="panel set-panel set-form"
          aria-label="Your own certificate"
          onSubmit={async (e) => {
            e.preventDefault();
            if (await act.run(() => api.post('/api/system/tls-cert', { cert_pem: cert, key_pem: key }), 'The certificate fits its key and is saved. Restart Ashwire to use it')) {
              setCert('');
              setKey('');
              setDone(true);
            }
          }}
        >
          <h3>Your own certificate</h3>
          <p className="secondary">For a company with its own authority. Ashwire checks that both files belong together before it saves them.</p>
          {done && (
            <p className="set-note" role="status">
              Saved. It is used after a restart: <code>sudo systemctl restart ashwire</code>
            </p>
          )}
          <Pem label="Certificate, with its chain" begin="CERTIFICATE" value={cert} onChange={setCert} />
          <Pem label="Private key" begin="PRIVATE KEY" value={key} onChange={setKey} />
          <button type="submit" className="btn btn-white" disabled={!cert.trim() || !key.trim()}>
            Check and save
          </button>
        </form>
      )}
    </div>
  );
}
