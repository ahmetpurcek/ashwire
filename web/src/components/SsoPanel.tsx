import { useEffect, useState } from 'react';
import { api } from '../lib/api';
import { useConfirm } from './ConfirmContext';
import { useToast } from './ToastContext';

interface SsoState {
  issuer: string;
  client_id: string;
  name: string;
  base_url: string;
  secret_set: boolean;
}

/** Connects the console to the organisation's OpenID Connect provider. */
export function SsoPanel({ onChanged }: { onChanged: () => void }) {
  const { push } = useToast();
  const confirm = useConfirm();
  const [s, setS] = useState<SsoState>({ issuer: '', client_id: '', name: '', base_url: '', secret_set: false });
  const [on, setOn] = useState(false);
  const [secret, setSecret] = useState('');
  const base = (s.base_url || window.location.origin).replace(/\/+$/, '');

  const load = () =>
    api
      .get<SsoState>('/api/sso')
      .then((r) => {
        setS(r);
        setOn(!!r.issuer);
      })
      .catch(() => {});
  useEffect(() => void load(), []);

  async function save(body: object, done: string) {
    try {
      await api.put('/api/sso', body);
      setSecret('');
      push(done);
      await load();
      onChanged();
    } catch (err) {
      push(err instanceof Error ? err.message : 'That did not work', 'error');
    }
  }

  const field = (key: 'issuer' | 'client_id' | 'name', label: string, placeholder: string, required = true) => (
    <div className="field">
      <label className="field-label" htmlFor={`sso-${key}`}>{label}</label>
      <input id={`sso-${key}`} className="input" value={s[key]} placeholder={placeholder} required={required} onChange={(e) => setS({ ...s, [key]: e.target.value })} />
    </div>
  );

  return (
    <details className="panel sso-panel">
      <summary>
        <span className="panel-title">Sign in with your organisation's account</span>
        <span className={`pill ${on ? 'pill-signal' : 'pill-steel'}`}>{on ? 'On' : 'Off'}</span>
      </summary>
      <form
        className="settings-stack"
        onSubmit={(e) => {
          e.preventDefault();
          void save({ ...s, base_url: base, client_secret: secret }, 'Saved. The sign-in page now has the button');
        }}
      >
        <span className="muted settings-desc">
          Works with every OpenID Connect provider, such as Microsoft Entra ID, Google Workspace, Keycloak or Okta. Register
          a web application there with this redirect address: <code className="mono secondary site-code">{base}/api/auth/sso/callback</code>{' '}
          Then add each person as a user here. Nobody else gets in, and accounts with a password keep working.
        </span>
        <div className="grid-2">
          {field('issuer', 'Issuer address', 'https://login.microsoftonline.com/<tenant>/v2.0')}
          {field('client_id', 'Client ID', '')}
          <div className="field">
            <label className="field-label" htmlFor="sso-secret">Client secret</label>
            <input id="sso-secret" type="password" className="input" autoComplete="off" value={secret} placeholder={s.secret_set ? 'Stored. Leave empty to keep it' : ''} onChange={(e) => setSecret(e.target.value)} />
          </div>
          {field('name', 'Name on the button', 'Example University', false)}
        </div>
        <div className="field">
          <label className="field-label" htmlFor="sso-base">Address of this console</label>
          <input id="sso-base" className="input mono" value={s.base_url || window.location.origin} onChange={(e) => setS({ ...s, base_url: e.target.value })} />
        </div>
        <div className="settings-btn-row">
          <button type="submit" className="btn btn-white">Check and save</button>
          {on && (
            <button
              type="button"
              className="btn"
              onClick={async () => {
                if (
                  await confirm({
                    title: 'Switch off sign-in with the organisation’s account?',
                    description: 'People without a password here can no longer sign in. Their users stay in the list.',
                    confirmLabel: 'Switch off',
                    danger: true,
                  })
                )
                  await save({ issuer: '' }, 'Switched off');
              }}
            >
              Switch off
            </button>
          )}
        </div>
      </form>
    </details>
  );
}
