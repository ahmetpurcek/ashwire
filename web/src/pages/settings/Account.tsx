import { useState } from 'react';
import { PasswordInput } from '../../components/PasswordInput';
import { useConfirm } from '../../components/ConfirmContext';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import { PASSWORD_HINT, passwordRules } from '../../lib/password';
import { qrMatrix, qrPath } from '../../lib/qr';
import type { AuthMe } from '../../lib/types';

/** Own password and two-step sign-in, for every role. */
export function Account({ me, onChanged }: { me: AuthMe; onChanged: () => void }) {
  const act = useDeviceActions(), confirm = useConfirm(), name = me.username ?? '', left = me.recovery_left ?? 0;
  const [now, setNow] = useState(''), [next, setNext] = useState(''), [again, setAgain] = useState('');
  const [pass, setPass] = useState(''), [code, setCode] = useState(''), [offer, setOffer] = useState<{ secret: string; uri: string } | null>(null), [codes, setCodes] = useState<string[]>([]), [off, setOff] = useState(false);
  const qr = offer && qrMatrix(offer.uri), weak = next ? passwordRules(name, next).find((r) => !r.ok) : undefined;

  return (
    <div className="set">
      <form
        className="panel set-panel set-form"
        aria-label="My password"
        onSubmit={async (e) => {
          e.preventDefault();
          if (await act.run(() => api.post('/api/auth/password', { password: now, new_password: next }), 'Password changed. Your other sessions were signed out')) {
            setNow('');
            setNext('');
            setAgain('');
          }
        }}
      >
        <h3>Password of {name}</h3>
        <p className="secondary">{me.role === 'admin' ? 'Administrator: may change everything.' : 'Analyst: reads everything and works on alerts, but changes no settings.'}</p>
        <input type="text" autoComplete="username" value={name} readOnly hidden />
        <PasswordInput id="pw-now" label="Current password" autoComplete="current-password" value={now} onChange={(e) => setNow(e.target.value)} required />
        <PasswordInput id="pw-new" label="New password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} hint={weak ? `Still needed: ${weak.text[0].toLowerCase()}${weak.text.slice(1)}` : PASSWORD_HINT} required />
        <PasswordInput id="pw-again" label="New password again" autoComplete="new-password" value={again} onChange={(e) => setAgain(e.target.value)} hint={again && again !== next ? 'The two are not the same yet' : undefined} required />
        <button type="submit" className="btn btn-white" disabled={!now || !next || Boolean(weak) || next !== again}>
          Change password
        </button>
      </form>

      <section className="panel set-panel" aria-label="Two-step sign-in">
        <h3>Two-step sign-in is {me.two_step ? 'on' : 'off'}</h3>
        {codes.length > 0 && (
          <div className="set-codes" role="status">
            <p>
              <b>Write these recovery codes down now. They are shown only once.</b> Each one signs you in a single time when you do not have your phone.
            </p>
            <ul>
              {codes.map((c) => (
                <li key={c}>{c}</li>
              ))}
            </ul>
            <div className="tools-row">
              <button type="button" className="btn" onClick={() => void act.run(() => navigator.clipboard.writeText(codes.join('\n')), 'Recovery codes copied')}>
                Copy them
              </button>
              <button type="button" className="btn" onClick={() => setCodes([])}>
                I have them
              </button>
            </div>
          </div>
        )}
        {me.two_step ? (
          <>
            <p className="secondary">
              Signing in needs your password and a code from your phone. {left} recovery code{left === 1 ? ' is' : 's are'} left. For new ones, switch it off and on again.
            </p>
            {off ? (
              <form
                className="set-form"
                onSubmit={async (e) => {
                  e.preventDefault();
                  if (!(await confirm({ title: 'Switch two-step sign-in off?', effects: ['The password alone opens this console from now on.', 'Your recovery codes stop working.'], confirmLabel: 'Switch off', danger: true }))) return;
                  if (await act.run(() => api.post('/api/auth/totp/disable', { password: pass }), 'Two-step sign-in is off')) {
                    setPass('');
                    setCodes([]);
                    setOff(false);
                    onChanged();
                  }
                }}
              >
                <PasswordInput id="two-step-pass" label="Your password" autoComplete="current-password" value={pass} onChange={(e) => setPass(e.target.value)} autoFocus required />
                <div className="tools-row">
                  <button type="submit" className="btn btn-ember">
                    Switch off
                  </button>
                  <button type="button" className="btn" onClick={() => setOff(false)}>
                    Cancel
                  </button>
                </div>
              </form>
            ) : (
              <button type="button" className="btn" onClick={() => setOff(true)}>
                Switch it off
              </button>
            )}
          </>
        ) : offer ? (
          <form
            className="set-form"
            onSubmit={async (e) => {
              e.preventDefault();
              await act.run(async () => {
                const r = await api.post<{ recovery_codes: string[] }>('/api/auth/totp/enable', { password: pass, secret: offer.secret, code: code.replace(/\s/g, '') });
                setCodes(r.recovery_codes);
                setOffer(null);
                setCode('');
                setPass('');
                onChanged();
              }, 'Two-step sign-in is on');
            }}
          >
            <div className="set-qr">
              {qr && (
                <svg className="account-qr" viewBox="-4 -4 49 49" role="img" aria-label="QR code for the authenticator app" shapeRendering="crispEdges">
                  <rect x="-4" y="-4" width="49" height="49" fill="#fff" />
                  <path d={qrPath(qr)} fill="#000" />
                </svg>
              )}
              <p className="secondary">
                Scan this with an authenticator app such as Aegis, 2FAS or Google Authenticator. Or type this key into it: <code>{offer.secret.match(/.{4}/g)?.join(' ')}</code>
              </p>
            </div>
            <label className="policy-field">
              Code the app shows
              <input id="two-step-code" className="input" inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} required />
            </label>
            <PasswordInput id="two-step-pass" label="Your password" autoComplete="current-password" value={pass} onChange={(e) => setPass(e.target.value)} required />
            <div className="tools-row">
              <button type="submit" className="btn btn-white">
                Switch on
              </button>
              <button type="button" className="btn" onClick={() => setOffer(null)}>
                Cancel
              </button>
            </div>
          </form>
        ) : (
          <>
            <p className="secondary">With it, a stolen password alone does not open this console. You need an authenticator app on your phone. It works without internet.</p>
            <button type="button" className="btn btn-white" onClick={() => void act.run(async () => setOffer(await api.post<{ secret: string; uri: string }>('/api/auth/totp/new')), 'Scan the code with your phone')}>
              Set it up
            </button>
          </>
        )}
      </section>
    </div>
  );
}
