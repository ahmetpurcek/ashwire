import { useState } from 'react';
import { api } from '../lib/api';
import { qrMatrix, qrPath } from '../lib/qr';
import type { AuthMe } from '../lib/types';
import { useToast } from './ToastContext';

export const PASSWORD_HINT = 'At least 15 characters. A few words in a row work well.';

/** The signed-in person's own password and two-step sign-in. */
export function AccountPanel({ me, onChanged }: { me: AuthMe; onChanged: () => void }) {
  const { push } = useToast();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [again, setAgain] = useState('');
  const [twoPass, setTwoPass] = useState('');
  const [offer, setOffer] = useState<{ secret: string; uri: string } | null>(null);
  const [code, setCode] = useState('');
  const [recovery, setRecovery] = useState<string[]>([]);

  const say = (err: unknown) => push(err instanceof Error ? err.message : 'That did not work', 'error');
  const qr = offer && qrMatrix(offer.uri);

  async function changePassword(e: React.FormEvent) {
    e.preventDefault();
    if (next !== again) return push('The two new passwords differ', 'error');
    try {
      await api.post('/api/auth/password', { password: current, new_password: next });
      setCurrent('');
      setNext('');
      setAgain('');
      push('Password changed. Your other sessions were signed out');
    } catch (err) {
      say(err);
    }
  }

  async function switchOn(e: React.FormEvent) {
    e.preventDefault();
    try {
      const r = await api.post<{ recovery_codes: string[] }>('/api/auth/totp/enable', {
        password: twoPass,
        secret: offer?.secret,
        code: code.replace(/\s/g, ''),
      });
      setRecovery(r.recovery_codes);
      setOffer(null);
      setCode('');
      setTwoPass('');
      onChanged();
    } catch (err) {
      say(err);
    }
  }

  async function switchOff(e: React.FormEvent) {
    e.preventDefault();
    try {
      await api.post('/api/auth/totp/disable', { password: twoPass });
      setTwoPass('');
      setRecovery([]);
      push('Two-step sign-in is off');
      onChanged();
    } catch (err) {
      say(err);
    }
  }

  const passwordField = (
    <div className="field">
      <label className="field-label" htmlFor="two-step-pass">Your password</label>
      <input id="two-step-pass" type="password" className="input" autoComplete="current-password" value={twoPass} onChange={(e) => setTwoPass(e.target.value)} required />
    </div>
  );

  return (
    <div className="grid-2">
      <form className="panel" onSubmit={changePassword}>
        <span className="panel-title">My password</span>
        <input type="text" autoComplete="username" value={me.username ?? ''} readOnly hidden />
        <div className="field">
          <label className="field-label" htmlFor="pw-now">Current password</label>
          <input id="pw-now" type="password" className="input" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} required />
        </div>
        <div className="field">
          <label className="field-label" htmlFor="pw-new">New password</label>
          <input id="pw-new" type="password" className="input" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} required />
          <span className="muted settings-desc">{PASSWORD_HINT}</span>
        </div>
        <div className="field">
          <label className="field-label" htmlFor="pw-again">New password again</label>
          <input id="pw-again" type="password" className="input" autoComplete="new-password" value={again} onChange={(e) => setAgain(e.target.value)} required />
        </div>
        <button type="submit" className="btn btn-white settings-submit-btn">Change password</button>
      </form>

      <div className="panel">
        <div className="settings-title-row">
          <span className="panel-title">Two-step sign-in</span>
          <span className={`pill ${me.two_step ? 'pill-signal' : 'pill-steel'}`}>{me.two_step ? 'On' : 'Off'}</span>
        </div>

        {recovery.length > 0 && (
          <div className="callout callout-amber account-recovery" role="status">
            <span>
              Write these recovery codes down now, they are shown only once. Each one signs you in a single time when you do
              not have your phone.
            </span>
            <ul className="mono account-recovery-list">
              {recovery.map((c) => (
                <li key={c}>{c}</li>
              ))}
            </ul>
            <button
              type="button"
              className="btn btn-sm settings-submit-btn"
              onClick={() =>
                navigator.clipboard.writeText(recovery.join('\n')).then(
                  () => push('Recovery codes copied'),
                  () => push('Copying is not allowed here, please write them down', 'error'),
                )
              }
            >
              Copy codes
            </button>
          </div>
        )}

        {me.two_step ? (
          <form className="settings-stack" onSubmit={switchOff}>
            <span className="muted settings-desc">
              Signing in needs your password and a code from your phone. {me.recovery_left ?? 0} unused recovery codes left.
              For new codes, switch it off and on again.
            </span>
            {passwordField}
            <button type="submit" className="btn settings-submit-btn">Switch off</button>
          </form>
        ) : offer ? (
          <form className="settings-stack" onSubmit={switchOn}>
            <span className="muted settings-desc">
              Scan this with an authenticator app such as Aegis, 2FAS or Google Authenticator, then type the code it shows.
            </span>
            {qr && (
              <svg className="account-qr" viewBox="-4 -4 49 49" role="img" aria-label="QR code for the authenticator app" shapeRendering="crispEdges">
                <rect x="-4" y="-4" width="49" height="49" fill="#fff" />
                <path d={qrPath(qr)} fill="#000" />
              </svg>
            )}
            <span className="muted settings-desc">
              Or type this key: <code className="mono secondary">{offer.secret.match(/.{4}/g)?.join(' ')}</code>
            </span>
            {passwordField}
            <div className="field">
              <label className="field-label" htmlFor="two-step-code">Code from the app</label>
              <input id="two-step-code" className="input mono" inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} required />
            </div>
            <div className="settings-btn-row">
              <button type="submit" className="btn btn-white">Switch on</button>
              <button type="button" className="btn" onClick={() => setOffer(null)}>Cancel</button>
            </div>
          </form>
        ) : (
          <>
            <span className="muted settings-desc">
              With it, a stolen password alone does not open this console. You need an authenticator app on your phone; it
              works without internet.
            </span>
            <button
              type="button"
              className="btn btn-white settings-submit-btn"
              onClick={() => api.post<{ secret: string; uri: string }>('/api/auth/totp/new').then(setOffer).catch(say)}
            >
              Set up
            </button>
          </>
        )}
      </div>
    </div>
  );
}
