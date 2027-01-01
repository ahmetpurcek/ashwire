import { useEffect, useState } from 'react';
import { PasswordInput } from '../components/PasswordInput';
import { ApiError, api, setCsrfToken } from '../lib/api';
import type { Mood } from '../scene/emberShell';

/** Name and password, then the code of the phone when the account has two steps. */
export function SignIn({ demo, setMood, onType, onIn }: { demo: boolean; setMood: (m: Mood) => void; onType: () => void; onIn: () => void }) {
  const [name, setName] = useState(''), [pass, setPass] = useState(''), [code, setCode] = useState(''), [asked, setAsked] = useState(false);
  const [busy, setBusy] = useState(false), [error, setError] = useState(''), [wait, setWait] = useState(0), [lost, setLost] = useState(false);

  /* Too many wrong tries: the engine says for how long it does not listen. */
  useEffect(() => {
    if (wait <= 0) return;
    const t = window.setTimeout(() => {
      setWait(wait - 1);
      if (wait === 1) setError('');
    }, 1000);
    return () => window.clearTimeout(t);
  }, [wait]);

  async function send(username: string, password: string) {
    setError('');
    setBusy(true);
    setMood('busy');
    try {
      const r = await api.post<{ csrf_token: string }>('/api/auth/login', { username: username.trim(), password, ...(asked ? { code } : {}) });
      if (r.csrf_token) setCsrfToken(r.csrf_token);
      onIn();
    } catch (e) {
      setBusy(false);
      const first = e instanceof ApiError && e.codeRequired && !asked;
      setMood(first ? 'rest' : 'refused');
      if (e instanceof ApiError && e.codeRequired) {
        setCode('');
        setAsked(true);
        if (!first) setError(e.message);
      } else if (e instanceof ApiError) {
        if (e.status === 401) {
          setAsked(false);
          setPass('');
        }
        setWait(e.retryAfter ?? 0);
        setError(e.message);
      } else setError('Ashwire does not answer. Is it still running?');
    }
  }

  const until = `${Math.floor(wait / 60)}:${String(wait % 60).padStart(2, '0')}`;
  return (
    <form
      className="gate-form"
      onSubmit={(e) => {
        e.preventDefault();
        void send(name, pass);
      }}
    >
      <header>
        <h1>{asked ? 'One more step' : 'Sign in'}</h1>
        <p>{asked ? 'Your password was right. Now the code from your phone.' : `Ashwire at ${window.location.host}`}</p>
      </header>

      {demo && !asked && (
        <div className="gate-demo">
          <span>
            This is a demo network. User <b>admin</b>, password <b>ashwire-demo</b>.
          </span>
          <button type="button" className="btn btn-sm" disabled={busy} onClick={() => { setName('admin'); setPass('ashwire-demo'); void send('admin', 'ashwire-demo'); }}>
            Open the demo
          </button>
        </div>
      )}

      {error && (
        <p className="gate-error" role="alert">
          {error}
          {wait > 0 && <>. You can try again in <b>{until}</b></>}
        </p>
      )}

      {asked ? (
        <div className="field">
          <label className="field-label" htmlFor="login-code">
            Code from your authenticator app
          </label>
          <input id="login-code" className="input gate-code" value={code} onChange={(e) => { setCode(e.target.value); onType(); }} autoComplete="one-time-code" autoFocus required />
          <span className="field-hint">Without your phone, type one of your recovery codes.</span>
        </div>
      ) : (
        <>
          <div className="field">
            <label className="field-label" htmlFor="login-user">
              User name
            </label>
            <input id="login-user" className="input" value={name} onChange={(e) => { setName(e.target.value); onType(); }} autoComplete="username" autoCapitalize="none" spellCheck={false} autoFocus required />
          </div>
          <PasswordInput id="login-pass" label="Password" value={pass} onChange={(e) => { setPass(e.target.value); onType(); }} autoComplete="current-password" required />
        </>
      )}

      <button type="submit" className="btn btn-white btn-lg" disabled={busy || wait > 0}>
        {busy ? 'Signing in' : wait > 0 ? `Wait ${until}` : asked ? 'Confirm the code' : 'Sign in'}
      </button>
      {asked && (
        <button type="button" className="btn" disabled={busy} onClick={() => { setAsked(false); setPass(''); setError(''); }}>
          Sign in as somebody else
        </button>
      )}

      <footer>
        <button type="button" className="gate-link" aria-expanded={lost} onClick={() => setLost(!lost)}>
          Forgot the password?
        </button>
        <a className="gate-link" href="/api/system/ca.crt" title="Install it once on this computer, then the browser stops warning about this page">
          Download certificate
        </a>
      </footer>
      {lost && (
        <div className="gate-lost">
          <p>An administrator can set a new one in Settings, under Users. When nobody can sign in, run this on the computer with Ashwire. It asks for a new password for admin and switches its two-step sign-in off.</p>
          <code>sudo ashwire --reset-admin</code>
        </div>
      )}
    </form>
  );
}
