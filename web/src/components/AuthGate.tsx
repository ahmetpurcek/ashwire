import React, { useEffect, useState } from 'react';
import { Download, Lock, Radio, ShieldCheck } from 'lucide-react';
import { api, ApiError, setCsrfToken } from '../lib/api';
import type { AuthMe, SetupStatus } from '../lib/types';
import { BrandMark } from './BrandMark';

interface AuthGateProps {
  me: AuthMe;
  onAuthenticated: () => void;
}

export function AuthGate({ me, onAuthenticated }: AuthGateProps) {
  const [setupInfo, setSetupInfo] = useState<SetupStatus | null>(null);
  const [step, setStep] = useState<1 | 2 | 3>(1);

  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [captureIface, setCaptureIface] = useState('');
  const [captureMode, setCaptureMode] = useState<'passive' | 'mirror'>('passive');

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (me.setup_required) {
      api
        .get<SetupStatus>('/api/setup/status')
        .then((st) => {
          setSetupInfo(st);
          setCaptureIface(st.capture_iface || st.interfaces.find((i) => i.is_default)?.name || st.interfaces[0]?.name || '');
        })
        .catch(() => {});
    }
  }, [me.setup_required]);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const res = await api.post<{ ok: boolean; csrf_token: string }>('/api/auth/login', {
        username: username.trim(),
        password,
      });
      if (res.csrf_token) setCsrfToken(res.csrf_token);
      onAuthenticated();
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.retryAfter ? `${err.message}. Try again in ${err.retryAfter}s.` : err.message);
      } else {
        setError('Unable to sign in');
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleCompleteSetup(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    if (password.length < 8) return setError('Admin password must be at least 8 characters.');
    if (password !== confirmPassword) return setError('Passwords do not match.');
    setBusy(true);
    try {
      const res = await api.post<{ ok: boolean; csrf_token?: string }>('/api/setup/init', {
        username: username.trim() || 'admin',
        password,
        capture_iface: captureIface,
        capture_mode: captureMode,
      });
      if (res.csrf_token) setCsrfToken(res.csrf_token);
      onAuthenticated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Setup failed');
    } finally {
      setBusy(false);
    }
  }

  if (me.setup_required) {
    return (
      <div className="auth-screen">
        <div className="auth-card" style={{ width: 'min(520px, 100%)' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
              <BrandMark size={38} />
              <div>
                <div className="hud-wordmark" style={{ fontSize: 18 }}>
                  ASHWIRE
                </div>
                <p className="muted" style={{ fontSize: 12 }}>
                  Initial setup · Step {step} of 3
                </p>
              </div>
            </div>
            <span className="pill pill-amber mono">v2.0</span>
          </div>

          {error && <div className="callout callout-danger">{error}</div>}

          {step === 1 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div className="field">
                <label className="field-label">Admin username</label>
                <input className="input" value={username} onChange={(e) => setUsername(e.target.value)} required />
              </div>
              <div className="field">
                <label className="field-label">Password (min 8 chars)</label>
                <input type="password" className="input" value={password} onChange={(e) => setPassword(e.target.value)} required />
              </div>
              <div className="field">
                <label className="field-label">Confirm password</label>
                <input type="password" className="input" value={confirmPassword} onChange={(e) => setConfirmPassword(e.target.value)} required />
              </div>
              <button
                type="button"
                className="btn btn-white btn-lg"
                onClick={() => {
                  setError('');
                  if (password.length < 8) return setError('Password must be at least 8 characters.');
                  if (password !== confirmPassword) return setError('Passwords do not match.');
                  setStep(2);
                }}
              >
                Continue
              </button>
            </div>
          )}

          {step === 2 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div className="field">
                <label className="field-label">Network interface</label>
                <select className="select mono" value={captureIface} onChange={(e) => setCaptureIface(e.target.value)}>
                  {(setupInfo?.interfaces || []).map((i) => (
                    <option key={i.name} value={i.name}>
                      {i.name} — {i.ip || 'no IP'} ({i.kind})
                    </option>
                  ))}
                  {(!setupInfo || setupInfo.interfaces.length === 0) && <option value="">Auto-detect</option>}
                </select>
              </div>
              <div className="grid-2">
                <button
                  type="button"
                  className="panel"
                  style={{
                    textAlign: 'left',
                    borderColor: captureMode === 'passive' ? 'var(--amber-border)' : 'var(--border-hairline)',
                  }}
                  onClick={() => setCaptureMode('passive')}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontWeight: 600, fontSize: 12.5 }}>
                    <ShieldCheck size={14} color="var(--signal)" /> Passive First
                  </div>
                  <span className="muted" style={{ fontSize: 11.5 }}>
                    Zero ARP disruption; pair with Agents or NetFlow.
                  </span>
                </button>
                <button
                  type="button"
                  className="panel"
                  style={{
                    textAlign: 'left',
                    borderColor: captureMode === 'mirror' ? 'var(--amber-border)' : 'var(--border-hairline)',
                  }}
                  onClick={() => setCaptureMode('mirror')}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontWeight: 600, fontSize: 12.5 }}>
                    <Radio size={14} color="var(--amber)" /> SPAN / Mirror
                  </div>
                  <span className="muted" style={{ fontSize: 11.5 }}>
                    Connected to switch mirror port / TAP.
                  </span>
                </button>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                <button type="button" className="btn" onClick={() => setStep(1)}>
                  Back
                </button>
                <button type="button" className="btn btn-white" onClick={() => setStep(3)}>
                  Continue
                </button>
              </div>
            </div>
          )}

          {step === 3 && (
            <form onSubmit={handleCompleteSetup} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div className="callout">
                <Download size={14} />
                <span>
                  Download the local{' '}
                  <a href="/api/system/ca.crt" style={{ color: 'var(--amber)', textDecoration: 'underline' }}>
                    Ashwire Root CA
                  </a>{' '}
                  to remove browser TLS warnings on LAN devices.
                </span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                <button type="button" className="btn" onClick={() => setStep(2)}>
                  Back
                </button>
                <button type="submit" className="btn btn-white btn-lg" disabled={busy}>
                  {busy ? 'Creating admin...' : 'Finish & Open Console'}
                </button>
              </div>
            </form>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="auth-screen">
      <form className="auth-card" onSubmit={handleLogin}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <BrandMark size={40} />
            <div>
              <div className="hud-wordmark" style={{ fontSize: 20 }}>
                ASHWIRE
              </div>
              <p className="muted mono" style={{ fontSize: 11, letterSpacing: '0.06em' }}>
                LINUX LAN SECURITY CONSOLE
              </p>
            </div>
          </div>
          {me.demo_mode && <span className="pill pill-amber">Demo mode</span>}
        </div>

        {me.demo_mode && (
          <div className="callout callout-amber">
            <Lock size={14} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>
              Demo dataset active. Sign in with <code className="mono">admin</code> / <code className="mono">ashwire-demo</code>.
            </span>
          </div>
        )}

        {error && <div className="callout callout-danger">{error}</div>}

        <div className="field">
          <label className="field-label" htmlFor="login-user">
            Username
          </label>
          <input
            id="login-user"
            className="input"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoComplete="username"
            autoFocus
            required
          />
        </div>

        <div className="field">
          <label className="field-label" htmlFor="login-pass">
            Password
          </label>
          <input
            id="login-pass"
            type="password"
            className="input"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
            placeholder={me.demo_mode ? 'ashwire-demo' : 'Enter password'}
            required
          />
        </div>

        <button type="submit" className="btn btn-white btn-lg" disabled={busy} style={{ width: '100%' }}>
          {busy ? 'Signing in...' : 'Sign in'}
        </button>

        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: 11.5 }} className="muted">
          <span>TLS 1.3 encrypted local session</span>
          <a href="/api/system/ca.crt" style={{ color: 'var(--amber)', textDecoration: 'underline' }}>
            Download Root CA
          </a>
        </div>
      </form>
    </div>
  );
}
