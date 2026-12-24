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
    if (password.length < 8) {
      setError('Admin password must be at least 8 characters.');
      return;
    }
    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }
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
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              <BrandMark size={26} />
              <div>
                <h1 style={{ fontSize: 18 }}>Ashwire initial setup</h1>
                <p className="muted" style={{ fontSize: 12.5 }}>
                  Step {step} of 3 — Local network defense console
                </p>
              </div>
            </div>
            <span className="badge mono">v2.0</span>
          </div>

          <div className="seg-bar" aria-hidden="true">
            <div className="seg-bar-item" style={{ width: '33.3%', background: step >= 1 ? 'var(--ink-primary)' : 'var(--bg-surface-3)' }} />
            <div className="seg-bar-item" style={{ width: '33.3%', background: step >= 2 ? 'var(--ink-primary)' : 'var(--bg-surface-3)' }} />
            <div className="seg-bar-item" style={{ width: '33.3%', background: step >= 3 ? 'var(--ink-primary)' : 'var(--bg-surface-3)' }} />
          </div>

          {error && <div className="callout callout-danger">{error}</div>}

          {step === 1 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              <p className="secondary" style={{ fontSize: 13 }}>
                Create the primary administrator account. All network controls and active response actions are protected by this account.
              </p>
              <div className="field">
                <label className="field-label" htmlFor="setup-user">
                  Admin username
                </label>
                <input
                  id="setup-user"
                  className="input"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  autoComplete="username"
                  required
                />
              </div>
              <div className="field">
                <label className="field-label" htmlFor="setup-pass">
                  Password (minimum 8 characters)
                </label>
                <input
                  id="setup-pass"
                  type="password"
                  className="input"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete="new-password"
                  placeholder="Enter a strong local password"
                  required
                />
              </div>
              <div className="field">
                <label className="field-label" htmlFor="setup-pass2">
                  Confirm password
                </label>
                <input
                  id="setup-pass2"
                  type="password"
                  className="input"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  autoComplete="new-password"
                  placeholder="Re-enter password"
                  required
                />
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 4 }}>
                <button
                  type="button"
                  className="btn btn-primary btn-lg"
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
            </div>
          )}

          {step === 2 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              <p className="secondary" style={{ fontSize: 13 }}>
                Select the Linux network interface Ashwire monitors. Passive-first mode keeps your LAN untouched until you opt in to active tools.
              </p>
              <div className="field">
                <label className="field-label" htmlFor="setup-iface">
                  Network interface
                </label>
                <select
                  id="setup-iface"
                  className="select mono"
                  value={captureIface}
                  onChange={(e) => setCaptureIface(e.target.value)}
                >
                  {(setupInfo?.interfaces || []).map((i) => (
                    <option key={i.name} value={i.name}>
                      {i.name} — {i.ip || 'no IP'} ({i.kind}) {i.is_default ? '[default]' : ''}
                    </option>
                  ))}
                  {(!setupInfo || setupInfo.interfaces.length === 0) && (
                    <option value="">Auto-detect default interface</option>
                  )}
                </select>
              </div>
              <div className="field">
                <span className="field-label">Capture posture</span>
                <div className="grid-2" style={{ gap: 10 }}>
                  <button
                    type="button"
                    className="card"
                    style={{
                      textAlign: 'left',
                      padding: 12,
                      borderColor: captureMode === 'passive' ? 'var(--border-focus)' : 'var(--border-hairline)',
                      backgroundColor: captureMode === 'passive' ? 'var(--bg-surface-2)' : 'var(--bg-surface)',
                    }}
                    onClick={() => setCaptureMode('passive')}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <ShieldCheck size={16} strokeWidth={1.5} color="var(--signal)" />
                      <span style={{ fontWeight: 500, fontSize: 13 }}>Passive first (recommended)</span>
                    </div>
                    <p className="muted" style={{ fontSize: 12 }}>
                      Zero ARP disruption. Combine with Agents or Router Flows for full visibility.
                    </p>
                  </button>
                  <button
                    type="button"
                    className="card"
                    style={{
                      textAlign: 'left',
                      padding: 12,
                      borderColor: captureMode === 'mirror' ? 'var(--border-focus)' : 'var(--border-hairline)',
                      backgroundColor: captureMode === 'mirror' ? 'var(--bg-surface-2)' : 'var(--bg-surface)',
                    }}
                    onClick={() => setCaptureMode('mirror')}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <Radio size={16} strokeWidth={1.5} color="var(--steel)" />
                      <span style={{ fontWeight: 500, fontSize: 13 }}>SPAN / Mirror port</span>
                    </div>
                    <p className="muted" style={{ fontSize: 12 }}>
                      Connected to a managed switch mirror port or network TAP for full LAN DPI.
                    </p>
                  </button>
                </div>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 4 }}>
                <button type="button" className="btn" onClick={() => setStep(1)}>
                  Back
                </button>
                <button type="button" className="btn btn-primary btn-lg" onClick={() => setStep(3)}>
                  Continue
                </button>
              </div>
            </div>
          )}

          {step === 3 && (
            <form onSubmit={handleCompleteSetup} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              <p className="secondary" style={{ fontSize: 13 }}>
                Ready to unlock the console. After signing in, open the <strong>Sensors</strong> page to deploy 1-click Windows/Linux agents or copy NetFlow configs for your router.
              </p>
              <div className="card" style={{ padding: 12, backgroundColor: 'var(--bg-surface-2)', gap: 8 }}>
                <div className="kv-row">
                  <span className="kv-label">Admin account</span>
                  <span className="kv-val mono">{username}</span>
                </div>
                <div className="kv-row">
                  <span className="kv-label">Interface</span>
                  <span className="kv-val mono">{captureIface || 'auto'}</span>
                </div>
                <div className="kv-row">
                  <span className="kv-label">Posture</span>
                  <span className="kv-val">{captureMode === 'mirror' ? 'SPAN / Mirror port' : 'Passive first'}</span>
                </div>
              </div>
              <div className="callout">
                <Download size={15} strokeWidth={1.5} style={{ flexShrink: 0, marginTop: 2 }} />
                <span>
                  To remove browser certificate warnings on LAN devices, install the local{' '}
                  <a href="/api/system/ca.crt" style={{ textDecoration: 'underline' }}>
                    Ashwire Root CA certificate
                  </a>
                  .
                </span>
              </div>
              <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 4 }}>
                <button type="button" className="btn" onClick={() => setStep(2)}>
                  Back
                </button>
                <button type="submit" className="btn btn-primary btn-lg" disabled={busy}>
                  {busy ? 'Finishing setup...' : 'Create admin & open console'}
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
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <BrandMark size={26} />
            <div>
              <h1 style={{ fontSize: 18 }}>Ashwire</h1>
              <p className="muted" style={{ fontSize: 12.5 }}>
                Local network defense console
              </p>
            </div>
          </div>
          {me.demo_mode && <span className="badge badge-amber">Demo mode</span>}
        </div>

        {me.demo_mode && (
          <div className="callout">
            <Lock size={15} strokeWidth={1.5} style={{ flexShrink: 0, marginTop: 2 }} />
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
            placeholder={me.demo_mode ? 'ashwire-demo' : 'Enter your password'}
            required
          />
        </div>

        <button type="submit" className="btn btn-primary btn-lg" disabled={busy} style={{ width: '100%' }}>
          {busy ? 'Signing in...' : 'Sign in'}
        </button>

        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: 12 }} className="muted">
          <span>TLS 1.3 encrypted local session</span>
          <a href="/api/system/ca.crt" style={{ color: 'var(--ink-secondary)', textDecoration: 'underline' }}>
            Download Root CA
          </a>
        </div>
      </form>
    </div>
  );
}
