import React, { Suspense, lazy, useEffect, useState } from 'react';
import { Activity, Download, Globe, Lock, Move3d, Radio, Shield, ShieldCheck } from 'lucide-react';
import { api, ApiError, setCsrfToken } from '../lib/api';
import type { AuthMe, SetupStatus } from '../lib/types';
import { BrandMark } from './BrandMark';
import { PASSWORD_HINT } from './AccountPanel';

const AuthCoreScene = lazy(() =>
  import('./AuthCoreScene').then((m) => ({ default: m.AuthCoreScene })),
);

interface AuthGateProps {
  me: AuthMe;
  onAuthenticated: () => void;
}

function AuthShowcase() {
  return (
    <section className="auth-showcase" aria-label="About Ashwire">
      <div className="auth-showcase-top">
        <div className="auth-brand">
          <BrandMark size={36} />
          <div>
            <div className="auth-wordmark">Ashwire</div>
            <p className="auth-subtitle">Local network defense console</p>
          </div>
        </div>
        <span className="auth-version-tag">
          <span className="dot dot-signal" aria-hidden="true" />
          v2.0 · C11 engine
        </span>
      </div>

      <div className="auth-3d-wrap">
        <Suspense fallback={null}>
          <AuthCoreScene />
        </Suspense>
        <span className="auth-3d-hint">
          <Move3d size={14} strokeWidth={1.5} aria-hidden="true" />
          Drag to orbit · Scroll to zoom
        </span>
      </div>

      <div className="auth-hero-copy">
        <h1 className="auth-hero-title">Local network defense and packet forensics</h1>
        <p className="auth-hero-desc">
          Passive host discovery, live intrusion alerts, 3D traffic topology, and automated LAN containment on one local
          Linux host.
        </p>

        <div className="auth-feature-grid">
          <div className="auth-feature-item">
            <div className="auth-feature-head">
              <Activity size={16} strokeWidth={1.5} className="auth-feature-icon" aria-hidden="true" />
              <span>Warden IDS</span>
            </div>
            <div className="auth-feature-sub">Signature and anomaly alerts in real time</div>
          </div>
          <div className="auth-feature-item">
            <div className="auth-feature-head">
              <Globe size={16} strokeWidth={1.5} className="auth-feature-icon" aria-hidden="true" />
              <span>Atlas and Siphon</span>
            </div>
            <div className="auth-feature-sub">3D flow map and live packet capture</div>
          </div>
          <div className="auth-feature-item">
            <div className="auth-feature-head">
              <Shield size={16} strokeWidth={1.5} className="auth-feature-icon" aria-hidden="true" />
              <span>Aegis SOAR</span>
            </div>
            <div className="auth-feature-sub">Automated host isolation and traffic policy</div>
          </div>
        </div>
      </div>
    </section>
  );
}

function validateCredentials(user: string, pw: string): string | null {
  const u = user.trim();
  if (u.length < 3 || u.length > 48 || !/^[a-zA-Z0-9_.-]+$/.test(u)) {
    return 'Username must be 3-48 alphanumeric, _, -, or . characters';
  }
  if (pw.length < 15) return PASSWORD_HINT;
  if (pw.length > 128) return 'Use at most 128 characters';
  const distinct = new Set(pw.toLowerCase()).size;
  if (distinct < 6) return 'This password repeats the same few characters';
  const low = pw.toLowerCase();
  if (
    low.includes(u.toLowerCase()) ||
    low.includes('ashwire') ||
    low.includes('1234567') ||
    low.includes('qwerty') ||
    low.includes('password')
  ) {
    return 'Leave out the user name, the product name and well-known passwords';
  }
  return null;
}

export function AuthGate({ me, onAuthenticated }: AuthGateProps) {
  const [setupInfo, setSetupInfo] = useState<SetupStatus | null>(null);
  const [step, setStep] = useState<1 | 2 | 3>(1);

  const [setupCode, setSetupCode] = useState(
    () => new URLSearchParams(window.location.hash.slice(1)).get('setup') ?? '',
  );
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [captureIface, setCaptureIface] = useState('');
  const [captureMode, setCaptureMode] = useState<'passive' | 'mirror'>('passive');

  const [askCode, setAskCode] = useState(false);
  const [code, setCode] = useState('');

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (me.setup_required) {
      api
        .get<SetupStatus>('/api/setup/status')
        .then((st) => {
          setSetupInfo(st);
          setCaptureIface(
            st.capture_iface || st.interfaces.find((i) => i.is_default)?.name || st.interfaces[0]?.name || '',
          );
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
        ...(askCode ? { code } : {}),
      });
      if (res.csrf_token) setCsrfToken(res.csrf_token);
      onAuthenticated();
    } catch (err) {
      if (err instanceof ApiError && err.codeRequired) {
        setCode('');
        if (askCode) setError(err.message);
        setAskCode(true);
      } else if (err instanceof ApiError) {
        if (err.status === 401) setAskCode(false);
        setError(err.retryAfter ? `${err.message}. Try again in ${err.retryAfter}s` : err.message);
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
    const credErr = validateCredentials(username.trim() || 'admin', password);
    if (credErr) {
      setStep(1);
      return setError(credErr);
    }
    if (password !== confirmPassword) {
      setStep(1);
      return setError('Passwords do not match');
    }
    setBusy(true);
    try {
      const res = await api.post<{ ok: boolean; csrf_token?: string }>('/api/setup/init', {
        setup_code: setupCode,
        username: username.trim() || 'admin',
        password,
        capture_iface: captureIface,
        capture_mode: captureMode,
      });
      if (res.csrf_token) setCsrfToken(res.csrf_token);
      window.history.replaceState(null, '', window.location.pathname);
      onAuthenticated();
    } catch (err) {
      if (err instanceof ApiError && (err.status === 400 || err.status === 403)) setStep(1);
      setError(err instanceof Error ? err.message : 'Setup failed');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-split-stage">
      <AuthShowcase />

      <div className="auth-form-pane">
        {me.setup_required ? (
          <div className="auth-card auth-card-wide">
            <div className="auth-head">
              <div>
                <h2 className="auth-card-heading">Initial setup</h2>
                <p className="auth-subtitle">Configure local console · Step {step} of 3</p>
              </div>
              <span className="auth-card-meta">Step {step} / 3</span>
            </div>

            <div className="auth-step-bar" aria-hidden="true">
              {[1, 2, 3].map((idx) => (
                <span
                  key={idx}
                  className="auth-step-pill"
                  data-state={idx < step ? 'done' : idx === step ? 'active' : 'pending'}
                />
              ))}
            </div>

            {error && (
              <div className="callout callout-danger" role="alert">
                {error}
              </div>
            )}

            {step === 1 && (
              <div className="auth-stack">
                <div className="field">
                  <label className="field-label" htmlFor="setup-code">
                    Setup code
                  </label>
                  <input
                    id="setup-code"
                    className="input mono"
                    value={setupCode}
                    onChange={(e) => setSetupCode(e.target.value)}
                    placeholder="XXXXX-XXXXX"
                    autoComplete="off"
                    spellCheck={false}
                    required
                  />
                  <span className="muted">Printed in the terminal or service log where Ashwire was started.</span>
                </div>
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
                    Password
                  </label>
                  <input
                    id="setup-pass"
                    type="password"
                    className="input"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    autoComplete="new-password"
                    required
                  />
                  <span className="muted">{PASSWORD_HINT}</span>
                </div>
                <div className="field">
                  <label className="field-label" htmlFor="setup-pass-confirm">
                    Confirm password
                  </label>
                  <input
                    id="setup-pass-confirm"
                    type="password"
                    className="input"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    autoComplete="new-password"
                    required
                  />
                </div>
                <button
                  type="button"
                  className="btn btn-white btn-lg auth-submit-full"
                  onClick={() => {
                    setError('');
                    if (!setupCode.trim()) return setError('Enter the setup code first');
                    const credErr = validateCredentials(username.trim() || 'admin', password);
                    if (credErr) return setError(credErr);
                    if (password !== confirmPassword) return setError('Passwords do not match');
                    setStep(2);
                  }}
                >
                  Continue
                </button>
              </div>
            )}

            {step === 2 && (
              <div className="auth-stack">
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
                        {i.name} — {i.ip || 'no IP'} ({i.kind})
                      </option>
                    ))}
                    {(!setupInfo || setupInfo.interfaces.length === 0) && <option value="">Auto-detect</option>}
                  </select>
                </div>
                <div className="grid-2">
                  <button
                    type="button"
                    className="auth-mode-card"
                    data-active={captureMode === 'passive'}
                    aria-pressed={captureMode === 'passive'}
                    onClick={() => setCaptureMode('passive')}
                  >
                    <div className="auth-mode-title">
                      <ShieldCheck size={16} strokeWidth={1.5} className="auth-feature-icon" aria-hidden="true" />
                      Passive first
                    </div>
                    <span className="auth-mode-desc">Zero ARP disruption; pair with agents or NetFlow</span>
                  </button>
                  <button
                    type="button"
                    className="auth-mode-card"
                    data-active={captureMode === 'mirror'}
                    aria-pressed={captureMode === 'mirror'}
                    onClick={() => setCaptureMode('mirror')}
                  >
                    <div className="auth-mode-title">
                      <Radio size={16} strokeWidth={1.5} className="auth-feature-icon" aria-hidden="true" />
                      SPAN / Mirror
                    </div>
                    <span className="auth-mode-desc">Connected to switch mirror port or TAP</span>
                  </button>
                </div>
                <div className="auth-actions-between">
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
              <form onSubmit={handleCompleteSetup} className="auth-stack">
                <div className="callout">
                  <Download size={16} strokeWidth={1.5} aria-hidden="true" />
                  <span>
                    Download the local{' '}
                    <a href="/api/system/ca.crt" className="auth-link">
                      Ashwire Root CA
                    </a>{' '}
                    to trust local HTTPS on LAN devices.
                  </span>
                </div>
                <div className="auth-actions-between">
                  <button type="button" className="btn" onClick={() => setStep(2)}>
                    Back
                  </button>
                  <button type="submit" className="btn btn-white btn-lg" disabled={busy}>
                    {busy ? 'Creating admin...' : 'Finish setup'}
                  </button>
                </div>
              </form>
            )}
          </div>
        ) : (
          <form className="auth-card" onSubmit={handleLogin}>
            <div className="auth-head">
              <div>
                <h2 className="auth-card-heading">Sign in</h2>
                <p className="auth-subtitle">Local defense console</p>
              </div>
              {me.demo_mode ? (
                <span className="auth-card-meta">Demo mode</span>
              ) : (
                <span className="auth-card-meta">
                  <Lock size={14} strokeWidth={1.5} aria-hidden="true" /> TLS 1.3
                </span>
              )}
            </div>

            {me.demo_mode && (
              <div className="callout callout-amber">
                <Lock size={16} strokeWidth={1.5} aria-hidden="true" />
                <span>
                  Demo dataset active. Sign in with <code className="mono">admin</code> /{' '}
                  <code className="mono">ashwire-demo</code>.
                </span>
              </div>
            )}

            {error && (
              <div className="callout callout-danger" role="alert">
                {error}
              </div>
            )}

            {askCode && (
              <div className="field">
                <label className="field-label" htmlFor="login-code">
                  Code from your authenticator app
                </label>
                <input
                  id="login-code"
                  className="input mono"
                  value={code}
                  onChange={(e) => setCode(e.target.value)}
                  autoComplete="one-time-code"
                  autoFocus
                  required
                />
                <span className="muted">Without your phone, type one of your recovery codes.</span>
              </div>
            )}

            <div className="field" hidden={askCode}>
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

            <div className="field" hidden={askCode}>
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
                placeholder={me.demo_mode ? 'ashwire-demo' : 'Password'}
                required
              />
            </div>

            <button type="submit" className="btn btn-white btn-lg auth-submit-full" disabled={busy}>
              {busy ? 'Signing in...' : 'Sign in'}
            </button>

            {askCode && (
              <button
                type="button"
                className="btn auth-submit-full"
                onClick={() => {
                  setAskCode(false);
                  setPassword('');
                  setError('');
                }}
              >
                Back
              </button>
            )}

            <div className="auth-footer-bar">
              <span>Encrypted local session</span>
              <a href="/api/system/ca.crt" className="auth-link">
                Download Root CA
              </a>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}
