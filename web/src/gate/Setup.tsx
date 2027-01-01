import { Check, Circle, Download } from 'lucide-react';
import { useEffect, useState } from 'react';
import { PasswordInput } from '../components/PasswordInput';
import { ApiError, api, setCsrfToken } from '../lib/api';
import { passwordRules, userNameOk } from '../lib/password';
import type { SetupStatus } from '../lib/types';
import type { Mood } from '../scene/emberShell';

const STEPS = ['Administrator', 'Network', 'Certificate'];
const MODES = [
  ['passive', 'Listen quietly', 'Sees what reaches this computer and changes nothing on the network. Agents and routers can add the rest.'],
  ['mirror', 'Mirror port', 'For a cable from the mirror port of the switch. Ashwire then sees the traffic of all devices.'],
] as const;

/** First start: who may sign in, where to listen, and the certificate for the browser. */
export function Setup({ setMood, setWarmth, onType, onIn }: { setMood: (m: Mood) => void; setWarmth: (n: number) => void; onType: () => void; onIn: () => void }) {
  const [info, setInfo] = useState<SetupStatus | null>(null), [step, setStep] = useState(0);
  const [secret, setSecret] = useState(() => new URLSearchParams(window.location.hash.slice(1)).get('setup') ?? '');
  const [name, setName] = useState('admin'), [pass, setPass] = useState(''), [again, setAgain] = useState('');
  const [iface, setIface] = useState(''), [mode, setMode] = useState('passive');
  const [busy, setBusy] = useState(false), [error, setError] = useState('');

  useEffect(() => {
    const load = () => api.get<SetupStatus>('/api/setup/status').then((s) => {
      setInfo({ ...s, interfaces: [...s.interfaces].sort((a, b) => Number(a.kind === 'loopback') - Number(b.kind === 'loopback')) });
      setIface((was) => was || s.capture_iface || s.interfaces.find((i) => i.is_default)?.name || s.interfaces[0]?.name || '');
    }).catch(() => {});
    void load();
    const t = window.setInterval(load, 5000);
    return () => window.clearInterval(t);
  }, []);
  useEffect(() => setWarmth(0.22 + step * 0.3), [step, setWarmth]);

  const rules = [...passwordRules(name, pass), { text: 'Both passwords are the same', ok: pass.length > 0 && pass === again }];
  const ready = secret.trim() !== '' && userNameOk(name) && rules.every((r) => r.ok), last = step === STEPS.length - 1, seen = info?.visibility_sources;

  async function finish() {
    setBusy(true);
    setError('');
    setMood('busy');
    try {
      const r = await api.post<{ csrf_token?: string }>('/api/setup/init', { setup_code: secret.trim(), username: name.trim(), password: pass, capture_iface: iface, capture_mode: mode });
      if (r.csrf_token) setCsrfToken(r.csrf_token);
      window.history.replaceState(null, '', window.location.pathname);
      onIn();
    } catch (e) {
      setBusy(false);
      setMood('refused');
      if (e instanceof ApiError && (e.status === 400 || e.status === 403)) setStep(0);
      setError(e instanceof Error ? e.message : 'The setup did not finish');
    }
  }

  const typed = (set: (v: string) => void) => (e: React.ChangeEvent<HTMLInputElement>) => {
    set(e.target.value);
    onType();
  };

  return (
    <form
      className="gate-form gate-setup"
      onSubmit={(e) => {
        e.preventDefault();
        setError('');
        if (last) void finish();
        else setStep(step + 1);
      }}
    >
      <header>
        <h1>Set up Ashwire</h1>
        <ol className="gate-steps">
          {STEPS.map((s, i) => (
            <li key={s} aria-current={i === step ? 'step' : undefined} data-done={i < step || undefined}>
              <span>{i < step ? <Check size={13} aria-label="Done" /> : i + 1}</span>
              {s}
            </li>
          ))}
        </ol>
      </header>
      {error && (
        <p className="gate-error" role="alert">
          {error}
        </p>
      )}

      {step === 0 && (
        <>
          <div className="field">
            <label className="field-label" htmlFor="setup-code">
              Setup code
            </label>
            <input id="setup-code" className="input gate-code" value={secret} onChange={typed(setSecret)} placeholder="XXXXX-XXXXX" autoComplete="off" spellCheck={false} required />
            <span className="field-hint">It is printed in the terminal, or in the service log, where Ashwire was started.</span>
          </div>
          <div className="field">
            <label className="field-label" htmlFor="setup-user">
              Name of the administrator
            </label>
            <input id="setup-user" className="input" value={name} onChange={typed(setName)} autoComplete="username" autoCapitalize="none" spellCheck={false} required />
            {!userNameOk(name) && <span className="field-hint">3 to 48 letters, digits, dots, dashes or underscores.</span>}
          </div>
          <PasswordInput id="setup-pass" label="Password" value={pass} onChange={typed(setPass)} autoComplete="new-password" required />
          <PasswordInput id="setup-pass-confirm" label="Password again" value={again} onChange={typed(setAgain)} autoComplete="new-password" required />
          <ul className="gate-rules" aria-label="What the password needs">
            {rules.map((r) => (
              <li key={r.text} data-ok={r.ok}>
                {r.ok ? <Check size={14} aria-label="Yes:" /> : <Circle size={14} aria-label="Not yet:" />}
                {r.text}
              </li>
            ))}
          </ul>
        </>
      )}

      {step === 1 && (
        <>
          <fieldset className="gate-pick">
            <legend>Which network should Ashwire watch?</legend>
            <div className="gate-ifaces">
              {(info?.interfaces ?? []).map((i) => (
                <label key={i.name} className="pick-row">
                  <input type="radio" name="iface" checked={iface === i.name} onChange={() => setIface(i.name)} />
                  <span>
                    <b>{i.name}</b>
                    <small>{[i.kind, i.is_up ? (i.is_default ? 'leads to the internet' : 'connected') : 'not connected'].filter(Boolean).join(', ')}</small>
                  </span>
                  <span className="pick-side">{i.cidr || i.ip || 'no address'}</span>
                </label>
              ))}
              {info && !info.interfaces.length && <p className="field-hint">Ashwire found no network card. It will look for one when it starts.</p>}
            </div>
          </fieldset>
          <fieldset className="gate-pick">
            <legend>How does it get the traffic?</legend>
            {MODES.map(([key, title, text]) => (
              <label key={key} className="pick-row">
                <input type="radio" name="mode" checked={mode === key} onChange={() => setMode(key)} />
                <span>
                  <b>{title}</b>
                  <small>{text}</small>
                </span>
              </label>
            ))}
            <p className="field-hint">Ashwire can also redirect the traffic of chosen devices. That touches the network, so you switch it on later in Settings.</p>
          </fieldset>
        </>
      )}

      {step === 2 && (
        <>
          <p className="gate-text">Ashwire made its own certificate, which browsers do not know yet. Install it once on each computer that opens this page, and the warning is gone.</p>
          <a className="btn" href="/api/system/ca.crt">
            <Download size={15} aria-hidden="true" />
            Download ashwire-root-ca.crt
          </a>
          {seen && (
            <dl className="gate-facts">
              <div><dt>Watches</dt><dd>{iface || 'the first network card it finds'}</dd></div>
              <div><dt>Computers with the agent</dt><dd>{seen.agents_connected || 'none yet'}</dd></div>
              <div><dt>Routers</dt><dd>{seen.netflow_active ? 'Ashwire listens for them' : 'not listening yet'}</dd></div>
              <div><dt>Probes</dt><dd>{seen.probes_connected || 'none yet'}</dd></div>
            </dl>
          )}
          <p className="field-hint">You can add computers, routers and probes under Sensors. All of this can be changed later in Settings.</p>
        </>
      )}

      <div className="gate-go">
        {step > 0 && (
          <button type="button" className="btn btn-lg" disabled={busy} onClick={() => setStep(step - 1)}>
            Back
          </button>
        )}
        <button type="submit" className="btn btn-white btn-lg" disabled={busy || (step === 0 && !ready)}>
          {busy ? 'Setting up' : last ? 'Finish and open Ashwire' : 'Continue'}
        </button>
      </div>
    </form>
  );
}
