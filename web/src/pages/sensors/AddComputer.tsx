import { Download } from 'lucide-react';
import { useRef, useState } from 'react';
import { Code, Value } from '../../components/Copyable';
import { Sheet } from '../../components/Sheet';
import { useToast } from '../../components/ToastContext';
import { useDeviceActions } from '../../lib/actions';
import { api, serverNow } from '../../lib/api';
import type { Listener } from '../../lib/sensors';
import type { AgentHost, BootstrapTokenResp } from '../../lib/types';
import { Left } from '../../shell/Interventions';

const SYSTEMS = [['linux', 'Linux'], ['windows', 'Windows'], ['macos', 'macOS']] as const;
type System = (typeof SYSTEMS)[number][0];

/** Not every program comes with every Ashwire: a plain link would open an error page. */
export async function fetchProgram(kind: string, token: string) {
  const r = await fetch(`/bootstrap/download/${kind}?token=${encodeURIComponent(token)}`);
  if (!r.ok) throw new Error();
  const a = document.createElement('a'), url = URL.createObjectURL(await r.blob());
  a.href = url;
  a.download = /filename="?([^"]+)"?/.exec(r.headers.get('Content-Disposition') ?? '')?.[1] ?? kind;
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Which system, which way, the line to run, and then the computer appears. */
export function AddComputer({ listener, host, agents, onClose }: { listener: Listener; host: string; agents: AgentHost[]; onClose: () => void }) {
  const act = useDeviceActions(), { push } = useToast(), [os, setOs] = useState<System>('linux'), [hand, setHand] = useState(false), [uses, setUses] = useState('10'), [link, setLink] = useState<BootstrapTokenResp | null>(null);
  const known = useRef(new Set(agents.filter((a) => a.connected).map((a) => a.agent_id))), fresh = agents.filter((a) => a.connected && !known.current.has(a.agent_id));
  const addr = `${host}:${listener.port || 9444}`, must = Boolean(listener.mtls_required), flags = must ? ' --cert client.pem --key client.key --ca ashwire-sensor-ca.crt' : '';
  const byHand = `${os === 'windows' ? 'ashwire-agent.exe' : os === 'macos' ? 'open -a AshwireAgent --args' : './ashwire-agent'} --server ${addr} --token ${listener.token || '<secret>'}${flags}`;
  const line = link && (os === 'windows' ? link.windows_cmd : os === 'macos' ? link.macos_cmd || link.linux_cmd : link.linux_cmd), over = link && link.expires_at <= serverNow();
  const make = () => act.run(async () => setLink(await api.post<BootstrapTokenResp>('/api/bootstrap/token', { max_uses: Math.min(100, Math.max(1, Number(uses) || 10)) })), 'The line is ready');
  return (
    <Sheet title="Add a computer" onClose={onClose} wide>
      <div className="steps">
        {!listener.running && (
          <section>
            <h3>Ashwire does not listen for computers yet</h3>
            <p className="secondary">It has to, before one can report in.</p>
            <button type="button" className="btn btn-white" onClick={() => void act.run(() => api.post('/api/sensors/agent-server', { start: true, port: listener.port || 9444 }), 'Ashwire listens for computers')}>
              Start listening on port {listener.port || 9444}
            </button>
          </section>
        )}
        <section>
          <h3>Which system does it run?</h3>
          <div className="seg" role="group" aria-label="System">
            {SYSTEMS.map(([k, t]) => (
              <button key={k} type="button" aria-pressed={os === k} onClick={() => setOs(k)}>
                {t}
              </button>
            ))}
          </div>
          {must && os === 'windows' && <p className="dv-warn">The Windows program cannot show a certificate yet, so it is turned away while certificates are required. Switch that off under Certificates to add it.</p>}
        </section>
        <section>
          <h3>How do you want to install it?</h3>
          <div className="seg" role="group" aria-label="Way">
            <button type="button" aria-pressed={!hand} onClick={() => setHand(false)}>
              One line does it all
            </button>
            <button type="button" aria-pressed={hand} onClick={() => setHand(true)}>
              By hand
            </button>
          </div>
          {!hand && (
            <>
              <div className="step-row">
                <label className="policy-field">
                  For how many computers
                  <input className="input" type="number" min={1} max={100} value={uses} onChange={(e) => setUses(e.target.value)} />
                </label>
                <button type="button" className={`btn ${link && !over ? '' : 'btn-white'}`} onClick={() => void make()}>
                  {link ? 'Make a new line' : 'Make the line'}
                </button>
                {link && !over && (
                  <p className="secondary">
                    Good for {link.max_uses} computer{link.max_uses === 1 ? '' : 's'}, <Left until={link.expires_at} /> left
                  </p>
                )}
              </div>
              {over && <p className="dv-warn">This line is too old. Make a new one.</p>}
              {line && !over && (
                <>
                  <p className="secondary">{os === 'windows' ? 'Run it in PowerShell as administrator:' : os === 'macos' ? 'Run it in the Terminal:' : 'Run it in a terminal. It asks for the password of the computer:'}</p>
                  <Code text={line} what="The line" />
                </>
              )}
            </>
          )}
          {hand && (
            <>
              <p className="secondary">
                Get the program, then start it with this. In its window, the server is <Value text={addr} what="The address" /> and the secret is <Value text={listener.token} what="The secret" show={`${listener.token.slice(0, 8)}…`} />
              </p>
              <Code text={byHand} what="The command" />
              {link && !over ? (
                <div className="tools-row">
                  {([['windows-setup', 'Windows'], ['linux', 'Linux'], ['linux-headless', 'Linux without a screen'], ['macos', 'macOS']] as const).map(([k, t]) => (
                    <button key={k} type="button" className="btn btn-sm" onClick={() => void fetchProgram(k, link.token).catch(() => push(`This Ashwire has no ${t} program with it. Build it with scripts/build.sh`, 'error'))}>
                      <Download size={14} aria-hidden="true" />
                      {t}
                    </button>
                  ))}
                  <span className="secondary">for <Left until={link.expires_at} /></span>
                </div>
              ) : (
                <button type="button" className="btn" onClick={() => void make()}>
                  Show the downloads
                </button>
              )}
            </>
          )}
        </section>
        <section aria-live="polite">
          <h3>{fresh.length ? `${fresh.length} new computer${fresh.length === 1 ? '' : 's'} connected` : 'Then it appears here'}</h3>
          {fresh.length ? (
            fresh.map((a) => (
              <p key={a.agent_id}>
                <b>{a.hostname}</b> <span className="secondary">{a.os}, {a.ip}</span>
              </p>
            ))
          ) : (
            <p className="secondary">This window looks every few seconds.</p>
          )}
        </section>
      </div>
    </Sheet>
  );
}
