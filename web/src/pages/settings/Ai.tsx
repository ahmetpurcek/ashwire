import { Download, Trash2, X } from 'lucide-react';
import { useState } from 'react';
import { useConfirm } from '../../components/ConfirmContext';
import { Skeleton } from '../../components/State';
import { useDeviceActions } from '../../lib/actions';
import { aiReady, gb, localWords, type AiStatus } from '../../lib/ai';
import { api } from '../../lib/api';
import { formatBytes } from '../../lib/format';
import { useLoad } from '../../lib/useLoad';

/** The model on this computer: get it, stop it, remove it. Also shown in the AI Analyst. */
export function LocalModel({ s, isAdmin, reload }: { s: AiStatus; isAdmin: boolean; reload: () => void }) {
  const act = useDeviceActions(), confirm = useConfirm(), run = (work: () => Promise<unknown>, done: string) => act.run(work, done).then(reload);
  const loading = s.local_state === 1, part = loading && s.dl_total ? Math.min(100, Math.round((s.dl_bytes / s.dl_total) * 100)) : 0, engine = s.engine_found !== false, blocked = !engine && !s.engine_fetchable, missing = !s.model_present || !engine, room = s.ram_mb ? `This computer has ${gb(s.ram_mb)} of memory${s.has_gpu ? ' and a graphics card' : ''}.` : '';
  return (
    <div className="ai-local">
      <p>
        <b>{s.local_profile}</b>
        <span>{s.local_state === 5 && s.local_status && !blocked ? s.local_status : localWords(blocked ? { ...s, local_state: 0 } : s)}</span>
      </p>
      {loading && (
        <div className="ai-bar" role="progressbar" aria-valuenow={part} aria-valuemin={0} aria-valuemax={100} aria-label="Download">
          <i style={{ width: `${part}%` }} />
          <small>
            {formatBytes(s.dl_bytes)}
            {s.dl_total > 0 && ` of ${formatBytes(s.dl_total)}`}
          </small>
        </div>
      )}
      {blocked && !loading && (
        <>
          <p className="secondary">
            First it needs the program <b>llama-server</b> on the computer that runs Ashwire. Ashwire does not download programs that it cannot verify, so you install this one. On Kali and newer Debian:
          </p>
          <code className="ai-cmd">sudo apt install llama.cpp</code>
          <p className="secondary">This page notices it by itself. Then the model can be downloaded, about {gb(s.local_est_mb)}.</p>
        </>
      )}
      {missing && !blocked && !loading && <p className="secondary">{s.model_present ? 'The program that runs the model is missing.' : `The download is about ${gb(s.local_est_mb)}.`} {room} Ashwire chose the model to fit.</p>}
      {isAdmin && (
        <div className="tools-row">
          {loading ? (
            <button type="button" className="btn" onClick={() => void run(() => api.post('/api/ai/local/cancel'), 'The download is stopped')}>
              <X size={15} aria-hidden="true" /> Stop the download
            </button>
          ) : (
            missing && !blocked && (
              <button type="button" className="btn btn-white" onClick={() => void run(() => api.post('/api/ai/local/download'), 'The download has started')}>
                <Download size={15} aria-hidden="true" /> Download it
              </button>
            )
          )}
          {(s.local_state === 3 || s.local_state === 4) && (
            <button type="button" className="btn" onClick={() => void run(() => api.post('/api/ai/local/stop'), 'The model is out of memory')}>
              Take it out of memory
            </button>
          )}
          {s.model_present && !loading && (
            <button type="button" className="btn" onClick={async () => { if (await confirm({ title: 'Delete the model from this computer?', effects: [`${s.model_file || s.local_profile} is deleted from the disk.`, `To use it again, about ${gb(s.local_est_mb)} have to be downloaded.`], confirmLabel: 'Delete the model', danger: true })) await run(() => api.del('/api/ai/local/model'), 'The model is deleted'); }}>
              <Trash2 size={15} aria-hidden="true" /> Delete it
            </button>
          )}
        </div>
      )}
    </div>
  );
}

/** Who answers in the AI Analyst: a model on this computer, or a company you have a key of. */
export function Ai({ isAdmin }: { isAdmin: boolean }) {
  const load = useLoad<AiStatus>('/api/ai/status', { every: 2 }), act = useDeviceActions(), confirm = useConfirm(), [key, setKey] = useState(''), [busy, setBusy] = useState(false), [said, setSaid] = useState<{ ok: boolean; text: string } | null>(null), s = load.data;
  if (!s) return <Skeleton rows={7} />;
  const put = (k: string, done: string) => act.run(() => api.put('/api/ai/config', { api_key: k }), done);
  async function test() {
    setBusy(true);
    setSaid(null);
    await api.post<{ message: string }>('/api/ai/test').then((r) => setSaid({ ok: true, text: r.message || 'It answers' }), (e: Error) => setSaid({ ok: false, text: e.message }));
    setBusy(false);
    load.reload();
  }
  return (
    <div className="set">
      <section className="panel set-panel" aria-label="On this computer">
        <h3>On this computer</h3>
        <p className="secondary">{s.has_api_key ? 'Not in use while there is a key.' : aiReady(s) ? 'In use now.' : 'Not ready yet.'} Questions and answers never leave this computer. It needs no internet, but it is slower and knows less.</p>
        <LocalModel s={s} isAdmin={isAdmin} reload={load.reload} />
      </section>
      <section className="panel set-panel" aria-label="With a key">
        <h3>{s.has_api_key ? `With your key: ${s.provider}` : 'With a key'}</h3>
        <p className="secondary">
          {s.has_api_key ? `In use now, with ${s.model}. ` : ''}Faster and better. Your question and what Ashwire looks up for it, such as addresses and alerts, are sent to that company.
        </p>
        {isAdmin && (
          <form
            className="set-form"
            onSubmit={async (e) => {
              e.preventDefault();
              if (await put(key.trim(), 'The key is saved')) {
                setKey('');
                setSaid(null);
              }
            }}
          >
            <label className="policy-field">
              API key
              <input className="input" type="password" autoComplete="off" value={key} onChange={(e) => setKey(e.target.value)} placeholder={s.has_api_key ? 'Saved. Type a new one to replace it' : 'Paste your key'} />
              <small>From OpenAI, Google Gemini, Anthropic, OpenRouter, Groq or xAI. Ashwire sees from the key whose it is.</small>
            </label>
            <div className="tools-row">
              <button type="submit" className="btn btn-white" disabled={!key.trim()}>
                Save the key
              </button>
              {s.has_api_key && (
                <button type="button" className="btn" onClick={async () => { if (await confirm({ title: 'Remove the key?', effects: ['The model on this computer answers from now on.'], confirmLabel: 'Remove the key' })) await put('', 'The key is removed'); }}>
                  Remove it
                </button>
              )}
            </div>
          </form>
        )}
        {isAdmin && (
          <>
            <h3>Does it answer?</h3>
            <p className="secondary">Asks {s.has_api_key ? s.provider : 'the model on this computer'} one short question.</p>
            <div className="tools-row">
              <button type="button" className="btn" disabled={busy} onClick={() => void test()}>
                {busy ? 'Asking' : 'Try it'}
              </button>
            </div>
            {said && (
              <p className="set-note" data-bad={!said.ok || undefined} role="status">
                {said.text}
              </p>
            )}
          </>
        )}
      </section>
    </div>
  );
}
