import * as Dialog from '@radix-ui/react-dialog';
import { ArrowUp, Check, Copy, Square, X } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import type { NavKey } from '../App';
import { useDeviceActions } from '../lib/actions';
import { aiReady, lookedAt, proposalWords, questions, type AiStatus, type Proposal } from '../lib/ai';
import { api } from '../lib/api';
import { nameOf } from '../lib/device';
import { useDevices } from '../lib/live';
import { useOpenDevice } from '../lib/openDevice';
import { LocalModel } from '../pages/settings/Ai';
import { useConfirm } from './ConfirmContext';
import { Markdown } from './Markdown';
import { useToast } from './ToastContext';

interface Entry {
  role: 'user' | 'assistant';
  text: string;
  /** what Ashwire looked up for the answer */
  looked?: string[];
  actions?: Proposal[];
  /** no answer came: this question can be asked again */
  failed?: string;
}

function Card({ p, isAdmin, onNavigate }: { p: Proposal; isAdmin: boolean; onNavigate?: (tab: NavKey, param?: string) => void }) {
  const act = useDeviceActions(), confirm = useConfirm(), [state, setState] = useState<'' | 'busy' | 'done'>(''), w = proposalWords(p), may = isAdmin || !w.effects;
  async function go() {
    if (w.effects && !(await confirm({ title: `${p.title || w.what}?`, effects: w.effects, confirmLabel: w.button, danger: p.action_type === 'arbiter_block' || p.action_type === 'add_suppression' }))) return;
    setState('busy');
    let to: { navigate_tab?: NavKey; navigate_param?: string } = {};
    const ok = await act.run(async () => (to = await api.post('/api/ai/execute-action', { action: p })), w.effects ? `${w.what}: done` : w.what);
    setState(ok ? 'done' : '');
    if (ok && to.navigate_tab) onNavigate?.(to.navigate_tab, to.navigate_param);
  }
  return (
    <section className="ai-card">
      <h4>{p.title || w.what}</h4>
      {p.summary && <p>{p.summary}</p>}
      <code>{[p.target_ip, p.value].filter(Boolean).join('  ')}</code>
      <footer>
        <small>{may ? w.what : 'Only an administrator can do this'}</small>
        <button type="button" className={`btn ${state === 'done' ? '' : 'btn-white'}`} disabled={!may || state !== ''} onClick={() => void go()}>
          {state === 'done' ? (
            <>
              <Check size={15} aria-hidden="true" /> Done
            </>
          ) : state === 'busy' ? (
            'Working'
          ) : (
            w.button
          )}
        </button>
      </footer>
    </section>
  );
}

/** Ask in plain words. It stands beside the page, so that both can be read together. */
export function AiDrawer({ open, onOpenChange, isAdmin, activeTab = 'dashboard', selectedIp = '', onNavigate, initialPrompt = '', onConsumedPrompt }: { open: boolean; onOpenChange: (v: boolean) => void; isAdmin: boolean; activeTab?: NavKey; selectedIp?: string; onNavigate?: (tab: NavKey, param?: string) => void; initialPrompt?: string; onConsumedPrompt?: () => void }) {
  const { push } = useToast(), devices = useDevices(), openDevice = useOpenDevice();
  const [s, setStatus] = useState<AiStatus | null>(null), [talk, setTalk] = useState<Entry[]>([]), [input, setInput] = useState(''), [since, setSince] = useState(0), [now, setNow] = useState(0);
  const list = useRef<HTMLDivElement>(null), field = useRef<HTMLTextAreaElement>(null), ask = useRef(0), was = useRef(false), busy = since > 0;

  const load = () => void api.get<AiStatus>('/api/ai/status').then(setStatus, () => {});
  useEffect(() => {
    if (open) {
      was.current = true;
      load();
    } else if (was.current) {
      was.current = false;
      /* the model leaves the memory when nobody needs it */
      api.post('/api/ai/llm/unload', { grace_sec: 30 }).catch(() => {});
    }
  }, [open]);
  useEffect(() => {
    if (!open) return;
    const t = window.setInterval(load, s && (s.local_state === 1 || s.local_state === 3) ? 1500 : 8000);
    return () => window.clearInterval(t);
  }, [open, s?.local_state]);   // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    if (!open || !initialPrompt) return;
    setInput(initialPrompt);
    onConsumedPrompt?.();
  }, [open, initialPrompt, onConsumedPrompt]);
  useEffect(() => {
    const el = list.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [talk, open, busy]);
  useEffect(() => {
    if (!busy) return;
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, [busy]);
  useEffect(() => {
    const f = field.current;
    if (!f) return;
    f.style.height = 'auto';
    f.style.height = `${Math.min(168, f.scrollHeight)}px`;
  }, [input, open]);

  async function send(text: string) {
    const q = text.trim();
    if (!q || busy) return;
    const mine = (ask.current = 1 + Math.floor(Math.random() * 2e9)), before = talk.filter((m) => !m.failed);
    setInput('');
    setNow(Date.now());
    setSince(Date.now());
    setTalk([...before, { role: 'user', text: q }]);
    const add = (e: Entry) => mine === ask.current && setTalk((t) => [...t, e]);
    try {
      const r = await api.post<{ ok: boolean; reply: string; actions?: Proposal[]; tools?: string[] }>('/api/ai/chat', { message: q, req_id: mine, active_tab: activeTab.toUpperCase(), ...(selectedIp && { selected_ip: selectedIp }), history: before.slice(-10).map((m) => ({ role: m.role, text: m.text })) });
      add({ role: 'assistant', text: r.reply || 'There was no answer.', looked: r.tools, actions: r.actions, ...(!r.ok && { failed: q }) });
    } catch (e) {
      add({ role: 'assistant', text: e instanceof Error ? e.message : 'There was no answer.', failed: q });
    }
    if (mine === ask.current) setSince(0);
    load();
  }

  function stop() {
    void api.post('/api/ai/cancel', { req_id: ask.current }).catch(() => {});
    ask.current = 0;
    setSince(0);
    setTalk((t) => [...t, { role: 'assistant', text: 'Stopped.', failed: t[t.length - 1]?.text ?? '' }]);
  }

  async function brief(lang: 'en' | 'tr') {
    if (busy) return;
    const mine = (ask.current = 1 + Math.floor(Math.random() * 2e9)), about = selectedIp;
    setNow(Date.now());
    setSince(Date.now());
    try {
      const r = await api.post<{ summary: string }>('/api/ai/summarize-story', { lang, max_alerts: 50, ...(about && { ip: about }) });
      if (mine === ask.current) setTalk((t) => [...t, { role: 'assistant', text: r.summary || 'There are no alerts to sum up.' }]);
    } catch (e) {
      push(e instanceof Error ? e.message : 'The alerts could not be summed up', 'error');
    }
    if (mine === ask.current) setSince(0);
  }

  const ready = s ? aiReady(s) : true, name = selectedIp && devices.byIp.get(selectedIp), who = name ? nameOf(name) : selectedIp, secs = Math.max(0, Math.round((now - since) / 1000));
  const address = (ip: string) => devices.byIp.has(ip) && (
    <button type="button" className="act" onClick={() => openDevice(ip)}>
      {ip}
    </button>
  );
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange} modal={false}>
      <Dialog.Portal>
        <Dialog.Content
          className="ai-panel"
          aria-describedby="ai-who"
          onInteractOutside={(e) => e.preventDefault()}
          onOpenAutoFocus={(e) => {
            e.preventDefault();
            field.current?.focus();
          }}
        >
          <header className="ai-head">
            <div>
              <Dialog.Title asChild>
                <h2>AI Analyst</h2>
              </Dialog.Title>
              <p id="ai-who">
                {!s ? 'Connecting' : s.has_api_key ? `${s.provider} answers. Your question and what Ashwire looks up for it are sent there.` : ready ? 'Answers on this computer. Nothing leaves it.' : 'Nobody answers yet.'}{' '}
                <button type="button" className="act" onClick={() => onNavigate?.('settings', 'ai')}>
                  Settings
                </button>
              </p>
            </div>
            {talk.length > 0 && (
              <button type="button" className="btn btn-sm" disabled={busy} onClick={() => setTalk([])}>
                Start over
              </button>
            )}
            <Dialog.Close asChild>
              <button type="button" className="btn btn-ghost btn-icon" aria-label="Close the AI Analyst">
                <X size={17} aria-hidden="true" />
              </button>
            </Dialog.Close>
          </header>

          <div className="ai-talk" ref={list} role="log" aria-live="polite">
            {s && !ready && (
              <section className="ai-start">
                <h3>Choose who answers</h3>
                <LocalModel s={s} isAdmin={isAdmin} reload={load} />
                <p className="secondary">
                  {isAdmin ? (
                    <>
                      Or use a key of OpenAI, Google, Anthropic and others:{' '}
                      <button type="button" className="act" onClick={() => onNavigate?.('settings', 'ai')}>
                        enter it in Settings
                      </button>
                    </>
                  ) : (
                    'An administrator can set this up.'
                  )}
                </p>
              </section>
            )}
            {!talk.length && !busy && (
              <>
                {ready && (
                  <section className="ai-start">
                    <h3>{selectedIp ? `About ${who}` : 'Ask about your network'}</h3>
                    <p className="secondary">It looks into alerts, devices, traffic and scans itself. It changes nothing without your yes.</p>
                    {questions(activeTab, selectedIp).map((q) => (
                      <button key={q} type="button" className="ai-ask" onClick={() => void send(q)}>
                        {q}
                      </button>
                    ))}
                  </section>
                )}
                <section className="ai-start">
                  <h3>Sum up the alerts{selectedIp && ` of ${who}`}</h3>
                  <p className="secondary">The last 50 as a short report to pass on.{!ready && ' This works without a model too.'}</p>
                  <div className="tools-row">
                    <button type="button" className="btn" onClick={() => void brief('en')}>
                      In English
                    </button>
                    <button type="button" className="btn" onClick={() => void brief('tr')}>
                      In Turkish
                    </button>
                  </div>
                </section>
              </>
            )}
            {talk.map((m, i) => (
              <article key={i} className="ai-say" data-role={m.role} data-failed={m.failed !== undefined || undefined}>
                {m.role === 'user' ? <p>{m.text}</p> : <Markdown text={m.text} address={address} />}
                {m.actions?.map((p, k) => (
                  <Card key={p.proposal_id ?? k} p={p} isAdmin={isAdmin} onNavigate={onNavigate} />
                ))}
                {m.role === 'assistant' && (
                  <footer>
                    {m.failed !== undefined
                      ? m.failed && i === talk.length - 1 && (
                          <button type="button" className="act" disabled={busy} onClick={() => void send(m.failed!)}>
                            Ask again
                          </button>
                        )
                      : (
                          <button type="button" className="btn btn-ghost btn-icon" aria-label="Copy the answer" title="Copy" onClick={() => void navigator.clipboard.writeText(m.text).then(() => push('Answer copied'), () => push('The browser does not allow copying here', 'error'))}>
                            <Copy size={15} aria-hidden="true" />
                          </button>
                        )}
                    {m.looked && lookedAt(m.looked) && <small>{lookedAt(m.looked)}</small>}
                  </footer>
                )}
              </article>
            ))}
            {busy && (
              <p className="ai-wait" role="status">
                <i aria-hidden="true" />
                {s?.local_state === 3 ? 'The model is starting' : 'Looking into it'}
                {secs >= 3 && `, ${secs} s`}
              </p>
            )}
          </div>

          <form
            className="ai-compose"
            onSubmit={(e) => {
              e.preventDefault();
              void send(input);
            }}
          >
            {selectedIp && <small>The question is about {who}</small>}
            <div>
              <textarea
                ref={field}
                rows={1}
                value={input}
                onChange={(e) => setInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key !== 'Enter' || e.shiftKey || e.nativeEvent.isComposing) return;
                  e.preventDefault();
                  void send(input);
                }}
                placeholder={ready ? 'Ask a question' : 'Choose who answers first'}
                aria-label="Question for the AI Analyst"
                disabled={!ready}
              />
              {busy ? (
                <button type="button" className="btn btn-icon" onClick={stop} aria-label="Stop the answer" title="Stop">
                  <Square size={14} fill="currentColor" aria-hidden="true" />
                </button>
              ) : (
                <button type="submit" className="btn btn-white btn-icon" disabled={!ready || !input.trim()} aria-label="Send the question">
                  <ArrowUp size={18} aria-hidden="true" />
                </button>
              )}
            </div>
          </form>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
