import React, { useEffect, useRef, useState } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import { Bot, Check, Download, Play, Send, Square, Trash2, X } from 'lucide-react';
import { api } from '../lib/api';
import { formatBytes } from '../lib/format';
import type { NavKey } from '../App';
import { useToast } from './ToastContext';

interface AiStatus {
  enabled: boolean;
  provider: string;
  model: string;
  has_api_key: boolean;
  local_state: number;
  engine_found?: boolean;
  model_present?: boolean;
  ram_mb?: number;
  has_gpu?: boolean;
  local_profile: string;
  model_file?: string;
  local_est_mb: number;
  dl_bytes: number;
  dl_total: number;
  local_status: string;
}

interface AiActionProposal {
  proposal_id?: string;
  action_type: string;
  title: string;
  summary?: string;
  target_ip?: string;
  value: string;
  extra?: string;
}

interface ChatEntry {
  role: 'user' | 'assistant';
  text: string;
  tools?: string[];
  actions?: AiActionProposal[];
}

function renderInlineMd(text: string): React.ReactNode[] {
  const out: React.ReactNode[] = [];
  const re = /(\*\*[^*]+\*\*|`[^`]+`)/g;
  let last = 0;
  let m: RegExpExecArray | null;
  let k = 0;
  while ((m = re.exec(text)) !== null) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const tok = m[0];
    if (tok.startsWith('**') && tok.endsWith('**')) {
      out.push(<strong key={`b${k++}`}>{tok.slice(2, -2)}</strong>);
    } else if (tok.startsWith('`') && tok.endsWith('`')) {
      out.push(
        <code key={`c${k++}`} className="mono">
          {tok.slice(1, -1)}
        </code>,
      );
    }
    last = m.index + tok.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

export function SafeMarkdown({ text }: { text: string }) {
  const lines = text.split('\n');
  return (
    <div className="drawer-md">
      {lines.map((line, idx) => {
        const trimmed = line.trim();
        if (!trimmed) return <div key={idx} style={{ height: 6 }} />;
        if (trimmed.startsWith('### '))
          return (
            <div key={idx} style={{ fontWeight: 600, marginTop: 6, marginBottom: 2 }}>
              {renderInlineMd(trimmed.slice(4))}
            </div>
          );
        if (trimmed.startsWith('## '))
          return (
            <div key={idx} style={{ fontWeight: 700, marginTop: 8, marginBottom: 2 }}>
              {renderInlineMd(trimmed.slice(3))}
            </div>
          );
        if (trimmed.startsWith('- ') || trimmed.startsWith('* '))
          return (
            <div key={idx} style={{ paddingLeft: 12 }}>
              • {renderInlineMd(trimmed.slice(2))}
            </div>
          );
        return <div key={idx}>{renderInlineMd(line)}</div>;
      })}
    </div>
  );
}

export function AiDrawer({
  open,
  onOpenChange,
  isAdmin,
  activeTab = 'dashboard',
  selectedIp = '',
  onNavigate,
  initialPrompt = '',
  onConsumedPrompt,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  isAdmin: boolean;
  activeTab?: NavKey;
  selectedIp?: string;
  onNavigate?: (tab: NavKey, param?: string) => void;
  initialPrompt?: string;
  onConsumedPrompt?: () => void;
}) {
  const { push } = useToast();
  const [status, setStatus] = useState<AiStatus | null>(null);
  const [messages, setMessages] = useState<ChatEntry[]>([
    {
      role: 'assistant',
      text: 'Ask about any WARDEN alert, SONAR CVE, host risk profile, or describe a SIPHON packet filter in plain English.',
    },
  ]);
  const [input, setInput] = useState('');
  const [sending, setSending] = useState(false);
  const [appliedKeys, setAppliedKeys] = useState<Record<string, boolean>>({});
  const [applyingKey, setApplyingKey] = useState('');
  const listRef = useRef<HTMLDivElement | null>(null);

  const loadStatus = () => {
    api.get<AiStatus>('/api/ai/status').then(setStatus).catch(() => {});
  };

  const wasOpenRef = useRef(false);
  useEffect(() => {
    if (open) {
      wasOpenRef.current = true;
      loadStatus();
    } else if (wasOpenRef.current) {
      wasOpenRef.current = false;
      api.post('/api/ai/llm/unload', { grace_sec: 30 }).catch(() => {});
    }
  }, [open]);

  useEffect(() => {
    if (!open) return;
    if (status?.local_state !== 1 && status?.local_state !== 3) return;
    const t = window.setInterval(loadStatus, 1500);
    return () => window.clearInterval(t);
  }, [open, status?.local_state]);

  useEffect(() => {
    if (open && initialPrompt) {
      setInput(initialPrompt);
      onConsumedPrompt?.();
    }
  }, [open, initialPrompt, onConsumedPrompt]);

  useEffect(() => {
    if (listRef.current) {
      listRef.current.scrollTop = listRef.current.scrollHeight;
    }
  }, [messages, open]);

  async function sendPrompt(e: React.FormEvent) {
    e.preventDefault();
    const prompt = input.trim();
    if (!prompt || sending) return;
    setInput('');
    const history = messages
      .slice(-10)
      .map((m) => ({ role: m.role, text: m.text }));
    setMessages((prev) => [...prev, { role: 'user', text: prompt }]);
    setSending(true);
    try {
      const res = await api.post<{
        ok: boolean;
        reply: string;
        actions?: AiActionProposal[];
        tools?: string[];
      }>('/api/ai/chat', {
        message: prompt,
        active_tab: activeTab.toUpperCase(),
        ...(selectedIp ? { selected_ip: selectedIp } : {}),
        history,
      });
      setMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          text: res.reply || 'Configure a local model or API key in Settings.',
          tools: res.tools && res.tools.length > 0 ? res.tools : undefined,
          actions: res.actions && res.actions.length > 0 ? res.actions : undefined,
        },
      ]);
    } catch (err) {
      setMessages((prev) => [
        ...prev,
        { role: 'assistant', text: err instanceof Error ? err.message : 'AI request failed' },
      ]);
    } finally {
      setSending(false);
    }
  }

  async function executeAction(key: string, action: AiActionProposal) {
    if (applyingKey) return;
    setApplyingKey(key);
    try {
      const res = await api.post<{
        ok: boolean;
        message: string;
        navigate_tab?: NavKey;
        navigate_param?: string;
      }>('/api/ai/execute-action', { action });
      setAppliedKeys((prev) => ({ ...prev, [key]: true }));
      push(res.message || `Applied ${action.title}`);
      if (res.navigate_tab && onNavigate) {
        onNavigate(res.navigate_tab, res.navigate_param);
      }
    } catch (err) {
      push(err instanceof Error ? err.message : 'Failed to execute action', 'error');
    } finally {
      setApplyingKey('');
    }
  }

  async function summarizeIncident(lang: 'tr' | 'en') {
    if (sending) return;
    setSending(true);
    try {
      const res = await api.post<{ ok: boolean; alerts_condensed: number; summary: string }>(
        '/api/ai/summarize-story',
        { lang, max_alerts: 50 },
      );
      setMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          text: res.summary || 'No active alerts to summarize.',
          tools: ['summarize_attack_story'],
        },
      ]);
    } catch (err) {
      push(err instanceof Error ? err.message : 'Story summarize failed', 'error');
    } finally {
      setSending(false);
    }
  }

  const isDownloading = status?.local_state === 1;
  const dlPct =
    isDownloading && status?.dl_total && status.dl_total > 0
      ? Math.min(100, Math.round((status.dl_bytes / status.dl_total) * 100))
      : 0;

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="dialog-overlay" />
        <Dialog.Content className="drawer-panel">
          <div className="panel-head">
            <div className="drawer-head-title">
              <Bot size={16} strokeWidth={1.6} className="drawer-bot-icon" aria-hidden="true" />
              <Dialog.Title asChild>
                <span className="panel-title">AI Security Analyst</span>
              </Dialog.Title>
              <button
                type="button"
                className="btn btn-sm"
                style={{ marginLeft: 8 }}
                disabled={sending}
                onClick={() => summarizeIncident('en')}
                title="Condense up to 50 alerts into an English SOC Incident Brief"
              >
                SOC Brief
              </button>
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                disabled={sending}
                onClick={() => summarizeIncident('tr')}
                title="Condense up to 50 alerts into a Turkish SOC Incident Brief"
              >
                TR
              </button>
            </div>
            <Dialog.Close asChild>
              <button type="button" className="btn btn-ghost btn-icon" aria-label="Close AI">
                <X size={15} aria-hidden="true" />
              </button>
            </Dialog.Close>
          </div>
          <Dialog.Description className="sr-only">
            Interactive AI security assistant for analyzing alerts, CVEs, hosts, and packet filters.
          </Dialog.Description>

          <div className="drawer-status-bar">
            <div className="drawer-status-info">
              <div className="drawer-status-provider">
                {status?.provider || 'Local AI'} {status?.model ? `· ${status.model}` : ''}
              </div>
              <div className="drawer-status-sub">
                {isDownloading
                  ? `Downloading ${formatBytes(status?.dl_bytes || 0)}${
                      status?.dl_total ? ` / ${formatBytes(status.dl_total)} (${dlPct}%)` : ''
                    }`
                  : status?.local_status || 'On-demand local inference or BYOK'}
              </div>
            </div>
            {isAdmin && (
              <div className="drawer-status-actions">
                {isDownloading ? (
                  <button
                    type="button"
                    className="btn btn-sm btn-ember"
                    onClick={() =>
                      api
                        .post('/api/ai/local/cancel')
                        .then(() => {
                          push('Local model download cancelled');
                          loadStatus();
                        })
                        .catch((err) => push(err.message, 'error'))
                    }
                  >
                    <X size={12} aria-hidden="true" /> Cancel
                  </button>
                ) : (
                  <>
                    {(!status?.model_present || status?.engine_found === false) && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() =>
                          api
                            .post('/api/ai/local/download')
                            .then(() => {
                              push('Local AI download started');
                              loadStatus();
                            })
                            .catch((err) => push(err.message, 'error'))
                        }
                      >
                        <Download size={12} aria-hidden="true" />{' '}
                        {status?.engine_found === false ? 'Engine' : 'Model'}
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() =>
                        api
                          .post('/api/ai/local/stop')
                          .then(() => {
                            push('Local AI unloaded (0 MB RAM)');
                            loadStatus();
                          })
                          .catch((err) => push(err.message, 'error'))
                      }
                    >
                      <Square size={11} aria-hidden="true" /> Stop
                    </button>
                    {status?.model_present && (
                      <button
                        type="button"
                        className="btn btn-sm btn-ember"
                        title="Remove local GGUF model from disk"
                        aria-label="Delete local model"
                        onClick={() =>
                          api
                            .del('/api/ai/local/model')
                            .then(() => {
                              push('Local AI model deleted from disk');
                              loadStatus();
                            })
                            .catch((err) => push(err.message, 'error'))
                        }
                      >
                        <Trash2 size={11} aria-hidden="true" />
                      </button>
                    )}
                  </>
                )}
              </div>
            )}
          </div>

          <div className="drawer-messages" ref={listRef}>
            {messages.map((m, idx) => (
              <div key={idx} className="drawer-bubble" data-role={m.role}>
                {m.tools && m.tools.length > 0 && (
                  <div className="drawer-tools-list">
                    {m.tools.map((t, ti) => (
                      <span key={ti} className="pill mono drawer-tool-pill">
                        {t}
                      </span>
                    ))}
                  </div>
                )}
                <SafeMarkdown text={m.text} />
                {m.actions && m.actions.length > 0 && (
                  <div className="drawer-actions-stack">
                    {m.actions.map((act, ai) => {
                      const aKey = `${idx}-${ai}`;
                      const done = Boolean(appliedKeys[aKey]);
                      const readonlyAct =
                        act.action_type === 'focus_host' ||
                        act.action_type === 'apply_siphon_filter' ||
                        act.action_type === 'telemetry_hunt';
                      const canApply = isAdmin || readonlyAct;
                      return (
                        <div key={aKey} className="drawer-action-card">
                          <div className="drawer-action-head">
                            <span className="drawer-action-title">{act.title || act.action_type}</span>
                            <span className="pill pill-amber mono">{act.action_type}</span>
                          </div>
                          {act.summary && <div className="drawer-action-summary">{act.summary}</div>}
                          <div className="drawer-action-meta mono">
                            {act.target_ip ? `${act.target_ip} · ` : ''}
                            {act.value}
                          </div>
                          <div className="drawer-action-foot">
                            <button
                              type="button"
                              className={`btn btn-sm ${done ? 'btn-signal' : 'btn-white'}`}
                              disabled={!canApply || done || applyingKey === aKey}
                              onClick={() => executeAction(aKey, act)}
                            >
                              {done ? (
                                <>
                                  <Check size={12} aria-hidden="true" /> Applied
                                </>
                              ) : (
                                <>
                                  <Play size={11} aria-hidden="true" />
                                  {applyingKey === aKey ? 'Applying...' : 'Apply Action'}
                                </>
                              )}
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            ))}
          </div>

          <form onSubmit={sendPrompt} className="drawer-composer">
            <input
              className="input"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask about an alert, host, or filter"
              aria-label="Ask AI Security Analyst"
              disabled={sending}
            />
            {sending ? (
              <button
                type="button"
                className="btn btn-ember"
                onClick={() => api.post('/api/ai/cancel', {}).catch(() => {})}
                aria-label="Cancel AI request"
              >
                <Square size={12} aria-hidden="true" />
              </button>
            ) : (
              <button
                type="submit"
                className="btn btn-white"
                disabled={!input.trim()}
                aria-label="Send prompt"
              >
                <Send size={14} strokeWidth={1.5} aria-hidden="true" />
              </button>
            )}
          </form>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
