import React, { useEffect, useRef, useState } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import { Bot, Download, Send, Square, X } from 'lucide-react';
import { api } from '../lib/api';
import { useToast } from './ToastContext';

interface AiStatus {
  enabled: boolean;
  provider: string;
  model: string;
  has_api_key: boolean;
  local_state: number;
  local_profile: string;
  local_est_mb: number;
  dl_bytes: number;
  dl_total: number;
  local_status: string;
}

interface ChatEntry {
  role: 'user' | 'assistant';
  text: string;
}

export function AiDrawer({
  open,
  onOpenChange,
  isAdmin,
  initialPrompt = '',
  onConsumedPrompt,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  isAdmin: boolean;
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
  const listRef = useRef<HTMLDivElement | null>(null);

  const loadStatus = () => {
    api.get<AiStatus>('/api/ai/status').then(setStatus).catch(() => {});
  };

  useEffect(() => {
    if (open) loadStatus();
  }, [open]);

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
    setMessages((prev) => [...prev, { role: 'user', text: prompt }]);
    setSending(true);
    try {
      const res = await api.post<{ ok: boolean; reply: string }>('/api/ai/chat', { message: prompt });
      setMessages((prev) => [
        ...prev,
        { role: 'assistant', text: res.reply || 'Configure a local model or API key in Settings.' },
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
            <div>
              <div className="drawer-status-provider">
                {status?.provider || 'Local AI'} {status?.model ? `· ${status.model}` : ''}
              </div>
              <div className="drawer-status-sub">
                {status?.local_status || 'On-demand local inference or BYOK'}
              </div>
            </div>
            {isAdmin && (
              <div className="drawer-status-actions">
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
                  <Download size={12} aria-hidden="true" /> Model
                </button>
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
              </div>
            )}
          </div>

          <div className="drawer-messages" ref={listRef}>
            {messages.map((m, idx) => (
              <div key={idx} className="drawer-bubble" data-role={m.role}>
                {m.text}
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
            <button
              type="submit"
              className="btn btn-white"
              disabled={sending || !input.trim()}
              aria-label="Send prompt"
            >
              <Send size={14} strokeWidth={1.5} aria-hidden="true" />
            </button>
          </form>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
