import React, { useEffect, useState } from 'react';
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
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <Bot size={16} strokeWidth={1.6} color="var(--amber)" />
              <Dialog.Title asChild>
                <span className="panel-title">AI Security Analyst</span>
              </Dialog.Title>
            </div>
            <Dialog.Close asChild>
              <button type="button" className="btn btn-ghost btn-icon" aria-label="Close AI">
                <X size={15} />
              </button>
            </Dialog.Close>
          </div>

          <div
            style={{
              padding: '9px 14px',
              borderBottom: '1px solid var(--border-hairline)',
              backgroundColor: '#0c0c10',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 8,
              fontSize: 12,
            }}
          >
            <div>
              <div style={{ fontWeight: 500 }}>
                {status?.provider || 'Local AI'} {status?.model ? `· ${status.model}` : ''}
              </div>
              <div className="muted" style={{ fontSize: 11.5 }}>
                {status?.local_status || 'On-demand local inference or BYOK'}
              </div>
            </div>
            {isAdmin && (
              <div style={{ display: 'flex', gap: 6 }}>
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
                  <Download size={12} /> Model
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
                  <Square size={11} /> Stop
                </button>
              </div>
            )}
          </div>

          <div style={{ flex: 1, overflowY: 'auto', padding: 14, display: 'flex', flexDirection: 'column', gap: 9 }}>
            {messages.map((m, idx) => (
              <div
                key={idx}
                style={{
                  alignSelf: m.role === 'user' ? 'flex-end' : 'flex-start',
                  maxWidth: '90%',
                  padding: '8px 11px',
                  borderRadius: 'var(--radius-md)',
                  backgroundColor: m.role === 'user' ? 'var(--amber-soft)' : 'var(--bg-surface-2)',
                  border: `1px solid ${m.role === 'user' ? 'var(--amber-border)' : 'var(--border-hairline)'}`,
                  fontSize: 12.5,
                  lineHeight: 1.5,
                  whiteSpace: 'pre-wrap',
                }}
              >
                {m.text}
              </div>
            ))}
          </div>

          <form
            onSubmit={sendPrompt}
            style={{ padding: 12, borderTop: '1px solid var(--border-hairline)', display: 'flex', gap: 8 }}
          >
            <input
              className="input"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask about an alert, IP, CVE, or filter..."
              disabled={sending}
            />
            <button type="submit" className="btn btn-white" disabled={sending || !input.trim()}>
              <Send size={13} />
            </button>
          </form>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
