import React, { createContext, useCallback, useContext, useState } from 'react';
import { X } from 'lucide-react';

interface ToastItem {
  id: number;
  kind: 'ok' | 'error';
  text: string;
}

interface ToastCtxValue {
  push: (text: string, kind?: 'ok' | 'error') => void;
}

const ToastCtx = createContext<ToastCtxValue>({ push: () => {} });

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);

  const push = useCallback((text: string, kind: 'ok' | 'error' = 'ok') => {
    const id = Date.now() + Math.floor(Math.random() * 1000);
    setItems((prev) => [...prev.slice(-3), { id, kind, text }]);
    window.setTimeout(() => {
      setItems((prev) => prev.filter((it) => it.id !== id));
    }, 4200);
  }, []);

  return (
    <ToastCtx.Provider value={{ push }}>
      {children}
      <div className="toast-stack" role="status" aria-live="polite">
        {items.map((it) => (
          <div key={it.id} className={`toast ${it.kind === 'error' ? 'toast-error' : 'toast-ok'}`}>
            <span>{it.text}</span>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              style={{ padding: '0 4px' }}
              onClick={() => setItems((prev) => prev.filter((x) => x.id !== it.id))}
              aria-label="Dismiss notification"
            >
              <X size={14} strokeWidth={1.5} />
            </button>
          </div>
        ))}
      </div>
    </ToastCtx.Provider>
  );
}

export function useToast() {
  return useContext(ToastCtx);
}
