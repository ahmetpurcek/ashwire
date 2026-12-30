import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { AlertCircle, CheckCircle2, X } from 'lucide-react';

interface ToastItem {
  id: number;
  kind: 'ok' | 'error';
  text: string;
  action?: ToastAction;
}

interface ToastAction {
  label: string;
  run: () => void;
}

interface ToastCtxValue {
  /** `action` is for a way back, such as Undo */
  push: (text: string, kind?: 'ok' | 'error', action?: ToastAction) => void;
}

const ToastCtx = createContext<ToastCtxValue>({ push: () => {} });

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const timersRef = useRef<Map<number, number>>(new Map());

  const dismiss = useCallback((id: number) => {
    const t = timersRef.current.get(id);
    if (t !== undefined) {
      window.clearTimeout(t);
      timersRef.current.delete(id);
    }
    setItems((prev) => prev.filter((it) => it.id !== id));
  }, []);

  const scheduleDismiss = useCallback(
    (id: number, delay = 4200) => {
      const existing = timersRef.current.get(id);
      if (existing !== undefined) window.clearTimeout(existing);
      const t = window.setTimeout(() => {
        timersRef.current.delete(id);
        setItems((prev) => prev.filter((it) => it.id !== id));
      }, delay);
      timersRef.current.set(id, t);
    },
    [],
  );

  const pauseDismiss = useCallback((id: number) => {
    const existing = timersRef.current.get(id);
    if (existing !== undefined) {
      window.clearTimeout(existing);
      timersRef.current.delete(id);
    }
  }, []);

  useEffect(() => {
    const timers = timersRef.current;
    return () => {
      timers.forEach((t) => window.clearTimeout(t));
      timers.clear();
    };
  }, []);

  const push = useCallback(
    (text: string, kind: 'ok' | 'error' = 'ok', action?: ToastAction) => {
      const id = Date.now() + Math.floor(Math.random() * 1000);
      setItems((prev) => [...prev.slice(-3), { id, kind, text, action }]);
      scheduleDismiss(id, action || kind === 'error' ? 9000 : 4200);
    },
    [scheduleDismiss],
  );

  return (
    <ToastCtx.Provider value={{ push }}>
      {children}
      <div className="toast-stack" role="status" aria-live="polite">
        {items.map((it) => (
          <div
            key={it.id}
            className={`toast ${it.kind === 'error' ? 'toast-error' : 'toast-ok'}`}
            onMouseEnter={() => pauseDismiss(it.id)}
            onFocus={() => pauseDismiss(it.id)}
            onMouseLeave={() => scheduleDismiss(it.id, 1800)}
          >
            <span className="toast-body">
              {it.kind === 'error' ? (
                <AlertCircle size={14} strokeWidth={1.7} className="toast-icon" aria-hidden="true" />
              ) : (
                <CheckCircle2 size={14} strokeWidth={1.7} className="toast-icon" aria-hidden="true" />
              )}
              <span>{it.text}</span>
            </span>
            {it.action && (
              <button
                type="button"
                className="btn btn-sm btn-white"
                onClick={() => {
                  dismiss(it.id);
                  it.action?.run();
                }}
              >
                {it.action.label}
              </button>
            )}
            <button
              type="button"
              className="btn btn-ghost btn-sm toast-dismiss"
              onClick={() => dismiss(it.id)}
              aria-label="Dismiss notification"
            >
              <X size={14} strokeWidth={1.5} aria-hidden="true" />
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
