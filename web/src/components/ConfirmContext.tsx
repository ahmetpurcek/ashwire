import { createContext, useCallback, useContext, useRef, useState, type ReactNode } from 'react';
import { ConfirmDialog } from './ConfirmDialog';

interface Question {
  title: string;
  description: string;
  confirmLabel: string;
  cancelLabel?: string;
  danger?: boolean;
}

const ConfirmContext = createContext<(q: Question) => Promise<boolean>>(async () => false);

/** `if (!(await confirm({ ... }))) return;` */
export const useConfirm = () => useContext(ConfirmContext);

export function ConfirmProvider({ children }: { children: ReactNode }) {
  const [question, setQuestion] = useState<Question | null>(null);
  const answerRef = useRef<((yes: boolean) => void) | null>(null);

  const confirm = useCallback(
    (q: Question) =>
      new Promise<boolean>((resolve) => {
        answerRef.current?.(false);
        answerRef.current = resolve;
        setQuestion(q);
      }),
    [],
  );

  function answer(yes: boolean) {
    answerRef.current?.(yes);
    answerRef.current = null;
    setQuestion(null);
  }

  return (
    <ConfirmContext.Provider value={confirm}>
      {children}
      <ConfirmDialog
        open={!!question}
        onOpenChange={(o) => !o && answer(false)}
        title={question?.title ?? ''}
        description={question?.description ?? ''}
        confirmLabel={question?.confirmLabel ?? ''}
        cancelLabel={question?.cancelLabel}
        danger={question?.danger}
        onConfirm={() => answer(true)}
      />
    </ConfirmContext.Provider>
  );
}

export const REDIRECT_RISK =
  'Their traffic passes through this machine by ARP redirection. If this machine is slow or stops suddenly, they can lose their connection for a while. Some switches block it, and it should only be used on a network you are allowed to manage.';

export function devicesText(n: number): string {
  return `${n} device${n === 1 ? '' : 's'}`;
}
