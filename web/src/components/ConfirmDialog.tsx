import * as Dialog from '@radix-ui/react-dialog';
import { AlertTriangle, X } from 'lucide-react';

interface ConfirmDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description?: string;
  effects?: string[];
  confirmLabel: string;
  cancelLabel?: string;
  danger?: boolean;
  busy?: boolean;
  onConfirm: () => void | Promise<void>;
}

export function ConfirmDialog({
  open,
  onOpenChange,
  title,
  description,
  effects,
  confirmLabel,
  cancelLabel = 'Cancel',
  danger = false,
  busy = false,
  onConfirm,
}: ConfirmDialogProps) {
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="dialog-overlay" />
        <Dialog.Content className="dialog-content" data-danger={danger} {...(description ? {} : { 'aria-describedby': undefined })}>
          <div className="dialog-header">
            <div className="dialog-title-row">
              {danger && <AlertTriangle size={17} strokeWidth={1.6} className="dialog-danger-icon" aria-hidden="true" />}
              <Dialog.Title asChild>
                <h2>{title}</h2>
              </Dialog.Title>
            </div>
            <Dialog.Close asChild>
              <button type="button" className="btn btn-ghost btn-icon" aria-label="Close">
                <X size={15} aria-hidden="true" />
              </button>
            </Dialog.Close>
          </div>
          {description && (
            <Dialog.Description asChild>
              <p className="dialog-desc">{description}</p>
            </Dialog.Description>
          )}
          {effects && (
            <ul className="dialog-effects">
              {effects.map((e) => (
                <li key={e}>{e}</li>
              ))}
            </ul>
          )}
          <div className="dialog-footer">
            <button type="button" className="btn btn-white" disabled={busy} onClick={onConfirm}>
              {busy ? 'Applying...' : confirmLabel}
            </button>
            <Dialog.Close asChild>
              <button type="button" className="btn" disabled={busy}>
                {cancelLabel}
              </button>
            </Dialog.Close>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
