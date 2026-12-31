import * as Switch from '@radix-ui/react-switch';
import type { ReactNode } from 'react';

/** One thing that is on or off, and what that means. */
export function Toggle({ title, children, on, disabled, onChange }: { title: string; children?: ReactNode; on: boolean; disabled?: boolean; onChange: (on: boolean) => void }) {
  return (
    <label className="set-row">
      <span>
        <b>{title}</b>
        {children && <small>{children}</small>}
      </span>
      <Switch.Root className="switch-root" checked={on} disabled={disabled} onCheckedChange={onChange} aria-label={title}>
        <Switch.Thumb className="switch-thumb" />
      </Switch.Root>
    </label>
  );
}

/** One thing that is chosen among others. */
export function Pick({ name, title, side, on, disabled, onPick, children }: { name: string; title: string; side?: ReactNode; on: boolean; disabled?: boolean; onPick: () => void; children?: ReactNode }) {
  return (
    <label className="pick-row" data-off={disabled || undefined}>
      <input type="radio" name={name} checked={on} disabled={disabled} onChange={onPick} />
      <span>
        <b>{title}</b>
        {children && <small>{children}</small>}
      </span>
      {side && <span className="pick-side">{side}</span>}
    </label>
  );
}
