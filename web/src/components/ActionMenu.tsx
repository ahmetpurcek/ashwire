import { useRef, useState, type ReactNode } from 'react';
import { MoreHorizontal } from 'lucide-react';

export interface MenuAction {
  label: string;
  icon?: ReactNode;
  onClick: () => void;
  danger?: boolean;
  disabled?: boolean;
  title?: string;
}

/** The less common actions of a row or a panel, behind one button. */
export function ActionMenu({ label, items }: { label: string; items: MenuAction[] }) {
  const btn = useRef<HTMLButtonElement>(null);
  const [open, setOpen] = useState(false);

  /* The popover lives in the browser's top layer, so a scrolling table cannot cut it off. */
  function place(el: HTMLDivElement | null) {
    if (!el || !btn.current || el.matches(':popover-open')) return;
    el.showPopover();
    const b = btn.current.getBoundingClientRect();
    const below = b.bottom + 4 + el.offsetHeight <= window.innerHeight;
    el.style.top = `${Math.max(4, below ? b.bottom + 4 : b.top - 4 - el.offsetHeight)}px`;
    el.style.left = `${Math.max(4, Math.min(b.right, window.innerWidth - 4) - el.offsetWidth)}px`;
    el.querySelector<HTMLButtonElement>('button:not(:disabled)')?.focus();
  }

  return (
    <>
      <button
        ref={btn}
        type="button"
        className="btn btn-sm btn-ghost action-menu-btn"
        aria-label={label}
        title={label}
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen(true)}
      >
        <MoreHorizontal size={16} strokeWidth={1.5} aria-hidden="true" />
      </button>
      {open && (
        <div
          ref={place}
          popover="auto"
          role="menu"
          className="action-menu"
          onToggle={(e) => {
            if (e.newState === 'closed') {
              setOpen(false);
              if (document.activeElement === document.body) btn.current?.focus();
            }
          }}
          onKeyDown={(e) => {
            if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
            e.preventDefault();
            const all = [...e.currentTarget.querySelectorAll<HTMLButtonElement>('button:not(:disabled)')];
            const i = all.indexOf(document.activeElement as HTMLButtonElement);
            all[(i + (e.key === 'ArrowDown' ? 1 : all.length - 1)) % all.length]?.focus();
          }}
        >
          {items.map((it) => (
            <button
              key={it.label}
              type="button"
              role="menuitem"
              className="action-menu-item"
              data-danger={it.danger || undefined}
              disabled={it.disabled}
              title={it.title}
              onClick={() => {
                setOpen(false);
                it.onClick();
              }}
            >
              {it.icon}
              {it.label}
            </button>
          ))}
        </div>
      )}
    </>
  );
}
