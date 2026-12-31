import { useRef, useState, type ReactNode } from 'react';

/** A button that opens a glass panel next to it. Closes by itself on a click elsewhere or Esc. */
export function Pop({ label, title, className = 'btn btn-sm', wide = 340, children }: { label: ReactNode; title?: string; className?: string; wide?: number; children: (close: () => void) => ReactNode }) {
  const btn = useRef<HTMLButtonElement>(null), pop = useRef<HTMLDivElement | null>(null), [open, setOpen] = useState(false);
  /* In the top layer, so no panel cuts it off. */
  const place = (el: HTMLDivElement | null) => {
    pop.current = el;
    if (!el || !btn.current || el.matches(':popover-open')) return;
    el.showPopover();
    const b = btn.current.getBoundingClientRect(), room = window.innerHeight - b.bottom - 16, above = room < 300 && b.top > room;
    el.style.left = `${Math.max(8, Math.min(b.left, window.innerWidth - el.offsetWidth - 8))}px`;
    if (above) el.style.bottom = `${window.innerHeight - b.top + 6}px`;
    else el.style.top = `${b.bottom + 6}px`;
    el.style.maxHeight = `${above ? b.top - 16 : room}px`;
  };
  return (
    <>
      <button ref={btn} type="button" className={className} title={title} aria-expanded={open} aria-haspopup="dialog" onClick={() => setOpen(!open)}>
        {label}
      </button>
      {open && (
        <div ref={place} popover="auto" className="pop" role="dialog" aria-label={title} style={{ width: wide }} onToggle={(e) => (e as unknown as ToggleEvent).newState === 'closed' && setOpen(false)}>
          {children(() => {
            pop.current?.hidePopover();
            setOpen(false);   /* the event comes later: a render in between would open it again */
          })}
        </div>
      )}
    </>
  );
}
