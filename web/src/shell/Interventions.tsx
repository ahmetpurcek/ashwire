import * as Dialog from '@radix-ui/react-dialog';
import { Undo2, X } from 'lucide-react';
import { useEffect, useState } from 'react';
import { useDeviceActions } from '../lib/actions';
import { serverNow } from '../lib/api';
import type { Intervention } from '../lib/live';

/** Time left, by the clock of the server that ends it. */
export function Left({ until }: { until: number }) {
  const [now, setNow] = useState(serverNow);
  useEffect(() => {
    const t = window.setInterval(() => setNow(serverNow()), 1000);
    return () => window.clearInterval(t);
  }, []);
  if (!until) return null;
  const s = Math.max(0, Math.round(until - now)), h = Math.floor(s / 3600), pad = (n: number) => String(n).padStart(2, '0');
  return (
    <span className="iv-left" title="Ends by itself">
      {h ? `${h}:${pad(Math.floor((s % 3600) / 60))}` : Math.floor(s / 60)}:{pad(s % 60)}
      <span className="sr-only"> left</span>
    </span>
  );
}

/** What Ashwire is doing to devices now. On every screen, with the way back next to it. */
export function Interventions({
  items,
  isAdmin,
  offline,
  listOpen,
  onList,
}: {
  items: Intervention[];
  isAdmin: boolean;
  offline: boolean;
  listOpen: boolean;
  onList: (open: boolean) => void;
}) {
  const { undo, keepBlocked, undoAll } = useDeviceActions();
  const byAegis = items.filter((i) => i.eventId).length;
  if (!items.length && !listOpen) return null;

  const undoButton = (i: Intervention) =>
    isAdmin && (
      <button type="button" className="btn btn-sm btn-white" disabled={offline} onClick={() => undo(i)} aria-label={`Undo: ${i.name} ${i.what}`}>
        <Undo2 size={14} strokeWidth={2} aria-hidden="true" />
        Undo
      </button>
    );

  return (
    <>
      {items.length > 0 && <section className="iv-strip glass" aria-label="Running now">
        {items.slice(0, 2).map((i) => (
          <div key={i.key} className="iv">
            <span className="iv-text" title={i.why}>
              <strong>{i.name}</strong> {i.what}
            </span>
            <Left until={i.until} />
            {undoButton(i)}
          </div>
        ))}
        <button type="button" className="btn btn-ghost btn-sm iv-more" onClick={() => onList(true)}>
          {items.length > 2 ? `${items.length - 2} more` : 'Details'}
        </button>
      </section>}

      <Dialog.Root open={listOpen} onOpenChange={onList}>
        <Dialog.Portal>
          <Dialog.Overlay className="dialog-overlay" />
          <Dialog.Content className="dialog-content iv-list" aria-describedby={undefined}>
            <div className="dialog-header">
              <Dialog.Title asChild>
                <h2>Running now</h2>
              </Dialog.Title>
              <Dialog.Close asChild>
                <button type="button" className="btn btn-ghost btn-icon" aria-label="Close">
                  <X size={15} aria-hidden="true" />
                </button>
              </Dialog.Close>
            </div>
            {items.length === 0 && <p className="dialog-desc">Nothing is blocked or limited at the moment.</p>}
            {items.map((i) => (
              <div key={i.key} className="iv-row">
                <div>
                  <strong>{i.name}</strong> {i.what}
                  <small>
                    {i.ip}
                    {i.why && `. ${i.why}`}
                  </small>
                </div>
                <Left until={i.until} />
                {isAdmin && i.cut && i.eventId !== undefined && i.until > 0 && (
                  <button type="button" className="btn btn-sm" disabled={offline} onClick={() => keepBlocked(i)}>
                    Keep blocked
                  </button>
                )}
                {undoButton(i)}
              </div>
            ))}
            {!isAdmin && items.length > 0 && <p className="dialog-desc">Only an admin can undo these.</p>}
            {isAdmin && byAegis > 1 && (
              <div className="dialog-footer">
                <button type="button" className="btn" disabled={offline} onClick={() => undoAll(byAegis)}>
                  Undo everything by AEGIS
                </button>
              </div>
            )}
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </>
  );
}
