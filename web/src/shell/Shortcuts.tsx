import * as Dialog from '@radix-ui/react-dialog';
import * as Switch from '@radix-ui/react-switch';
import { X } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import type { NavKey } from '../App';
import { PAGES } from './pages';

const KEY = 'ashwire.singleKeys';
export const singleKeysOn = () => localStorage.getItem(KEY) !== 'off';

/** Keys that work on every screen. Single letters can be switched off (WCAG 2.1.4). */
export function useShortcuts(actions: { palette: () => void; help: () => void; go: (page: NavKey) => void; undo: () => void }) {
  const ref = useRef(actions);
  ref.current = actions;
  useEffect(() => {
    let g = 0;
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        ref.current.palette();
        return;
      }
      const el = e.target as HTMLElement;
      if (e.ctrlKey || e.metaKey || e.altKey || !singleKeysOn()) return;
      if (el.closest('input, textarea, select, [contenteditable="true"], [role="dialog"], [role="menu"], [role="listbox"]')) return;
      if (document.querySelector('[role="dialog"]')) return;
      const k = e.key.toLowerCase();
      if (Date.now() - g < 1200) {
        g = 0;
        const page = (Object.keys(PAGES) as NavKey[]).find((p) => PAGES[p].key === k);
        if (page) {
          e.preventDefault();
          e.stopImmediatePropagation();
          ref.current.go(page);
        }
        return;
      }
      if (k === 'g') g = Date.now();
      else if (e.key === '?') ref.current.help();
      else if (k === 'u') ref.current.undo();
      else return;
      e.preventDefault();
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, []);
}

export function ShortcutHelp({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const [on, setOn] = useState(singleKeysOn);
  const rows: Array<[string[], string]> = [
    [['Ctrl', 'K'], 'Find a device, alert or action'],
    [['?'], 'This list'],
    [['U'], 'Undo what ends next. Asks first'],
    [['Esc'], 'Close what is open'],
    [['J', 'K'], 'WARDEN: next and previous incident'],
    [['R', 'C'], 'WARDEN: reviewing, confirmed'],
    [['F', 'E'], 'WARDEN: false alarm, resolved'],
  ];
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="dialog-overlay" />
        <Dialog.Content className="dialog-content keys" aria-describedby={undefined}>
          <div className="dialog-header">
            <Dialog.Title asChild>
              <h2>Keyboard</h2>
            </Dialog.Title>
            <Dialog.Close asChild>
              <button type="button" className="btn btn-ghost btn-icon" aria-label="Close">
                <X size={15} aria-hidden="true" />
              </button>
            </Dialog.Close>
          </div>
          <div className="keys-cols">
            <dl>
              {rows.map(([k, what]) => (
                <div key={what}>
                  <dt>
                    {k.map((x) => (
                      <kbd key={x}>{x}</kbd>
                    ))}
                  </dt>
                  <dd>{what}</dd>
                </div>
              ))}
            </dl>
            <dl>
              {(Object.keys(PAGES) as NavKey[]).map((p) => (
                <div key={p}>
                  <dt>
                    <kbd>G</kbd>
                    <kbd>{PAGES[p].key.toUpperCase()}</kbd>
                  </dt>
                  <dd>{PAGES[p].name}</dd>
                </div>
              ))}
            </dl>
          </div>
          <label className="keys-switch">
            <Switch.Root
              className="switch-root"
              checked={on}
              onCheckedChange={(v) => {
                localStorage.setItem(KEY, v ? 'on' : 'off');
                setOn(v);
              }}
            >
              <Switch.Thumb className="switch-thumb" />
            </Switch.Root>
            Keys without Ctrl on this computer
          </label>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
