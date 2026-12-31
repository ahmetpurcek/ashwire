import { useEffect, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';

/** Puts the buttons of a tab into the head of the panel around it. */
export function HeadTools({ children }: { children: ReactNode }) {
  const [box, setBox] = useState<HTMLElement | null>(null);
  useEffect(() => setBox(document.getElementById('bench-tools')), []);
  return box && createPortal(children, box);
}
