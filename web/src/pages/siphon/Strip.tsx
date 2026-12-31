import { ChevronLeft, ChevronRight } from 'lucide-react';
import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react';

/**
 * One row that is wider than its place. The wheel moves it, a drag with the mouse, a
 * finger, or the arrow that stands at an end while there is more behind it.
 */
export function Strip({ children, first }: { children: ReactNode; /** comes into view when it changes */ first: string }) {
  const box = useRef<HTMLDivElement>(null), [more, setMore] = useState({ left: false, right: false }), drag = useRef<{ x: number; from: number; moved: boolean } | null>(null);

  const see = useCallback(() => {
    const el = box.current!, left = el.scrollLeft > 4, right = el.scrollLeft + el.clientWidth < el.scrollWidth - 4;
    setMore((m) => (m.left === left && m.right === right ? m : { left, right }));
  }, []);
  useLayoutEffect(see);   /* devices come and go */
  useEffect(() => {
    const el = box.current!, wheel = (e: WheelEvent) => {
      if (e.ctrlKey || Math.abs(e.deltaX) > Math.abs(e.deltaY)) return;
      const before = el.scrollLeft;
      el.scrollLeft += e.deltaMode ? e.deltaY * 40 : e.deltaY;
      if (el.scrollLeft !== before) e.preventDefault();   /* at the end the page may go on */
    };
    const ro = new ResizeObserver(see);
    ro.observe(el);
    el.addEventListener('wheel', wheel, { passive: false });
    return () => {
      ro.disconnect();
      el.removeEventListener('wheel', wheel);
    };
  }, [see]);
  useEffect(() => {
    /* braces: a new Chrome returns a promise here, which React would take for the clean-up */
    box.current!.querySelector('[aria-pressed="true"]')?.scrollIntoView({ block: 'nearest', inline: 'center' });
  }, [first]);

  const go = (way: 1 | -1) => void box.current!.scrollBy({ left: way * box.current!.clientWidth * 0.75, behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
  const arrow = (way: 1 | -1) => (
    <button type="button" className="strip-more" data-way={way < 0 ? 'left' : 'right'} hidden={way < 0 ? !more.left : !more.right} tabIndex={-1} aria-label={way < 0 ? 'Devices before' : 'More devices'} title={way < 0 ? 'Devices before' : 'More devices'} onClick={() => go(way)}>
      {way < 0 ? <ChevronLeft size={17} aria-hidden="true" /> : <ChevronRight size={17} aria-hidden="true" />}
    </button>
  );

  return (
    <div
      ref={box}
      className="strip"
      onScroll={see}
      onPointerDown={(e) => {
        if (e.pointerType === 'mouse' && e.button === 0) drag.current = { x: e.clientX, from: box.current!.scrollLeft, moved: false };
      }}
      onPointerMove={(e) => {
        const d = drag.current;
        if (!d) return;
        if (!e.buttons) return void (drag.current = null);   /* let go outside */
        if (!d.moved && Math.abs(e.clientX - d.x) < 6) return;
        if (!d.moved) e.currentTarget.setPointerCapture(e.pointerId);
        d.moved = true;
        box.current!.scrollLeft = d.from - (e.clientX - d.x);
      }}
      onClickCapture={(e) => {
        /* the end of a drag is not a choice */
        if (drag.current?.moved) {
          e.preventDefault();
          e.stopPropagation();
        }
        drag.current = null;
      }}
      onDragStart={(e) => e.preventDefault()}
    >
      {arrow(-1)}
      {children}
      {arrow(1)}
    </div>
  );
}
