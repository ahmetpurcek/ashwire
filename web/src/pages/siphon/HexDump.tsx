import { memo } from 'react';

const WIDE = 16, col = (i: number) => i * 3 + (i > 7 ? 1 : 0);

/** Bytes as numbers and as text. `from` and `length` mark a part of them. */
export const HexDump = memo(function HexDump({ hex, from = -1, length = 0, onByte }: { hex: string; from?: number; length?: number; onByte?: (offset: number) => void }) {
  const n = Math.floor(hex.length / 2);
  if (!n) return <p className="secondary">No bytes were kept.</p>;
  return (
    <pre
      className="hex"
      tabIndex={0}
      aria-label={`${n} bytes`}
      onClick={(e) => {
        /* which byte: from the row and the width of one letter */
        const row = (e.target as HTMLElement).closest<HTMLElement>('[data-row]'), hx = row?.querySelector<HTMLElement>('.hex-n');
        if (!row || !hx || !onByte) return;
        const r = hx.getBoundingClientRect(), at = (e.clientX - r.left) / (r.width / (WIDE * 3)), i = Math.floor((at > 24 ? at - 1 : at) / 3);
        if (i >= 0 && i < WIDE) onByte(Number(row.dataset.row) + i);
      }}
    >
      {Array.from({ length: Math.ceil(n / WIDE) }, (_, r) => {
        const start = r * WIDE, count = Math.min(WIDE, n - start);
        let num = '', txt = '';
        for (let i = 0; i < count; i++) {
          const p = hex.slice((start + i) * 2, (start + i) * 2 + 2), c = parseInt(p, 16);
          num += (i === 8 ? ' ' : '') + p + (i < WIDE - 1 ? ' ' : '');
          txt += c > 31 && c < 127 ? String.fromCharCode(c) : '.';
        }
        num = num.padEnd(WIDE * 3);
        const a = Math.max(0, from - start), b = Math.min(count, from + length - start), mark = from >= 0 && b > a;
        return (
          <div key={r} data-row={start}>
            <span className="hex-o">{start.toString(16).padStart(4, '0')}</span>
            <span className="hex-n">
              {mark ? (
                <>
                  {num.slice(0, col(a))}
                  <mark>{num.slice(col(a), col(b - 1) + 2)}</mark>
                  {num.slice(col(b - 1) + 2)}
                </>
              ) : (
                num
              )}
            </span>
            <span>
              {mark ? (
                <>
                  {txt.slice(0, a)}
                  <mark>{txt.slice(a, b)}</mark>
                  {txt.slice(b)}
                </>
              ) : (
                txt
              )}
            </span>
          </div>
        );
      })}
    </pre>
  );
});
