/** Shape and word, never colour alone: filled diamond, open triangle, square, circle. */
const SHAPE = {
  critical: (
    <>
      <path d="M8 1 15 8 8 15 1 8Z" fill="var(--ember)" />
      <path d="M8 4.5v4M8 10.4v1.2" stroke="#0A0A0C" strokeWidth="1.7" />
    </>
  ),
  high: <path d="M8 1.8 15 14H1Z" fill="none" stroke="var(--ember)" strokeWidth="2" />,
  medium: <rect x="2.5" y="2.5" width="11" height="11" fill="none" stroke="var(--amber)" strokeWidth="2" />,
  low: <circle cx="8" cy="8" r="4.5" fill="none" stroke="var(--ink-muted)" strokeWidth="2" />,
};

export function Severity({ level, word = true }: { level: string; word?: boolean }) {
  const k = (level.toLowerCase() in SHAPE ? level.toLowerCase() : 'low') as keyof typeof SHAPE;
  const name = k[0].toUpperCase() + k.slice(1);
  return (
    <span className="sev">
      <svg viewBox="0 0 16 16" width="15" height="15" aria-hidden="true">
        {SHAPE[k]}
      </svg>
      <span className={word ? undefined : 'sr-only'}>{name}</span>
    </span>
  );
}
