import { Copy } from 'lucide-react';
import { useCopy } from '../lib/sensors';

/** A command or a secret to take along. */
export function Code({ text, what }: { text: string; what: string }) {
  const copy = useCopy();
  return (
    <div className="code-copy">
      <pre tabIndex={0}>{text}</pre>
      <button type="button" className="btn btn-sm" onClick={() => void copy(text, what)}>
        <Copy size={14} aria-hidden="true" />
        Copy
      </button>
    </div>
  );
}

/** A short value in a line of text, copied by a click. */
export function Value({ text, what, show }: { text: string; what: string; show?: string }) {
  const copy = useCopy();
  return (
    <button type="button" className="value" title={`Copy: ${text}`} onClick={() => void copy(text, what)}>
      {show ?? text}
      <Copy size={13} aria-hidden="true" />
    </button>
  );
}
