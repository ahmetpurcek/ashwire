import { Eye, EyeOff } from 'lucide-react';
import { useState, type InputHTMLAttributes } from 'react';

/** A password that can be shown, and that says when Caps Lock is on. */
export function PasswordInput({ label, hint, ...rest }: { label: string; hint?: string } & InputHTMLAttributes<HTMLInputElement> & { id: string }) {
  const [shown, setShown] = useState(false), [caps, setCaps] = useState(false);
  return (
    <div className="field">
      <label className="field-label" htmlFor={rest.id}>
        {label}
      </label>
      <div className="secret">
        <input
          {...rest}
          type={shown ? 'text' : 'password'}
          className="input"
          onKeyUp={(e) => setCaps(e.getModifierState('CapsLock'))}
          onBlur={() => setCaps(false)}
        />
        <button type="button" className="btn btn-ghost btn-icon" aria-label={shown ? 'Hide the password' : 'Show the password'} aria-pressed={shown} onClick={() => setShown(!shown)}>
          {shown ? <EyeOff size={16} aria-hidden="true" /> : <Eye size={16} aria-hidden="true" />}
        </button>
      </div>
      {caps ? (
        <span className="field-hint caps" role="status">
          Caps Lock is on
        </span>
      ) : (
        hint && <span className="field-hint">{hint}</span>
      )}
    </div>
  );
}
