import { Suspense, lazy, useCallback, useEffect, useRef, useState } from 'react';
import { Setup } from '../gate/Setup';
import { SignIn } from '../gate/SignIn';
import type { AuthMe } from '../lib/types';
import type { Mood } from '../scene/emberShell';
import { hasWebGL } from '../scene/webgl';
import { BrandMark } from './BrandMark';

const AuthScene = lazy(() => import('./AuthScene'));
const LEAVE_MS = 620;

/** The same shell as a drawing, for a browser without WebGL: the plates on the near half of a ball. */
function Drawing() {
  const cuts: string[] = [], count = 92;
  for (let i = 0; i < count; i++) {
    const y = 1 - (2 * (i + 0.5)) / count, a = i * 2.39996, x = Math.cos(a) * Math.sqrt(1 - y * y), z = Math.sin(a) * Math.sqrt(1 - y * y);
    if (z < 0.12 || i % 13 === 4) continue;
    const far = Math.hypot(x, y) || 1, [ox, oy] = [x / far, y / far];
    /* a plate at the rim is seen from the side: it gets narrow towards the rim */
    const corner = (k: number) => {
      const c = (k / 6) * Math.PI * 2 + i, u = Math.cos(c) * 0.155 * z, v = Math.sin(c) * 0.155;
      return `${(500 + 300 * (x + ox * u - oy * v)).toFixed(1)} ${(500 - 300 * (y + oy * u + ox * v)).toFixed(1)}`;
    };
    cuts.push(`M${[0, 1, 2, 3, 4, 5].map(corner).join('L')}Z`);
  }
  return (
    <svg className="gate-scene gate-drawing" viewBox="0 0 1000 1000" aria-hidden="true">
      <radialGradient id="gate-ember">
        <stop offset="0" stopColor="var(--kor)" />
        <stop offset="0.4" stopColor="var(--kor)" stopOpacity="0.5" />
        <stop offset="1" stopColor="var(--kor)" stopOpacity="0" />
      </radialGradient>
      <circle cx="500" cy="500" r="330" fill="url(#gate-ember)" stroke="none" />
      <path d={cuts.join('')} />
      <ellipse cx="500" cy="500" rx="440" ry="470" />
      <ellipse cx="500" cy="500" rx="405" ry="425" />
    </svg>
  );
}

/** Everything before somebody is signed in: the first setup, or the sign-in form. */
export function AuthGate({ me, onAuthenticated }: { me: AuthMe; onAuthenticated: () => void }) {
  const [solid, setSolid] = useState(hasWebGL), [mood, setMoodNow] = useState<Mood>('rest'), [warmth, setWarmth] = useState(me.setup_required ? 0.22 : 0.8), [keys, setKeys] = useState(0);
  const card = useRef<HTMLDivElement>(null), [free, setFree] = useState<[number, number, number]>([0, 0, 0]), again = useRef(0);

  /* The sculpture stands in the middle of what the form leaves: beside it, or above it on a phone. */
  useEffect(() => {
    const fit = () => {
      const b = card.current?.getBoundingClientRect(), w = window.innerWidth;
      if (!b) return;
      setFree(w > 900 ? [Math.round(w * 0.08), Math.round(w - b.left), 0] : [0, 0, Math.max(0, Math.round(window.innerHeight - Math.max(230, b.top)))]);
    };
    const o = new ResizeObserver(fit);
    o.observe(card.current!);
    window.addEventListener('resize', fit);
    return () => {
      o.disconnect();
      window.removeEventListener('resize', fit);
    };
  }, []);

  const setMood = useCallback((m: Mood) => {
    window.clearTimeout(again.current);
    setMoodNow(m);
    if (m === 'refused') again.current = window.setTimeout(() => setMoodNow('rest'), 900);
  }, []);
  const onType = useCallback(() => setKeys((n) => n + 1), []);
  const onIn = useCallback(() => {
    const quiet = !solid || window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (!quiet) setMood('open');
    window.setTimeout(onAuthenticated, quiet ? 0 : LEAVE_MS);
  }, [solid, setMood, onAuthenticated]);

  const shared = { setMood, onType, onIn };
  return (
    <div className="gate" data-leaving={mood === 'open' || undefined}>
      {solid ? (
        <Suspense fallback={null}>
          <AuthScene mood={mood} warmth={warmth} keys={keys} free={free} onFail={() => setSolid(false)} />
        </Suspense>
      ) : (
        <Drawing />
      )}
      <div className="gate-brand">
        <BrandMark size={44} />
        <span>ASHWIRE</span>
      </div>
      <section className="gate-say" aria-label="About Ashwire">
        <p>Whatever moves on your network touches a wire.</p>
        <small>Ashwire finds every device, reports attacks, shows the traffic behind them and can cut a device off. It runs on this one computer.</small>
      </section>
      <main className="gate-side">
        <div className="gate-card" ref={card}>
          {me.setup_required ? <Setup {...shared} setWarmth={setWarmth} /> : <SignIn {...shared} demo={me.demo_mode} />}
        </div>
      </main>
    </div>
  );
}
