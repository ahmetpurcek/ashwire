import { Suspense, lazy, useCallback, useEffect, useRef, useState } from 'react';
import { Setup } from '../gate/Setup';
import { SignIn } from '../gate/SignIn';
import type { AuthMe } from '../lib/types';
import type { Mood } from '../scene/ashCloud';
import { hasWebGL } from '../scene/webgl';
import { BrandMark } from './BrandMark';

const AuthScene = lazy(() => import('./AuthScene'));
const LEAVE_MS = 620;

/** The same ash as a drawing, for a browser without WebGL. */
function Drawing() {
  /* strewn by chance, thicker along two arms that wind around the ember */
  const specks: string[] = [], chance = (n: number) => Math.abs(Math.sin(n * 12.9898) * 43758.5453) % 1;
  for (let i = 0; i < 5200; i++) {
    const a = chance(i) * Math.PI * 2, r = 100 + 290 * chance(i + 0.37) ** 0.8;
    if (chance(i + 0.71) < (0.5 + 0.42 * Math.cos(2 * a + r / 55)) * (1.15 - r / 430)) specks.push(`M${(500 + Math.cos(a) * r).toFixed(1)} ${(500 + Math.sin(a) * r * 0.9).toFixed(1)}h.1`);
  }
  return (
    <svg className="gate-scene gate-drawing" viewBox="0 0 1000 1000" aria-hidden="true">
      <radialGradient id="gate-ember">
        <stop offset="0" stopColor="var(--kor)" />
        <stop offset="0.4" stopColor="var(--kor)" stopOpacity="0.5" />
        <stop offset="1" stopColor="var(--kor)" stopOpacity="0" />
      </radialGradient>
      <circle cx="500" cy="500" r="150" fill="url(#gate-ember)" stroke="none" />
      <path d={specks.join('')} />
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
