import { useEffect, useRef } from 'react';
import { Stage } from '../scene/stage';
import { EmberShell, type Mood } from '../scene/emberShell';

/** The ember in its shell behind the sign-in form. `keys` counts what was typed, `free` is the part of the window that the form leaves. */
export default function AuthScene({ mood, warmth, keys, free, onFail }: { mood: Mood; warmth: number; keys: number; free: [left: number, right: number, bottom: number]; onFail: () => void }) {
  const box = useRef<HTMLDivElement>(null), net = useRef<{ stage: Stage; view: EmberShell } | null>(null), typed = useRef(keys);
  const [left, right, bottom] = free;

  useEffect(() => {
    let stage: Stage;
    try {
      stage = new Stage(box.current!, box.current!, true);
    } catch {
      onFail();
      return;
    }
    stage.setFree(left, right, 0, bottom);
    const view = new EmberShell(stage, warmth);
    net.current = { stage, view };
    
    stage.start();
    return () => {
      net.current = null;
      view.dispose();
      stage.dispose();
    };
  }, []);   // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => net.current?.stage.setFree(left, right, 0, bottom), [left, right, bottom]);
  useEffect(() => net.current?.view.setBase(warmth), [warmth]);
  useEffect(() => net.current?.view.setMood(mood), [mood]);
  useEffect(() => {
    if (keys !== typed.current) net.current?.view.knock();
    typed.current = keys;
  }, [keys]);

  return <div ref={box} className="gate-scene" aria-hidden="true" />;
}
