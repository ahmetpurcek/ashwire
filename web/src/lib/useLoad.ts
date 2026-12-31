import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiError, api, onChanged } from './api';
import { ashWs } from './ws';

/**
 * Loads `path` and again when something that touches it changed: an event of the
 * server, a change made here, or `every` seconds. '' loads nothing. `gap`: under a
 * storm of events at most once in so many seconds.
 */
export function useLoad<T>(path: string, { on = [], every = 0, gap = 0 }: { on?: string[]; every?: number; gap?: number } = {}) {
  const [state, setState] = useState<{ path: string; data?: T; error?: string; status?: number }>({ path });
  const latest = useRef(0), last = useRef(0), events = on.join(' ');

  const load = useCallback(() => {
    if (!path) return;
    const n = ++latest.current;
    last.current = Date.now();
    api
      .get<T>(path)
      .then((data) => n === latest.current && setState({ path, data }))
      .catch((e) => {
        if (n !== latest.current) return;
        setState((p) => ({ path, data: p.path === path ? p.data : undefined, error: e instanceof Error ? e.message : 'No answer', status: e instanceof ApiError ? e.status : 0 }));
      });
  }, [path]);

  useEffect(() => {
    load();
    let timer = 0, due = 0;
    /* The earlier wish wins: a stream of events must not push back what a change here asked for. */
    const soon = (wait = 200) => {
      const at = Date.now() + wait;
      if (due && due <= at) return;
      window.clearTimeout(timer);
      due = at;
      timer = window.setTimeout(() => {
        due = 0;
        load();
      }, wait);
    };
    const offWs = ashWs.subscribe((ev) => events.split(' ').includes(ev.type) && soon(Math.max(200, last.current + gap * 1000 - Date.now())));
    const root = path.split(/[?]/)[0].split('/').slice(0, 3).join('/');
    const offChange = onChanged((p) => p.startsWith(root) && soon());
    const t = every ? window.setInterval(() => !document.hidden && load(), every * 1000) : 0;
    return () => {
      latest.current++;
      window.clearTimeout(timer);
      window.clearInterval(t);
      offWs();
      offChange();
    };
  }, [load, events, every, path, gap]);

  /* What belongs to another address must not be shown for this one. */
  const mine = state.path === path ? state : { path };
  return { data: mine.data as T | undefined, error: mine.error, status: mine.status, loading: Boolean(path) && !mine.data && !mine.error, reload: load };
}
