import { useEffect, useState } from 'react';
import { AlertTriangle, X } from 'lucide-react';
import type { RestoreReport } from '../lib/types';

const KEY = 'ashwire.restoreNoticeSeen';

/** Seconds without monitoring. The last sign of life is written every 30 s, so shorter gaps say nothing. */
export const restartGap = (r: RestoreReport) => {
  const gap = r.started_ts - r.last_alive_ts;
  return r.last_alive_ts && gap > 60 ? gap : 0;
};

function duration(sec: number): string {
  if (sec < 90) return `${sec} seconds`;
  if (sec < 10800) return `${Math.round(sec / 60)} minutes`;
  if (sec < 172800) return `${Math.round(sec / 3600)} hours`;
  return `${Math.round(sec / 86400)} days`;
}

function readSeen(): string[] {
  try {
    const v: unknown = JSON.parse(localStorage.getItem(KEY) || '[]');
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
  } catch {
    return [];   /* written by an earlier version */
  }
}

/**
 * Only for what somebody has to know or do: Ashwire stopped unexpectedly, or a protection did not
 * come back. A normal restart says nothing here. System health always has the whole report.
 */
export function RestoreNotice({ report, uptimeSec }: { report?: RestoreReport; uptimeSec: number }) {
  const [seen, setSeen] = useState(readSeen);
  const save = (keys: string[]) => {
    localStorage.setItem(KEY, JSON.stringify(keys));
    setSeen(keys);
  };

  const start = report?.started_ts ?? 0;
  /* Finding the network and hearing from the agents takes a moment after every start. */
  const settled = uptimeSec >= 90;
  const items = report?.items ?? [];
  const problems = items
    .filter((i) => i.state === 'failed' || (i.state === 'waiting' && settled))
    /* Something that waits, such as for another network, is told once and not after every start. */
    .map((i) => ({ ...i, key: i.state === 'failed' ? `${start}:${i.what}` : `waiting:${i.what}` }));

  /* What came back may be told again when it is missing another time. */
  const back = seen.filter((k) => items.some((i) => i.state === 'ok' && k === `waiting:${i.what}`)).join();
  useEffect(() => {
    if (back) save(seen.filter((k) => !back.split(',').includes(k)));
  }, [back]);

  if (!report || !report.last_alive_ts) return null;
  const crashKey = `${start}:crash`;
  const crash = !report.clean_stop && !seen.includes(crashKey);
  const open = problems.filter((p) => !seen.includes(p.key));
  if (!crash && !open.length) return null;

  const gap = restartGap(report);
  const off = crash ? items.filter((i) => i.state === 'off') : [];
  const time = (ts: number) => new Date(ts * 1000).toLocaleString('en-GB', { hour12: false });
  return (
    <div className={`callout restore-notice ${open.some((i) => i.state === 'failed') ? 'callout-danger' : 'callout-amber'}`} role="status">
      <AlertTriangle size={16} strokeWidth={1.6} aria-hidden="true" />
      <div className="restore-notice-body">
        <strong>{crash ? 'Ashwire stopped unexpectedly and was started again' : 'Not everything is back after the last start'}</strong>
        {crash && gap > 0 && (
          <div>
            Nothing was monitored for about {duration(gap)}: {time(report.last_alive_ts)} to {time(report.started_ts)}.
          </div>
        )}
        {open.length + off.length > 0 ? (
          <ul>
            {[...open, ...off].map((i) => (
              <li key={i.what}>
                <strong>{i.what}</strong>:{' '}
                {i.state === 'waiting' ? 'not back yet' : i.state === 'failed' && i.total > 1 ? `${i.done} of ${i.total} restored` : 'not restored'}
                {i.detail && ` (${i.detail})`}
              </li>
            ))}
          </ul>
        ) : (
          settled && <div>Everything that was switched on before is in force again.</div>
        )}
      </div>
      <button
        type="button"
        className="btn btn-ghost btn-icon"
        aria-label="Dismiss"
        onClick={() => save([...seen.filter((k) => k.startsWith('waiting:') || k.startsWith(`${start}:`)), ...(crash ? [crashKey] : []), ...open.map((p) => p.key)])}
      >
        <X size={14} aria-hidden="true" />
      </button>
    </div>
  );
}
