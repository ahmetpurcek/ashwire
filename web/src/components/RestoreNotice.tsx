import { useState } from 'react';
import { AlertTriangle, X } from 'lucide-react';
import type { RestoreReport } from '../lib/types';

const KEY = 'ashwire.restoreNoticeSeen';

function duration(sec: number): string {
  if (sec < 90) return `${sec} seconds`;
  if (sec < 10800) return `${Math.round(sec / 60)} minutes`;
  if (sec < 172800) return `${Math.round(sec / 3600)} hours`;
  return `${Math.round(sec / 86400)} days`;
}

/** Shown after a restart that left a gap in monitoring or did not bring everything back. */
export function RestoreNotice({ report, uptimeSec }: { report?: RestoreReport; uptimeSec: number }) {
  const [seen, setSeen] = useState(() => localStorage.getItem(KEY) || '');
  if (!report || !report.last_alive_ts) return null;

  /* Finding the network and hearing from the agents takes a moment after every start. */
  const open = report.items.filter((i) => i.state !== 'ok' && !(i.state === 'waiting' && uptimeSec < 90));
  const gap = Math.max(0, report.started_ts - report.last_alive_ts);
  /* The last sign of life is written every 30 s, so shorter gaps say nothing. */
  const longGap = gap > 60;
  const failed = open.some((i) => i.state === 'failed');
  if (!open.length && !longGap && report.clean_stop) return null;

  /* A dismissed notice returns when its content changes. */
  const id = `${report.started_ts}:${open.map((i) => `${i.what}=${i.state}`).join(',')}`;
  if (seen === id) return null;

  const time = (ts: number) => new Date(ts * 1000).toLocaleString('en-GB', { hour12: false });
  return (
    <div className={`callout restore-notice ${failed ? 'callout-danger' : 'callout-amber'}`} role="status">
      <AlertTriangle size={16} strokeWidth={1.6} aria-hidden="true" />
      <div className="restore-notice-body">
        <strong>
          {report.clean_stop ? 'Ashwire was restarted' : 'Ashwire stopped unexpectedly and was started again'}
        </strong>
        {longGap && (
          <div>
            Nothing was monitored for about {duration(gap)}: {time(report.last_alive_ts)} to {time(report.started_ts)}.
          </div>
        )}
        {open.length > 0 ? (
          <ul>
            {open.map((i) => (
              <li key={i.what}>
                <strong>{i.what}</strong>:{' '}
                {i.state === 'waiting' ? 'not back yet' : i.total > 1 ? `${i.done} of ${i.total} restored` : 'not restored'}
                {i.detail && ` (${i.detail})`}
              </li>
            ))}
          </ul>
        ) : (
          <div>Everything that was switched on before is in force again.</div>
        )}
      </div>
      <button
        type="button"
        className="btn btn-ghost btn-icon"
        aria-label="Dismiss"
        onClick={() => {
          localStorage.setItem(KEY, id);
          setSeen(id);
        }}
      >
        <X size={14} aria-hidden="true" />
      </button>
    </div>
  );
}
