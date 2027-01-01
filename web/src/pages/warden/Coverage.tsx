import { useMemo } from 'react';
import { Severity } from '../../components/Severity';
import { StateView } from '../../components/State';
import { LEVELS, isClosed, levelOf } from '../../lib/incidents';
import type { WardenAlert, WardenMitreHeatmapResponse } from '../../lib/types';
import { useLoad } from '../../lib/useLoad';

const WORD: Record<string, string> = { STRONG: 'Covered', PARTIAL: 'Partly covered', BLIND_SPOT: 'Not covered' };
const SHOWN = 5;

/** What WARDEN could notice at all, and what it did notice. An honest "not covered" is worth more than a green grid. */
export function Coverage({ alerts, onTactic, onAlert }: { alerts: WardenAlert[]; onTactic: (name: string) => void; onAlert: (seq: number) => void }) {
  const r = useLoad<WardenMitreHeatmapResponse>('/api/warden/mitre-heatmap', { on: ['alerts_updated'], gap: 10 });
  /* tactic -> rule -> its newest open alert and how many there are */
  const seen = useMemo(() => {
    const out = new Map<string, Map<string, { a: WardenAlert; n: number }>>();
    for (const a of [...alerts].sort((x, y) => y.seq - x.seq)) {
      if (isClosed(a)) continue;
      const t = out.get(a.mitre_tactic) ?? new Map<string, { a: WardenAlert; n: number }>(), had = t.get(a.sig_name);
      t.set(a.sig_name, had ? { a: had.a, n: had.n + 1 } : { a, n: 1 });
      out.set(a.mitre_tactic, t);
    }
    return out;
  }, [alerts]);
  if (r.error && !r.data) return <StateView kind="error" title="ATT&CK did not load">{r.error}</StateView>;
  const d = r.data, none = [...(seen.get('')?.values() ?? [])];
  if (!d) return null;
  return (
    <div className="ward-scroll">
      <p className="secondary ward-lead">
        WARDEN has rules for {d.covered_tactics} of the {d.total_tactics} tactics of ATT&CK, for {d.strong_tactics} of them three or more. It has none for the other {d.blind_spots}. Below each tactic: the open alerts.
      </p>
      <ol className="tactics">
        {d.tactics.map((t) => {
          const hits = [...(seen.get(t.name)?.values() ?? [])].sort((x, y) => LEVELS.indexOf(levelOf(x.a)) - LEVELS.indexOf(levelOf(y.a)) || y.n - x.n), open = hits.reduce((n, h) => n + h.n, 0);
          return (
            <li key={t.id} data-cover={t.coverage}>
              <div>
                <span className="tactic-state">
                  <i aria-hidden="true" />
                  {WORD[t.coverage] ?? t.coverage}
                </span>
                <h3>{t.name}</h3>
                <p className="secondary">
                  {t.total_rules} rule{t.total_rules === 1 ? '' : 's'}
                  {t.ext_rules > 0 && `, ${t.ext_rules} of them loaded`}
                </p>
              </div>
              {hits.slice(0, SHOWN).map(({ a, n }) => (
                <button key={a.sig_name} type="button" className="tactic-hit" onClick={() => onAlert(a.seq)} title={`${[a.sig_name, a.mitre_id].filter(Boolean).join(', ')}. Open the newest`}>
                  <Severity level={levelOf(a)} word={false} />
                  <span>
                    {a.sig_name}
                    <small>
                      {[a.mitre_id, n > 1 && `${n} times`].filter(Boolean).join(', ')}
                    </small>
                  </span>
                </button>
              ))}
              {open > 0 && (
                <button type="button" className="link tactic-all" onClick={() => onTactic(t.name)}>
                  {open === 1 ? 'Show it in the inbox' : `Show all ${open}`}
                </button>
              )}
            </li>
          );
        })}
      </ol>
      {none.length > 0 && (
        <p className="secondary ward-lead">
          Open alerts that fit no tactic: {none.map(({ a, n }) => (n > 1 ? `${a.sig_name} (${n})` : a.sig_name)).join(', ')}.
        </p>
      )}
    </div>
  );
}
