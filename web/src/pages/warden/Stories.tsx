import { useLayoutEffect, useMemo, useRef, useState } from 'react';
import { SafeMarkdown } from '../../components/AiDrawer';
import { Severity } from '../../components/Severity';
import { StateView } from '../../components/State';
import { useToast } from '../../components/ToastContext';
import { api } from '../../lib/api';
import { nameOf } from '../../lib/device';
import { formatUnixTime } from '../../lib/format';
import { useDevices } from '../../lib/live';
import { useOpenDevice } from '../../lib/openDevice';
import type { WardenRiskyResponse, WardenStoryline, WardenStorylinesResponse } from '../../lib/types';
import { useLoad } from '../../lib/useLoad';

const STAGE = ['', 'looks around', 'breaks in or spreads', 'is controlled from outside or sends data out'];
const MIN_COL = 58, ROW = 44, TOP = 26;

/** What belongs together: alerts that share a device, told in the order they happened. */
export function Stories({ onShow, onAskAi }: { onShow: (ip: string) => void; onAskAi: (prompt: string) => void }) {
  const stories = useLoad<WardenStorylinesResponse>('/api/warden/storylines', { on: ['alerts_updated'], every: 60, gap: 5 });
  const pairs = useLoad<WardenRiskyResponse>('/api/warden/risky-devices', { on: ['alerts_updated'], every: 60, gap: 5 });
  const list = stories.data?.storylines ?? [];
  if (stories.error && !stories.data) return <StateView kind="error" title="The stories did not load">{stories.error}</StateView>;
  if (stories.data && !list.length) return <StateView kind="empty" title="No connected attack">Alerts that share a device are told here as one story. There are none now.</StateView>;
  return (
    <div className="ward-scroll">
      {list.map((s) => (
        <Story key={s.story_id} s={s} onShow={onShow} onAskAi={onAskAi} />
      ))}
      {(pairs.data?.incidents.length ?? 0) > 0 && <Pairs list={pairs.data!.incidents} onShow={onShow} />}
    </div>
  );
}

function Story({ s, onShow, onAskAi }: { s: WardenStoryline; onShow: (ip: string) => void; onAskAi: (prompt: string) => void }) {
  const devices = useDevices(), open = useOpenDevice(), { push } = useToast();
  const [at, setAt] = useState(-1);
  const [brief, setBrief] = useState<{ lang: string; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [room, setRoom] = useState(0);
  const draw = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const ro = new ResizeObserver(([e]) => setRoom(e.contentRect.width));
    ro.observe(draw.current!);
    return () => ro.disconnect();
  }, []);
  const name = (ip: string) => {
    const d = devices.byIp.get(ip);
    return d ? nameOf(d) : ip;
  };
  /* one line per device, in the order in which it comes into play; the attacker first */
  const rows = useMemo(() => [...new Set([s.root_attacker, ...s.hops.flatMap((h) => [h.src_ip, h.dst_ip])])], [s]);
  const y = (ip: string) => TOP + rows.indexOf(ip) * ROW + ROW / 2, COL = Math.max(MIN_COL, Math.min(150, Math.floor((room - 16) / Math.max(1, s.hops.length)))), w = Math.max(room, s.hops.length * COL + 16), h = TOP + rows.length * ROW;

  async function sumUp(lang: string) {
    setBusy(true);
    try {
      const r = await api.post<{ summary: string }>('/api/ai/summarize-story', { ip: s.root_attacker, lang, max_alerts: 50 });
      setBrief({ lang, text: r.summary });
    } catch (e) {
      push(e instanceof Error ? e.message : 'The summary did not work', 'error');
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="story" aria-label={`Story of ${name(s.root_attacker)}`}>
      <header>
        <Severity level={s.worst_severity} word={false} />
        <div>
          <h2>{name(s.root_attacker)} {STAGE[s.killchain] ?? ''}</h2>
          <p className="secondary">
            {s.alert_count} alerts, {s.host_count}
            {s.hosts_more && ' or more'} addresses, {s.tactic_count} ATT&CK tactics, up to {Math.round(s.max_score * 100)}% sure. From {formatUnixTime(s.first_seen)} to {formatUnixTime(s.last_seen)}.
          </p>
        </div>
        <div className="dv-buttons">
          <button type="button" className="btn btn-sm btn-white" onClick={() => onShow(s.root_attacker)}>
            Open the incident
          </button>
          <button type="button" className="btn btn-sm" disabled={busy} onClick={() => void sumUp('en')}>
            Sum up
          </button>
          <button type="button" className="btn btn-sm" disabled={busy} onClick={() => void sumUp('tr')} lang="tr">
            Özetle
          </button>
          <button type="button" className="btn btn-sm" onClick={() => onAskAi(`Explain this attack step by step and say what to do first. ${s.narrative}. Devices: ${s.hosts.join(', ')}. Steps: ${s.hops.map((x) => `${x.sig} from ${x.src_ip} to ${x.dst_ip}`).join('; ')}.`)}>
            Ask AI
          </button>
        </div>
      </header>
      {brief && (
        <div className="story-brief" lang={brief.lang}>
          <div>
            <SafeMarkdown text={brief.text} />
          </div>
          <button type="button" className="btn btn-sm" onClick={() => setBrief(null)}>
            Close
          </button>
        </div>
      )}
      <ol className="chain chain-wide" aria-label="How far it came, in the order of ATT&CK">
        {s.tactics.map((t) => (
          <li key={t} data-on="true">
            <span>{t}</span>
          </li>
        ))}
      </ol>
      <div className="story-map">
        <div className="story-names" style={{ paddingTop: TOP }}>
          {rows.map((ip) => (
            <button key={ip} type="button" className="link truncate" data-root={ip === s.root_attacker} onClick={() => (devices.byIp.has(ip) ? open(ip) : onShow(ip))} title={ip}>
              {name(ip)}
            </button>
          ))}
        </div>
        <div className="story-draw" ref={draw}>
          {/* The list below says the same in words. */}
          <svg width={w} height={h} aria-hidden="true">
            {rows.map((ip) => (
              <line key={ip} x1={0} x2={w} y1={y(ip)} y2={y(ip)} className="story-rail" />
            ))}
            {s.hops.map((x, i) => {
              const cx = i * COL + COL / 2, a = y(x.src_ip), b = y(x.dst_ip), dir = b > a ? 1 : -1;
              return (
                <g key={i} data-on={at === i} className="story-hop" onMouseEnter={() => setAt(i)} onMouseLeave={() => setAt(-1)}>
                  <rect x={i * COL} y={0} width={COL} height={h} />
                  <text x={cx} y={16}>{i + 1}</text>
                  {a !== b && (
                    <>
                      <line x1={cx} x2={cx} y1={a + dir * 9} y2={b - dir * 8} />
                      <path d={`M${cx - 5} ${b - dir * 9}L${cx + 5} ${b - dir * 9}L${cx} ${b - dir}Z`} />
                    </>
                  )}
                  <foreignObject x={cx - 8} y={a - 8} width={16} height={16}>
                    <Severity level={x.severity} word={false} />
                  </foreignObject>
                </g>
              );
            })}
          </svg>
        </div>
      </div>
      <ol className="story-steps">
        {s.hops.map((x, i) => (
          <li key={i} data-on={at === i} onMouseEnter={() => setAt(i)} onMouseLeave={() => setAt(-1)}>
            <span className="story-n">{i + 1}</span>
            <Severity level={x.severity} word={false} />
            <span>
              <b>{x.sig}</b>
              <small>
                {name(x.src_ip)} to {name(x.dst_ip)}. {x.tactic}, {x.mitre_id}
              </small>
            </span>
            <time>{formatUnixTime(x.ts)}</time>
          </li>
        ))}
      </ol>
    </section>
  );
}

function Pairs({ list, onShow }: { list: WardenRiskyResponse['incidents']; onShow: (ip: string) => void }) {
  const devices = useDevices();
  const name = (ip: string) => {
    const d = devices.byIp.get(ip);
    return d ? nameOf(d) : ip;
  };
  return (
    <section>
      <header className="ward-head">
        <h2>Who against whom</h2>
      </header>
      <div className="tablebox">
        <table className="tbl">
          <thead>
            <tr>
              <th>Severity</th>
              <th>Attacker</th>
              <th>Target</th>
              <th>Alerts</th>
              <th>How far</th>
              <th>Last</th>
            </tr>
          </thead>
          <tbody>
            {list.map((p) => (
              <tr key={`${p.attacker_ip}-${p.victim_ip}`}>
                <td><Severity level={p.worst_severity} /></td>
                <td>
                  <button type="button" className="link" onClick={() => onShow(p.attacker_ip)}>{name(p.attacker_ip)}</button>
                </td>
                <td>{name(p.victim_ip)}</td>
                <td>{p.alert_count}</td>
                <td>{(STAGE[p.killchain] ?? '').replace(/^./, (c) => c.toUpperCase())}</td>
                <td>{p.last_sig}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
