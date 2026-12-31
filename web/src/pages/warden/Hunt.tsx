import { Search, X } from 'lucide-react';
import { useState } from 'react';
import { ActionMenu, type MenuAction } from '../../components/ActionMenu';
import { nameOf } from '../../lib/device';
import { formatBytes, formatUnixTime } from '../../lib/format';
import { useDevices } from '../../lib/live';
import { useOpenDevice } from '../../lib/openDevice';
import { useLoad } from '../../lib/useLoad';

type Kind = 'flows' | 'dns' | 'tls' | 'http' | 'smb';
const KINDS: Array<[Kind, string]> = [['flows', 'Connections'], ['dns', 'DNS'], ['tls', 'TLS'], ['http', 'HTTP'], ['smb', 'File shares']];
const READY: Array<[string, string, Kind]> = [
  ['Large uploads', 'bytes>1MB and dir:outbound', 'flows'],
  ['Known bad addresses', 'ti:true', 'flows'],
  ['Generated names', 'dga:true', 'dns'],
  ['Failed requests', 'status>=400', 'http'],
  ['Remote access', 'port:22 or port:3389 or port:5900', 'flows'],
];

/* The engine sends different fields for each kind; all are optional. */
interface Item {
  ts?: number; last_seen?: number; src_ip: string; src_port?: number; dst_ip?: string; dst_port?: number; proto?: number; direction?: string; packets?: number; bytes?: number; source?: string;
  process_name?: string; ti_hit?: boolean; query?: string; qtype?: string; rcode?: string; answers?: string; min_ttl?: number; dga_suspect?: boolean; sni?: string; ja3?: string; ja4?: string; ja3s?: string;
  ja4s?: string; ja4x?: string; ja4h?: string; cert_note?: string; method?: string; host?: string; uri?: string; user_agent?: string; status_code?: number; service?: string; detail?: string;
}
interface Trail {
  kind: string;
  value: string;
  hosts: Array<{ host_ip: string; first_seen: number; last_seen: number; hit_count: number; total_bytes: number; protocols: string; sample_detail: string }>;
}

function describe(kind: Kind, r: Item): [what: string, more: string] {
  const join = (...x: Array<string | false | undefined>) => x.filter(Boolean).join(', ');
  if (kind === 'dns') return [r.query || r.detail || '', join(r.qtype, r.rcode, r.answers, r.min_ttl ? `kept ${r.min_ttl} s` : '')];
  if (kind === 'tls') return [r.sni || r.detail || 'No name sent', join(r.cert_note, r.ja4 && `JA4 ${r.ja4}`, r.ja4s && `JA4S ${r.ja4s}`, r.ja4x && `JA4X ${r.ja4x}`, !r.ja4 && r.ja3 && `JA3 ${r.ja3}`, r.ja3s && `JA3S ${r.ja3s}`)];
  if (kind === 'http') return [join(r.method) ? `${r.method} ${r.host ?? ''}${r.uri ?? ''}` : r.detail || '', join(r.status_code ? `answer ${r.status_code}` : '', r.user_agent, r.ja4h && `JA4H ${r.ja4h}`)];
  if (kind === 'smb') return [r.detail || '', r.service || ''];
  return [r.detail || `${formatBytes(r.bytes ?? 0)}, ${r.packets ?? 0} packets`, join(r.process_name, r.source && `seen by ${r.source.replace(':', ' ')}`)];
}

/** Questions to everything the network said, today or in the archive. */
export function Hunt({ query, onQuery }: { query: string; onQuery: (q: string) => void }) {
  const devices = useDevices(), open = useOpenDevice();
  const [kind, setKind] = useState<Kind>('flows');
  const [text, setText] = useState(query);
  const [days, setDays] = useState(0);
  const [trail, setTrail] = useState<{ kind: string; value: string } | null>(null);
  const [known, setKnown] = useState(query);
  if (known !== query) {
    setKnown(query);
    setText(query);
  }
  const p = new URLSearchParams({ type: kind, limit: '300' });
  if (query) p.set('q', query);
  if (days) {
    p.set('archive', '1');
    p.set('days', String(days));
  }
  const log = useLoad<{ counts: Record<Kind, number>; items: Item[] }>(`/api/warden/traffic-log?${p}`, { every: days ? 0 : 10 });
  const where = useLoad<Trail>(trail ? `/api/warden/traffic-log/pivot?${new URLSearchParams({ kind: trail.kind, value: trail.value, days: String(days || 7) })}` : '');
  const who = (ip?: string) => {
    const d = ip ? devices.byIp.get(ip) : undefined;
    return d ? (
      <button type="button" className="link" onClick={() => open(d.ip)} title={ip}>
        {nameOf(d)}
      </button>
    ) : (
      ip
    );
  };
  const follow = (r: Item): MenuAction[] => {
    const name = r.query || r.sni || r.host, print = r.ja4 || r.ja4h;
    return [
      ...(name ? [{ label: `Who else asks for ${name}`, onClick: () => setTrail({ kind: 'domain', value: name }) }] : []),
      ...(print ? [{ label: 'Who else has this fingerprint', onClick: () => setTrail({ kind: 'ja4', value: print }) }] : []),
      ...(r.dst_ip ? [{ label: `Who else talks to ${r.dst_ip}`, onClick: () => setTrail({ kind: 'ip', value: r.dst_ip! }) }] : []),
      { label: `Only ${r.src_ip}`, onClick: () => onQuery(`ip:${r.src_ip}`) },
    ];
  };

  return (
    <div className="ward-scroll hunt">
      <form
        className="hunt-ask"
        onSubmit={(e) => {
          e.preventDefault();
          onQuery(text.trim());
        }}
      >
        <label className="dash-search">
          <Search size={15} aria-hidden="true" />
          <input value={text} onChange={(e) => setText(e.target.value)} placeholder="ip:10.0.0.5 and bytes>5MB and not domain:*.microsoft.com" aria-label="Question" spellCheck={false} />
        </label>
        <button type="submit" className="btn btn-white">
          Search
        </button>
        <div className="seg" role="group" aria-label="Time">
          {([[0, 'Now'], [7, '7 days'], [30, '30 days']] as const).map(([d, t]) => (
            <button key={d} type="button" aria-pressed={days === d} onClick={() => setDays(d)}>
              {t}
            </button>
          ))}
        </div>
      </form>
      <div className="dash-chips">
        {READY.map(([name, q, k]) => (
          <button
            key={q}
            type="button"
            className="fchip"
            aria-pressed={query === q}
            title={q}
            onClick={() => {
              setKind(k);
              onQuery(query === q ? '' : q);
            }}
          >
            {name}
          </button>
        ))}
        <details className="hunt-help">
          <summary>Words you can use</summary>
          <p>
            <code>ip src_ip dst_ip port proto dir</code> <code>bytes packets</code> <code>domain ja3 ja4</code> <code>status proc source</code> <code>ti:true dga:true</code>, joined with <code>and or not ( )</code>. <code>*</code> stands for anything, sizes can be written as <code>5MB</code>, directions are <code>inbound outbound lateral</code>.
          </p>
        </details>
      </div>

      {trail && (
        <section className="trail" aria-label="Who else">
          <header>
            <h3>
              {trail.kind === 'ja4' ? 'Devices with the same fingerprint' : `Devices that know ${trail.value}`}, {days || 7} days
            </h3>
            <button type="button" className="btn btn-icon btn-ghost" onClick={() => setTrail(null)} aria-label="Close">
              <X size={15} aria-hidden="true" />
            </button>
          </header>
          {where.data?.hosts.map((h) => (
            <p key={h.host_ip} className="dv-line">
              <span>
                <b>{who(h.host_ip)}</b> <small>{h.sample_detail}</small>
              </span>
              <span>
                {h.hit_count} times, {formatBytes(h.total_bytes)}, {h.protocols}
              </span>
              <span>since {formatUnixTime(h.first_seen)}</span>
            </p>
          ))}
          {where.data && !where.data.hosts.length && <p className="dv-note">No device.</p>}
          {where.error && <p className="dv-note" role="alert">{where.error}</p>}
        </section>
      )}

      <div className="dash-chips" role="group" aria-label="Kind">
        {KINDS.map(([k, name]) => (
          <button key={k} type="button" className="fchip" aria-pressed={kind === k} onClick={() => setKind(k)}>
            {name} {!days && <span>{log.data?.counts[k] ?? ''}</span>}
          </button>
        ))}
      </div>
      {log.error && !log.data ? (
        <p className="dv-note" role="alert">The records did not load. {log.error}</p>
      ) : log.data && !log.data.items.length ? (
        <p className="dv-note">{query ? 'Nothing matches. Try another kind or a longer time.' : days ? 'The archive has none of this kind.' : 'None recorded yet. Records come from watched traffic, agents and routers.'}</p>
      ) : (
        <div className="tablebox">
          <table className="tbl">
            <thead>
              <tr>
                <th>Time</th>
                <th>From</th>
                <th>To</th>
                <th>What</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {(log.data?.items ?? []).map((r, i) => {
                const [what, more] = describe(kind, r);
                return (
                  <tr key={i}>
                    <td>{formatUnixTime(r.last_seen || r.ts || 0)}</td>
                    <td>{who(r.src_ip)}</td>
                    <td>
                      {who(r.dst_ip)}
                      {r.dst_port ? <small>port {r.dst_port}</small> : null}
                    </td>
                    <td className="hunt-what">
                      {what}
                      {(r.ti_hit || r.dga_suspect) && <b className="tag">{r.ti_hit ? 'Known bad' : 'Generated name'}</b>}
                      {more && <small>{more}</small>}
                    </td>
                    <td><ActionMenu label="Follow this trail" items={follow(r)} /></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {(log.data?.items.length ?? 0) >= 300 && <p className="dv-note">The newest 300. Ask more precisely to see others.</p>}
    </div>
  );
}
