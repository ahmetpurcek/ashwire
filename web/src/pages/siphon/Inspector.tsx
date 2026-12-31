import { ArrowRight, ChevronDown, ChevronUp, X } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { nameOf, pictureOf } from '../../lib/device';
import { useDevices } from '../../lib/live';
import { clock, streamParam } from '../../lib/packets';
import { CLEAR, LAYER, LOCKED, TERM, plain } from '../../lib/plain';
import type { SiphonPacketDetail, SiphonPacketSummary } from '../../lib/types';
import { useLoad } from '../../lib/useLoad';
import { HexDump } from './HexDump';
import { DEED } from './PacketList';

/** The part of a packet a person can read, or nothing when it is not text. */
function textOf(p: SiphonPacketDetail): string {
  const last = p.layers[p.layers.length - 1];
  if (!last || !CLEAR.has(p.protocol) || ['DNS', 'mDNS', 'LLMNR', 'DHCP', 'NetBIOS', 'SNMP', 'Modbus'].includes(p.protocol)) return '';
  let s = '', bad = 0, n = 0;
  for (let i = last.offset * 2; i + 1 < p.raw_hex.length; i += 2, n++) {
    const c = parseInt(p.raw_hex.slice(i, i + 2), 16);
    if (c === 10 || c === 9 || (c > 31 && c < 127)) s += String.fromCharCode(c);
    else if (c !== 13) {
      s += '.';
      bad++;
    }
  }
  return n && bad / n < 0.15 ? s.trim() : '';
}

/** The chosen packet: what it does in one sentence, who and what, and under it every field and byte. */
export function Inspector({ num, near, name, layer, onLayer: setLayer, onStep, onFollow, onConnection, onClose }: {
  num: number;
  /** the packets of the list, to walk through its conversation */
  near: SiphonPacketSummary[];
  name: (ip: string) => string;
  layer: number;
  onLayer: (i: number) => void;
  onStep: (num: number) => void;
  onFollow: (param: string) => void;
  onConnection: (a: string, b: string) => void;
  onClose: () => void;
}) {
  const r = useLoad<SiphonPacketDetail>(`/api/siphon/packets/${num}`), devices = useDevices();
  /* The buffer moves on; what was opened stays readable. */
  const [p, setP] = useState<SiphonPacketDetail | null>(null);
  const [hex, setHex] = useState(() => localStorage.getItem('ashwire.hex') === 'on');
  useEffect(() => {
    if (r.data) setP(r.data);
  }, [r.data]);
  const talk = useMemo(() => {
    const me = near.find((x) => x.num === num);
    if (!me) return [];
    const ends = (x: SiphonPacketSummary) => [`${x.src_ip} ${x.src_port}`, `${x.dst_ip} ${x.dst_port}`].sort().join();
    return near.filter((x) => ends(x) === ends(me)).map((x) => x.num);
  }, [near, num]);
  const at = talk.indexOf(num), lay = p?.layers[layer], tcp = p?.src_port && p.dst_port && p.layers.some((l) => l.name.startsWith('Transmission'));
  const row = near.find((x) => x.num === p?.num), said = p && plain({ ...p, domain: row?.domain ?? '', flags: row?.flags ?? '' }, (ip) => name(ip) || ip), Icon = said && DEED[said.deed], text = useMemo(() => (p ? textOf(p) : ''), [p]);

  const end = (ip: string, port: string, mac: string, title: string) => {
    const d = devices.byIp.get(ip), n = d ? nameOf(d) : name(ip) || ip;
    return (
      <div>
        {d ? <img className="dev-pic" src={pictureOf(d)} alt="" width={40} height={40} /> : <span className="dev-pic inbox-net" aria-hidden="true">www</span>}
        <span>
          <small>{title}</small>
          <b className="truncate" title={n}>
            {n}
          </b>
          <small>
            {n !== ip && ip}
            {port && `${n !== ip ? ', ' : ''}port ${port}`}
          </small>
          <small>{mac}</small>
        </span>
      </div>
    );
  };

  return (
    <section className="insp" aria-label={`Packet ${num}`}>
      <header className="bench-head">
        <h3>Packet {num}</h3>
        {talk.length > 1 && (
          <div className="insp-step" role="group" aria-label="In this conversation">
            <button type="button" className="btn btn-icon btn-ghost" disabled={at <= 0} onClick={() => onStep(talk[at - 1])} aria-label="Earlier in this conversation" title="Earlier in this conversation">
              <ChevronUp size={16} aria-hidden="true" />
            </button>
            <button type="button" className="btn btn-icon btn-ghost" disabled={at >= talk.length - 1} onClick={() => onStep(talk[at + 1])} aria-label="Later in this conversation" title="Later in this conversation">
              <ChevronDown size={16} aria-hidden="true" />
            </button>
            <small>
              {at + 1} of {talk.length} in this conversation
            </small>
          </div>
        )}
        <button type="button" className="btn btn-icon btn-ghost insp-close" onClick={onClose} aria-label="Close the packet" title="Close (Esc)">
          <X size={16} aria-hidden="true" />
        </button>
      </header>
      {r.error && p?.num !== num && <p className="dv-note insp-note" role="alert">{r.status === 404 ? 'This packet is no longer held. Newer ones took its place.' : r.error}</p>}
      {p && said && Icon && (
        <div className="insp-read">
          <h2>
            <Icon size={20} aria-hidden="true" />
            <span>{said.text}</span>
          </h2>
          <div className="insp-ends">
            {end(p.src_ip, p.src_port, p.src_mac, 'From')}
            <ArrowRight size={18} aria-hidden="true" />
            {end(p.dst_ip, p.dst_port, p.dst_mac, 'To')}
          </div>
          <dl className="insp-facts">
            <div>
              <dt>When</dt>
              <dd>{clock(p.ts)}</dd>
            </div>
            <div>
              <dt>Size</dt>
              <dd>{p.length} bytes</dd>
            </div>
            <div>
              <dt>Protocol</dt>
              <dd>{p.protocol}</dd>
            </div>
            {p.ttl > 0 && (
              <div title="How many more routers it may pass">
                <dt>TTL</dt>
                <dd>{p.ttl}</dd>
              </div>
            )}
          </dl>
          {LOCKED.has(p.protocol) ? <p className="secondary">The content is encrypted and cannot be read here.</p> : CLEAR.has(p.protocol) && <p className="secondary">Not encrypted: anybody on the way can read the content.</p>}
          {text && (
            <>
              <h4>Content</h4>
              <pre className="insp-text" tabIndex={0}>
                {text}
              </pre>
            </>
          )}
          <div className="tools-row">
            {tcp && (
              <button type="button" className="btn btn-sm btn-white" onClick={() => onFollow(streamParam({ ip_a: p.src_ip, port_a: p.src_port, ip_b: p.dst_ip, port_b: p.dst_port }))}>
                Read the whole conversation
              </button>
            )}
            <button type="button" className="btn btn-sm" onClick={() => onConnection(p.src_ip, p.dst_ip)}>
              Only these two
            </button>
            <button
              type="button"
              className="btn btn-sm"
              aria-pressed={hex}
              onClick={() => {
                localStorage.setItem('ashwire.hex', hex ? 'off' : 'on');
                setHex(!hex);
              }}
            >
              Hex dump
            </button>
          </div>
          {hex && <HexDump hex={p.raw_hex} from={lay?.offset ?? -1} length={lay?.length ?? 0} onByte={(b) => setLayer(p.layers.findIndex((l) => b >= l.offset && b < l.offset + l.length))} />}
          <h4>Every field, from the outside in</h4>
          <div className="layers">
            {p.layers.map((l, i) => (
              <div key={i} data-on={layer === i}>
                <button type="button" aria-expanded={layer === i} onClick={() => setLayer(layer === i ? -1 : i)}>
                  <span className="truncate">
                    <b>{LAYER[l.name] ?? l.name}</b> {LAYER[l.name] && l.name}
                  </span>
                  <small title={`From byte ${l.offset}`}>{l.length} B</small>
                </button>
                {layer === i && (
                  <>
                    <p className="layer-sum">{l.summary}</p>
                    {l.fields && (
                      <dl>
                        {l.fields
                          .split('\n')
                          .filter(Boolean)
                          .map((f, k) => {
                            const c = f.indexOf(': '), t = c > 0 ? f.slice(0, c) : '';
                            return (
                              <div key={k}>
                                <dt>{t}</dt>
                                <dd>
                                  {c > 0 ? f.slice(c + 2) : f}
                                  {TERM[t] && <small>{TERM[t]}</small>}
                                </dd>
                              </div>
                            );
                          })}
                      </dl>
                    )}
                  </>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
