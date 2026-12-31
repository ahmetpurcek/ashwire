import { X } from 'lucide-react';
import { useEffect, useState } from 'react';
import { clock, streamParam } from '../../lib/packets';
import type { SiphonPacketDetail } from '../../lib/types';
import { useLoad } from '../../lib/useLoad';
import { HexDump } from './HexDump';

/** The chosen packet under the list: its layers on the left, its bytes on the right. */
export function Inspector({ num, onFollow, onConnection, onClose }: { num: number; onFollow: (param: string) => void; onConnection: (a: string, b: string) => void; onClose: () => void }) {
  const r = useLoad<SiphonPacketDetail>(`/api/siphon/packets/${num}`);
  /* The buffer moves on; what was opened stays readable. */
  const [p, setP] = useState<SiphonPacketDetail | null>(null);
  const [layer, setLayer] = useState(0), [hex, setHex] = useState(() => localStorage.getItem('ashwire.hex') !== 'off');
  useEffect(() => {
    if (!r.data) return;
    setP(r.data);
    setLayer((l) => Math.min(l, r.data!.layers.length - 1));
  }, [r.data]);
  const lay = p?.layers[layer], tcp = p?.src_port && p.dst_port && p.layers.some((l) => l.name.startsWith('Transmission'));
  return (
    <section className="panel insp" aria-label={`Packet ${num}`}>
      <header className="bench-head">
        <h3>Packet {num}</h3>
        {p && (
          <p className="truncate secondary">
            {p.protocol}, {p.length} bytes{p.ttl > 0 && `, TTL ${p.ttl}`}, {clock(p.ts)}
            {p.src_mac && `, ${p.src_mac} → ${p.dst_mac}`}
          </p>
        )}
        <div className="tools-row">
          {tcp && (
            <button type="button" className="btn btn-sm btn-white" onClick={() => onFollow(streamParam({ ip_a: p.src_ip, port_a: p.src_port, ip_b: p.dst_ip, port_b: p.dst_port }))}>
              Follow stream
            </button>
          )}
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
          {p && (
            <button type="button" className="btn btn-sm" onClick={() => onConnection(p.src_ip, p.dst_ip)}>
              Filter connection
            </button>
          )}
          <button type="button" className="btn btn-icon btn-ghost" onClick={onClose} aria-label="Close the packet" title="Close (Esc)">
            <X size={15} aria-hidden="true" />
          </button>
        </div>
      </header>
      {r.error && p?.num !== num && <p className="dv-note insp-note" role="alert">{r.status === 404 ? 'This packet is no longer held. Newer ones took its place.' : r.error}</p>}
      {p && (
        <div className="insp-body" data-hex={hex}>
          <div className="layers">
            {p.layers.map((l, i) => (
              <div key={i} data-on={layer === i}>
                <button type="button" aria-expanded={layer === i} onClick={() => setLayer(layer === i ? -1 : i)}>
                  <span className="truncate">
                    <b>{l.name}</b> {l.summary}
                  </span>
                  <small>
                    byte {l.offset}, {l.length} B
                  </small>
                </button>
                {layer === i && l.fields && (
                  <dl>
                    {l.fields
                      .split('\n')
                      .filter(Boolean)
                      .map((f, k) => {
                        const c = f.indexOf(': ');
                        return (
                          <div key={k}>
                            <dt>{c > 0 ? f.slice(0, c) : ''}</dt>
                            <dd>{c > 0 ? f.slice(c + 2) : f}</dd>
                          </div>
                        );
                      })}
                  </dl>
                )}
              </div>
            ))}
          </div>
          {hex && <HexDump hex={p.raw_hex} from={lay?.offset ?? -1} length={lay?.length ?? 0} onByte={(b) => setLayer(p.layers.findIndex((l) => b >= l.offset && b < l.offset + l.length))} />}
        </div>
      )}
    </section>
  );
}
