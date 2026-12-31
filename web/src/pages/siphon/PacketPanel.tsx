import { X } from 'lucide-react';
import { useEffect, useState } from 'react';
import type { NavKey } from '../../App';
import { useDevices } from '../../lib/live';
import { nameOf } from '../../lib/device';
import { useOpenDevice } from '../../lib/openDevice';
import { clock, streamParam } from '../../lib/packets';
import type { SiphonPacketDetail } from '../../lib/types';
import { useLoad } from '../../lib/useLoad';
import { HexDump } from './HexDump';

/** One packet: its layers above, its bytes below. Pointing at one shows it in the other. */
export function PacketPanel({ num, onFilter, onGo, onClose }: { num: number; onFilter: (f: string) => void; onGo: (page: NavKey, param?: string) => void; onClose: () => void }) {
  const r = useLoad<SiphonPacketDetail>(`/api/siphon/packets/${num}`), devices = useDevices(), open = useOpenDevice();
  /* The buffer moves on; what was opened stays readable. */
  const [d, setD] = useState<SiphonPacketDetail | null>(null);
  const [layer, setLayer] = useState(-1);
  useEffect(() => {
    if (!r.data) return;
    setD(r.data);
    setLayer(r.data.layers.length - 1);
  }, [r.data]);
  const p = d?.num === num ? d : null, lay = p?.layers[layer];
  const Who = ({ ip, port, mac }: { ip: string; port: string; mac: string }) => {
    const x = devices.byIp.get(ip);
    return (
      <>
        {x ? (
          <button type="button" className="link" onClick={() => open(ip)}>
            {nameOf(x)}
          </button>
        ) : (
          ip
        )}
        {port && `, port ${port}`}
        <small>
          {x && `${ip}, `}
          {mac}
        </small>
      </>
    );
  };
  return (
    <aside className="dv panel pkt" aria-label={`Packet ${num}`}>
      <button type="button" className="btn btn-icon dv-close" onClick={onClose} aria-label="Close the packet" title="Close (Esc)">
        <X size={16} aria-hidden="true" />
      </button>
      <header className="dv-head">
        <div>
          <h2>Packet {num}</h2>
          <small>{p ? `${p.protocol}, ${p.length} bytes, ${clock(p.ts)}` : ''}</small>
        </div>
      </header>
      <div className="dv-body">
        {r.error && !p && <p className="dv-note" role="alert">{r.status === 404 ? 'This packet is no longer held. Newer ones took its place.' : r.error}</p>}
        {p && (
          <>
            <p className="pkt-info">{p.info}</p>
            <dl className="dv-facts">
              <div>
                <dt>From</dt>
                <dd>
                  <Who ip={p.src_ip} port={p.src_port} mac={p.src_mac} />
                </dd>
              </div>
              <div>
                <dt>To</dt>
                <dd>
                  <Who ip={p.dst_ip} port={p.dst_port} mac={p.dst_mac} />
                </dd>
              </div>
              {p.ttl > 0 && (
                <div>
                  <dt>TTL</dt>
                  <dd>{p.ttl}</dd>
                </div>
              )}
            </dl>
            <section className="layers" aria-label="Layers">
              {p.layers.map((l, i) => (
                <div key={i} data-on={layer === i}>
                  <button type="button" aria-expanded={layer === i} onClick={() => setLayer(layer === i ? -1 : i)}>
                    <b>{l.name}</b>
                    <small>
                      byte {l.offset} to {l.offset + l.length}
                    </small>
                  </button>
                  {layer === i && (
                    <dl>
                      {(l.fields || l.summary)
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
            </section>
            <HexDump hex={p.raw_hex} from={lay?.offset ?? -1} length={lay?.length ?? 0} onByte={(b) => setLayer(p.layers.findIndex((l) => b >= l.offset && b < l.offset + l.length))} />
            {p.raw_hex.length / 2 < p.length && <p className="secondary">Only the first {p.raw_hex.length / 2} of {p.length} bytes are kept.</p>}
          </>
        )}
      </div>
      {p && (
        <footer className="dv-foot">
          {p.src_port && p.dst_port && p.layers.some((l) => l.name.startsWith('Transmission')) && (
            <button type="button" className="btn btn-white" onClick={() => onGo('siphon', streamParam({ ip_a: p.src_ip, port_a: p.src_port, ip_b: p.dst_ip, port_b: p.dst_port }))}>
              Follow the stream
            </button>
          )}
          <button type="button" className="btn" onClick={() => onFilter(`ip == ${p.src_ip} && ip == ${p.dst_ip}`)}>
            Only these two
          </button>
          <button type="button" className="btn" onClick={() => onFilter(`ip == ${p.src_ip}`)}>
            Only the sender
          </button>
        </footer>
      )}
    </aside>
  );
}
