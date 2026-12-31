import { useEffect, useState } from 'react';
import { StateView } from '../../components/State';
import { nameOf } from '../../lib/device';
import { formatBytes, hexToAscii } from '../../lib/format';
import { useDevices } from '../../lib/live';
import { readStream, streamParam } from '../../lib/packets';
import { useLoad } from '../../lib/useLoad';
import { HexDump } from './HexDump';

interface Data {
  decrypted: boolean;
  tls_info: string;
  c2s_bytes: number;
  s2c_bytes: number;
  c2s_hex: string;
  s2c_hex: string;
}

/** What two programs said to each other, put together from their packets. */
export function Stream({ param, onOpen }: { param: string; onOpen: (param: string) => void }) {
  const ends = readStream(param), ready = Boolean(ends.ip_a && ends.port_a && ends.ip_b && ends.port_b);
  const [form, setForm] = useState(ends), [raw, setRaw] = useState(false), [hex, setHex] = useState(false), devices = useDevices();
  useEffect(() => setForm(readStream(param)), [param]);
  const r = useLoad<Data>(ready ? `/api/siphon/stream?${new URLSearchParams({ ...ends, raw: raw ? '1' : '0' })}` : '', { every: 10 }), d = r.data;
  const name = (ip: string) => {
    const x = devices.byIp.get(ip);
    return x ? nameOf(x) : ip;
  };
  const side = (from: string, bytes: number, data: string) => (
    <section>
      <h3>
        {name(from)} says <span>{formatBytes(bytes)}</span>
      </h3>
      {!data ? <p className="secondary">Nothing that was captured.</p> : hex ? <HexDump hex={data} /> : <pre className="hex">{hexToAscii(data)}</pre>}
      {bytes * 2 > data.length && data && <p className="secondary">The first {formatBytes(data.length / 2)} are shown.</p>}
    </section>
  );
  return (
    <div className="ward-scroll">
      <form
        className="stream-ask"
        onSubmit={(e) => {
          e.preventDefault();
          onOpen(streamParam(form));
        }}
      >
        {(
          [
            ['ip_a', 'Address', 'stream-ip'],
            ['port_a', 'Port', 'stream-port'],
            ['ip_b', 'and address', 'stream-ip'],
            ['port_b', 'Port', 'stream-port'],
          ] as const
        ).map(([k, label, cls]) => (
          <label key={k} className={`policy-field ${cls}`}>
            {label}
            <input className="input" required value={form[k]} onChange={(e) => setForm({ ...form, [k]: e.target.value.trim() })} spellCheck={false} inputMode={k.startsWith('port') ? 'numeric' : undefined} />
          </label>
        ))}
        <button type="submit" className="btn btn-white">
          Follow
        </button>
        <div className="seg" role="group" aria-label="Show as">
          <button type="button" aria-pressed={!hex} onClick={() => setHex(false)}>
            Text
          </button>
          <button type="button" aria-pressed={hex} onClick={() => setHex(true)}>
            Bytes
          </button>
        </div>
        <div className="seg" role="group" aria-label="Encrypted content">
          <button type="button" aria-pressed={!raw} onClick={() => setRaw(false)}>
            Decrypted
          </button>
          <button type="button" aria-pressed={raw} onClick={() => setRaw(true)}>
            As sent
          </button>
        </div>
      </form>
      {r.error && <p className="dv-note" role="alert">{r.error}</p>}
      {!ready && <StateView kind="empty" title="Choose a connection">Open a packet and press “Follow the stream”, or type both ends here.</StateView>}
      {d && (
        <>
          {(d.decrypted || d.tls_info) && (
            <p className="stream-note">
              {d.decrypted ? 'Decrypted with your TLS keys. WARDEN checks the plain text as well.' : 'Not decrypted.'} {d.tls_info}
            </p>
          )}
          {!d.c2s_bytes && !d.s2c_bytes ? (
            <StateView kind="empty" title="Nothing was said">No packet with content between these two ends is held.</StateView>
          ) : (
            <div className="stream-sides">
              {side(ends.ip_a, d.c2s_bytes, d.c2s_hex)}
              {side(ends.ip_b, d.s2c_bytes, d.s2c_hex)}
            </div>
          )}
        </>
      )}
    </div>
  );
}
