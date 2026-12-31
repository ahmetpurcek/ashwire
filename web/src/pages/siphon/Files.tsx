import { StateView } from '../../components/State';
import { nameOf } from '../../lib/device';
import { formatBytes } from '../../lib/format';
import { useDevices } from '../../lib/live';
import { useOpenDevice } from '../../lib/openDevice';
import { useLoad } from '../../lib/useLoad';

interface Item {
  index: number;
  packet_no: number;
  protocol: string;
  src_ip: string;
  dst_ip: string;
  filename: string;
  content_type: string;
  size: number;
}

/** Files that went over the network unencrypted, put together again. */
export function Files({ onPacket }: { onPacket: (num: number) => void }) {
  const r = useLoad<{ objects: Item[] }>('/api/siphon/objects', { every: 10 }), devices = useDevices(), open = useOpenDevice();
  const who = (ip: string) => {
    const d = devices.byIp.get(ip);
    return d ? (
      <button type="button" className="link" onClick={() => open(ip)}>
        {nameOf(d)}
      </button>
    ) : (
      ip
    );
  };
  if (r.error && !r.data) return <StateView kind="error" title="The files did not load">{r.error}</StateView>;
  if (!r.data) return null;
  if (!r.data.objects.length) return <StateView kind="empty" title="No file seen">Files that are sent over HTTP or SMB without encryption appear here, as long as their packets are held.</StateView>;
  return (
    <div className="ward-scroll">
      <p className="secondary">These files come from other people's traffic and can be harmful. Open them only on a computer made for it.</p>
      <div className="tablebox">
        <table className="tbl">
          <thead>
            <tr>
              <th>File</th>
              <th>Kind</th>
              <th>From</th>
              <th>To</th>
              <th>Size</th>
              <th>Packet</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {r.data.objects.map((o) => (
              <tr key={o.index}>
                <td className="hunt-what">
                  <b>{o.filename || 'Without a name'}</b>
                </td>
                <td>
                  {o.content_type || 'Unknown'}
                  <small>{o.protocol}</small>
                </td>
                <td>{who(o.src_ip)}</td>
                <td>{who(o.dst_ip)}</td>
                <td>{formatBytes(o.size)}</td>
                <td>
                  <button type="button" className="link" onClick={() => onPacket(o.packet_no)}>
                    {o.packet_no}
                  </button>
                </td>
                <td>
                  <a className="btn btn-sm" href={`/api/siphon/objects/${o.index}/download`} download>
                    Download
                  </a>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
