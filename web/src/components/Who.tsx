import { pictureOf } from '../lib/device';
import { useDevices } from '../lib/live';
import { useOpenDevice } from '../lib/openDevice';

/** A device with its picture and name. Opens its panel. '*' is the whole network. */
export function Who({ ip, sub }: { ip: string; sub?: string }) {
  const d = useDevices().byIp.get(ip), open = useOpenDevice();
  if (ip === '*' || !ip)
    return (
      <span className="who">
        <span className="dev-pic inbox-net" aria-hidden="true">All</span>
        <span>
          <b>All devices</b>
          <small>{sub ?? 'the whole network'}</small>
        </span>
      </span>
    );
  return (
    <button type="button" className="who" disabled={!d} onClick={() => open(ip)} title={d ? 'Open the device' : 'Not on the network now'}>
      {d ? <img className="dev-pic" src={pictureOf(d)} alt="" width={34} height={34} loading="lazy" /> : <span className="dev-pic inbox-net" aria-hidden="true">IP</span>}
      <span>
        <b className="truncate">{d?.hostname || ip}</b>
        <small>{sub ?? (d ? (d.hostname ? ip : d.vendor) : 'not on the network now')}</small>
      </span>
    </button>
  );
}
