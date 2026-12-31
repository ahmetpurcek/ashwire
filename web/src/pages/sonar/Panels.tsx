import { X } from 'lucide-react';
import type { ReactNode } from 'react';
import type { NavKey } from '../../App';
import { Hero } from '../../components/DevicePanel';
import { PortsTab, WeaknessItem } from '../../components/DeviceTabs';
import { KIND_NAME, kindOf, nameOf, pictureOf } from '../../lib/device';
import { useDevices } from '../../lib/live';
import { useOpenDevice } from '../../lib/openDevice';
import { closesAll, isSure, type Fix, type Service } from '../../lib/scans';

function Side({ title, sub, label, onClose, foot, children }: { title: string; sub: ReactNode; label: string; onClose: () => void; foot?: ReactNode; children: ReactNode }) {
  return (
    <aside className="dv panel case" aria-label={label}>
      <button type="button" className="btn btn-icon dv-close" onClick={onClose} aria-label="Close" title="Close (Esc)">
        <X size={16} aria-hidden="true" />
      </button>
      <header className="dv-head">
        <div>
          <h2 className="truncate">{title}</h2>
          <small className="truncate">{sub}</small>
        </div>
      </header>
      <div className="dv-body">{children}</div>
      {foot && <footer className="dv-foot">{foot}</footer>}
    </aside>
  );
}

/** The devices something was found on. A click shows all that SONAR knows about one. */
function Places({ places, onTarget }: { places: Array<{ ip: string; note: string }>; onTarget: (ip: string) => void }) {
  const devices = useDevices();
  return (
    <div className="hit-list">
      {places.map(({ ip, note }) => {
        const d = devices.byIp.get(ip);
        return (
          <button key={`${ip}-${note}`} type="button" className="dv-alert" onClick={() => onTarget(ip)}>
            {d ? <img className="dev-pic" src={pictureOf(d)} alt="" width={32} height={32} loading="lazy" /> : <span className="dev-pic inbox-net" aria-hidden="true">IP</span>}
            <span>
              {d ? nameOf(d) : ip}
              <small>{note}</small>
            </span>
          </button>
        );
      })}
    </div>
  );
}

/** One update: what it closes, where it is due, and the way to check that it worked. */
export function FixPanel({ fix, isAdmin, onTarget, onScan, onClose, onAskAi }: { fix: Fix; isAdmin: boolean; onTarget: (ip: string) => void; onScan: (ips: string[]) => void; onClose: () => void; onAskAi: (p: string) => void }) {
  const all = closesAll(fix.vulns);
  const ips = [...new Set(fix.places.map((p) => p.ip))], sure = fix.vulns.filter(isSure).length;
  return (
    <Side
      title={fix.name}
      sub={`${fix.vulns.length} known weakness${fix.vulns.length === 1 ? '' : 'es'} on ${ips.length} device${ips.length === 1 ? '' : 's'}`}
      label={`What to fix: ${fix.name}`}
      onClose={onClose}
      foot={
        <>
          {isAdmin && (
            <button type="button" className="btn btn-white" onClick={() => onScan(ips)} title="After the update, to see that the weaknesses are gone">
              Scan again
            </button>
          )}
          <button type="button" className="btn" onClick={() => onAskAi(`${fix.name} runs on ${ips.length} devices (${ips.slice(0, 10).join(', ')}). Known weaknesses: ${fix.vulns.slice(0, 10).map((v) => v.cve).join(', ')}. How do I update it safely, and what can I do until then?`)}>
            Ask the AI Analyst
          </button>
        </>
      }
    >
      {fix.worst.recommendation && (
        <section className="fix-do">
          <h3>What to do</h3>
          <p>{fix.worst.recommendation}</p>
          {all && fix.vulns.length > 1 && (
            <p>
              Only version <b>{all}</b> or newer closes all {fix.vulns.length}.
            </p>
          )}
        </section>
      )}
      {sure === 0 && <p className="dv-warn">The version number is affected, but the maker of the system may have patched it already. Look at the installed package before you act.</p>}
      <section>
        <h3>Where</h3>
        <Places places={fix.places.map((p) => ({ ip: p.ip, note: `${p.ip}, port ${p.port}` }))} onTarget={onTarget} />
      </section>
      <section>
        <h3>Weaknesses, the most urgent first</h3>
        {fix.vulns.map((v) => (
          <WeaknessItem key={v.cve} v={v} />
        ))}
      </section>
    </Side>
  );
}

export function ServicePanel({ s, isAdmin, onTarget, onScan, onClose }: { s: Service; isAdmin: boolean; onTarget: (ip: string) => void; onScan: (ips: string[]) => void; onClose: () => void }) {
  const ips = [...new Set(s.places.map((p) => p.ip))];
  return (
    <Side
      title={`Port ${s.port}, ${s.service || 'unknown'}`}
      sub={`Open on ${ips.length} device${ips.length === 1 ? '' : 's'}`}
      label={`Port ${s.port}`}
      onClose={onClose}
      foot={
        isAdmin && (
          <button type="button" className="btn btn-white" onClick={() => onScan(ips)}>
            Scan these again
          </button>
        )
      }
    >
      <Places places={s.places.map((p) => ({ ip: p.ip, note: [p.port.product || p.port.service, p.port.version, p.port.vulns.length > 0 && `${p.port.vulns.length} weaknesses`].filter(Boolean).join(' ') }))} onTarget={onTarget} />
    </Side>
  );
}

/** Everything SONAR found on one address, a device of this network or not. */
export function TargetPanel({ ip, isAdmin, onScan, onClose, onGo }: { ip: string; isAdmin: boolean; onScan: (ips: string[]) => void; onClose: () => void; onGo: (page: NavKey, param?: string) => void }) {
  const devices = useDevices(), open = useOpenDevice(), d = devices.byIp.get(ip), name = d ? nameOf(d) : ip;
  return (
    <Side
      title={name}
      sub={d ? `${ip}, ${KIND_NAME[kindOf(d)]}${d.vendor ? `, ${d.vendor}` : ''}` : 'Not a device of this network'}
      label={`Scan of ${name}`}
      onClose={onClose}
      foot={
        <>
          {isAdmin && (
            <button type="button" className="btn btn-white" onClick={() => onScan([ip])}>
              Scan again
            </button>
          )}
          {d && (
            <button type="button" className="btn" onClick={() => open(ip, 'ports')}>
              Open the device
            </button>
          )}
          <button type="button" className="btn" onClick={() => onGo('siphon', `ip == ${ip}`)}>
            Packets
          </button>
        </>
      }
    >
      {d && <Hero d={d} />}
      <PortsTab ip={ip} name={name} isAdmin={false} onScan={() => onScan([ip])} />
    </Side>
  );
}
