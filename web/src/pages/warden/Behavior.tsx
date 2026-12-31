import { useState } from 'react';
import { useConfirm } from '../../components/ConfirmContext';
import { useDeviceActions } from '../../lib/actions';
import { api } from '../../lib/api';
import { nameOf } from '../../lib/device';
import { decodeIdsFlags, formatBytes, formatNum, formatSince } from '../../lib/format';
import { useDevices } from '../../lib/live';
import { useOpenDevice } from '../../lib/openDevice';
import type { WardenBehaviorResponse, WardenRiskyResponse } from '../../lib/types';
import { useLoad } from '../../lib/useLoad';

const FLAGS: Record<string, string> = { Malware: 'Malware', 'ARP Spoof': 'ARP spoofing', C2: 'Calls home', Flood: 'Flood', Brute: 'Guesses passwords', 'Port Scan': 'Scans ports', DNS: 'Odd DNS', Sweep: 'Looks for devices', Creds: 'Open passwords', DHCP: 'False DHCP' };
const DAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
const BEACON = ['Watched', 'Regular', 'Suspicious', 'Command and control'];

function Hours({ mask, days }: { mask: number; days: number }) {
  const on = Array.from({ length: 24 }, (_, h) => Boolean(mask & (1 << h))), hours = on.flatMap((v, h) => (v ? [h] : []));
  const week = DAYS.filter((_, d) => days & (1 << d));
  const text = hours.length ? `Active at ${hours.map((h) => `${h}:00`).join(', ')}${week.length ? `, on ${week.join(', ')}` : ''}` : 'No hours learned yet';
  return (
    <span role="img" aria-label={text} title={text}>
      <span className="hours">
        {on.map((v, h) => (
          <i key={h} data-on={v} />
        ))}
      </span>
      <small>{week.length === 7 ? 'Every day' : week.map((d) => d.slice(0, 3)).join(', ')}</small>
    </span>
  );
}

/** Who behaves badly, who calls home, and what is normal for each device. */
export function Behavior({ isAdmin, onShow }: { isAdmin: boolean; onShow: (ip: string) => void }) {
  const risky = useLoad<WardenRiskyResponse>('/api/warden/risky-devices', { on: ['alerts_updated'], every: 30, gap: 5 });
  const b = useLoad<WardenBehaviorResponse>('/api/warden/behavior', { every: 30 });
  const devices = useDevices(), open = useOpenDevice(), act = useDeviceActions(), confirm = useConfirm();
  const [entry, setEntry] = useState('');
  const who = (ip: string) => {
    const d = devices.byIp.get(ip);
    return d ? (
      <button type="button" className="link" onClick={() => open(ip)} title={ip}>
        {nameOf(d)}
      </button>
    ) : (
      ip
    );
  };
  const hosts = (risky.data?.hosts ?? []).filter((h) => h.attack_score > 0 || h.victim_score > 0), s = b.data?.stats;
  const fine = (what: string) => act.run(() => api.post('/api/warden/behavior/whitelist', { entry: what }), `${what} counts as harmless`);

  return (
    <div className="ward-scroll">
      <section>
        <header className="ward-head">
          <div>
            <h2>Who attacks, who is attacked</h2>
            <p className="secondary">
              {risky.data ? `${risky.data.at_risk} of ${risky.data.host_count} devices with traffic stand out.` : ''}
            </p>
          </div>
          {isAdmin && hosts.length > 0 && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={async () => {
                if (await confirm({ title: 'Reset all scores?', effects: ['Every device starts again at 0, attackers as well.', 'Alerts, blocks and what was learned stay.', 'The old scores cannot be brought back.'], confirmLabel: 'Reset the scores', danger: true })) void act.run(() => api.post('/api/warden/risky-devices/reset'), 'All scores start again at 0');
              }}
            >
              Reset scores
            </button>
          )}
        </header>
        {hosts.length ? (
          <div className="tablebox">
            <table className="tbl">
              <thead>
                <tr>
                  <th>Device</th>
                  <th>Attacks others</th>
                  <th>Is attacked</th>
                  <th>What was seen</th>
                  <th>Partners, ports</th>
                  <th>Packets out, in</th>
                </tr>
              </thead>
              <tbody>
                {hosts.map((h) => (
                  <tr key={h.ip}>
                    <td>{who(h.ip)}</td>
                    <td>
                      <span className="score">
                        <b>{h.attack_score}</b>
                        <span className="risk-bar"><i style={{ width: `${h.attack_score}%` }} /></span>
                      </span>
                    </td>
                    <td>
                      <span className="score">
                        <b>{h.victim_score}</b>
                        <span className="risk-bar"><i style={{ width: `${h.victim_score}%` }} /></span>
                      </span>
                    </td>
                    <td>
                      {h.flags ? (
                        <button type="button" className="link" onClick={() => onShow(h.ip)}>
                          {decodeIdsFlags(h.flags).map((f) => FLAGS[f] ?? f).join(', ')}
                        </button>
                      ) : (
                        ''
                      )}
                    </td>
                    <td>{h.unique_ips ?? 0}, {h.unique_ports ?? 0}</td>
                    <td>{formatNum(h.sent_pkts)}, {formatNum(h.recv_pkts)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="dv-note">{risky.error || 'Nobody attacks and nobody is attacked.'}</p>
        )}
      </section>

      <section>
        <header className="ward-head">
          <div>
            <h2>Calls home at regular times</h2>
            <p className="secondary">Malware asks its server for orders again and again. {s ? `${s.tracked_beacons} regular connection${s.tracked_beacons === 1 ? ' is' : 's are'} watched, ${s.alerted_beacons} raised an alert.` : ''}</p>
          </div>
        </header>
        {(b.data?.beacons.length ?? 0) > 0 ? (
          <div className="tablebox">
            <table className="tbl">
              <thead>
                <tr>
                  <th>Verdict</th>
                  <th>From</th>
                  <th>To</th>
                  <th>Every</th>
                  <th title="0% = exactly on time each time">Varies by</th>
                  <th>Times</th>
                  <th>Last</th>
                  {isAdmin && <th />}
                </tr>
              </thead>
              <tbody>
                {b.data!.beacons.map((x) => (
                  <tr key={`${x.src_ip}-${x.dst_ip}-${x.dst_port}`}>
                    <td>
                      <b>{BEACON[x.level] ?? BEACON[0]}</b> {x.score}%
                      <small>{x.alerted ? 'Raised an alert' : 'No alert yet'}</small>
                    </td>
                    <td>{who(x.src_ip)}</td>
                    <td>
                      {x.domain || x.dst_ip}
                      <small>{x.domain ? `${x.dst_ip}, ` : ''}port {x.dst_port}</small>
                    </td>
                    <td>{Math.round(x.median_sec)} s</td>
                    <td title={`Regularity by frequency analysis ${x.fft_score.toFixed(2)} of 1${x.size_cv < 0 ? '' : `, size varies by ${(x.size_cv * 100).toFixed(0)}%`}`}>{x.jitter_pct.toFixed(0)}%</td>
                    <td>{x.samples}</td>
                    <td>{formatSince(x.last_seen)} ago</td>
                    {isAdmin && (
                      <td>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={async () => {
                            const what = x.domain || x.dst_ip;
                            if (x.level < 2 || (await confirm({ title: `Is ${what} harmless?`, effects: [`WARDEN calls this ${BEACON[x.level].toLowerCase()} now.`, 'Regular calls to it raise no alert any more, from no device.', 'You can take it back below this table.'], confirmLabel: 'It is harmless', danger: true }))) void fine(what);
                          }}
                        >
                          Harmless
                        </button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="dv-note">{b.error || 'No regular connection found.'}</p>
        )}
        <div className="fine-list">
          <b>Harmless</b>
          {(b.data?.whitelist ?? []).map((w) => (
            <span key={w} className="fine">
              {w}
              {isAdmin && (
                <button type="button" aria-label={`${w} is not harmless any more`} onClick={() => void act.run(() => api.del(`/api/warden/behavior/whitelist?entry=${encodeURIComponent(w)}`), `${w} is watched again`)}>
                  ×
                </button>
              )}
            </span>
          ))}
          {!b.data?.whitelist?.length && <span className="secondary">Nothing yet</span>}
          {isAdmin && (
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                if (entry.trim() && (await fine(entry.trim()))) setEntry('');
              }}
            >
              <input className="input" value={entry} onChange={(e) => setEntry(e.target.value)} placeholder="Domain or address" aria-label="Add a harmless domain or address" spellCheck={false} />
              <button type="submit" className="btn btn-sm" disabled={!entry.trim()}>
                Add
              </button>
            </form>
          )}
        </div>
      </section>

      <section>
        <header className="ward-head">
          <div>
            <h2>What is normal</h2>
            <p className="secondary">{s ? `${s.profiled_hosts} device${s.profiled_hosts === 1 ? '' : 's'}, ${s.learned_edges} usual connection${s.learned_edges === 1 ? '' : 's'} between them, ${s.anomalies_raised} thing${s.anomalies_raised === 1 ? '' : 's'} out of the ordinary so far. A device is learned after ${Math.round(s.learning_sec / 3600)} hours.` : ''}</p>
          </div>
        </header>
        {(b.data?.profiles.length ?? 0) > 0 ? (
          <div className="tablebox">
            <table className="tbl">
              <thead>
                <tr>
                  <th>Device</th>
                  <th>State</th>
                  <th>Active hours, 0 to 24</th>
                  <th>Partners inside</th>
                  <th>Countries</th>
                  <th>Programs</th>
                  <th>Usual upload</th>
                </tr>
              </thead>
              <tbody>
                {b.data!.profiles.map((p) => (
                  <tr key={p.host_ip}>
                    <td>{who(p.host_ip)}</td>
                    <td>
                      {p.baseline_ready ? 'Learned' : 'Learning'}
                      <small>{p.samples} samples, {formatSince(p.first_seen)}</small>
                    </td>
                    <td><Hours mask={p.active_hours_mask} days={p.dow_mask} /></td>
                    <td>{p.edge_count}</td>
                    <td>
                      {p.countries || 'None'}
                      <small>{p.asn_count} network{p.asn_count === 1 ? '' : 's'} on the internet</small>
                    </td>
                    <td>
                      {p.procs || 'No agent'}
                      <small>{p.fp_count} TLS fingerprint{p.fp_count === 1 ? '' : 's'}</small>
                    </td>
                    <td>{p.upload_count ? formatBytes(p.upload_mean) : 'None'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="dv-note">{b.error || 'Nothing learned yet. It begins with the first traffic of a watched device.'}</p>
        )}
      </section>
    </div>
  );
}
