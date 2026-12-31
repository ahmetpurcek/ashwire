import { Sparkles } from 'lucide-react';
import { useCallback, useEffect, useMemo, useState } from 'react';
import type { NavKey } from '../App';
import { ActionMenu } from '../components/ActionMenu';
import { useConfirm } from '../components/ConfirmContext';
import { Skeleton, StateView } from '../components/State';
import { useToast } from '../components/ToastContext';
import { useDeviceActions } from '../lib/actions';
import { api } from '../lib/api';
import { nameOf } from '../lib/device';
import { formatBytes, formatNum } from '../lib/format';
import { useDevices } from '../lib/live';
import type { Bucket, PacketsAnswer } from '../lib/packets';
import { readRoute } from '../lib/route';
import type { SiphonPacketSummary, SystemStatus } from '../lib/types';
import { useLoad } from '../lib/useLoad';
import { ashWs } from '../lib/ws';
import { Capture } from './siphon/Capture';
import { Conversations } from './siphon/Conversations';
import { Evidence } from './siphon/Evidence';
import { Files } from './siphon/Files';
import { PacketList } from './siphon/PacketList';
import { PacketPanel } from './siphon/PacketPanel';
import { Stream } from './siphon/Stream';
import { Timeline } from './siphon/Timeline';

const TABS = [['', 'Packets'], ['conversations', 'Conversations'], ['stream', 'Streams'], ['files', 'Files'], ['evidence', 'Evidence'], ['capture', 'Capture']] as const;
const PROTOS = ['TCP', 'UDP', 'DNS', 'HTTP', 'TLS', 'QUIC', 'ICMP', 'ARP', 'SMB2', 'KRB', 'MQTT', 'MODBUS'];
const READY: Array<[string, string]> = [
  ['tcp.flags.syn == 1 && tcp.flags.ack == 0', 'New connections'],
  ['tcp.flags.rst == 1', 'Refused or broken off'],
  ['port == 445 || port == 139', 'File sharing'],
  ['port == 22 || port == 3389 || port == 5900', 'Remote access'],
  ['frame.len > 1400', 'Large packets'],
];
const PAGE = 500;
const FIELDS = 'Compare with ==, != or contains, join with && or ||. Fields: ip, ip.src, ip.dst, port, tcp.port, udp.port, mac, proto, domain, tls.sni, http.host, dns.qry.name, frame.len, tcp.flags, info.';

/** The address: a part (`#/siphon/evidence`), a stream (`stream:a,1,b,2`), or a filter (`ip == 10.0.0.5`). */
export function SiphonPage({ status, isAdmin, device, confirmStart, onNavigate }: { status: SystemStatus | null; isAdmin: boolean; device: string; confirmStart: () => Promise<boolean>; onNavigate: (page: NavKey, param?: string) => void }) {
  const [at, setAt] = useState(() => readRoute().param);
  useEffect(() => {
    const f = () => readRoute().page === 'siphon' && setAt(readRoute().param);
    window.addEventListener('hashchange', f);
    return () => window.removeEventListener('hashchange', f);
  }, []);
  const tab = at.startsWith('stream:') ? 'stream' : TABS.some(([k]) => k && k === at) ? at : '', filter = tab ? '' : at;

  const devices = useDevices(), act = useDeviceActions(), confirm = useConfirm(), { push } = useToast();
  const [text, setText] = useState(filter);
  useEffect(() => {
    if (!tab) setText(filter);
  }, [filter, tab]);
  const [proto, setProto] = useState(''), [arp, setArp] = useState(false);
  const [held, setHeld] = useState(false), [fresh, setFresh] = useState(0), [chosen, setChosen] = useState(0);
  const [jump, setJump] = useState<{ t: number } | null>(null);

  const expr = [!arp && proto !== 'ARP' && !/\barp\b/i.test(filter) && '!arp', proto.toLowerCase(), filter && `(${filter})`].filter(Boolean).join(' && ');
  const url = useCallback((limit: number, offset = 0) => `/api/siphon/packets?${new URLSearchParams({ limit: String(limit), offset: String(offset), filter: expr })}`, [expr]);

  /* Held: only the state of the capture goes on, the packets stay. */
  const live = useLoad<PacketsAnswer>(url(tab || held ? 1 : PAGE), { on: ['siphon_live'], every: 5, gap: tab || held ? 5 : 1 });
  const graph = useLoad<{ bucket_sec: number; buckets: Bucket[] }>(tab ? '' : '/api/siphon/iograph', { on: ['siphon_live'], every: 10, gap: 4 });
  const [now, setNow] = useState<PacketsAnswer | null>(null);
  const [packets, setPackets] = useState<SiphonPacketSummary[]>([]);
  useEffect(() => {
    if (!live.data) return;
    setNow(live.data);
    if (!held && !tab) setPackets(live.data.packets);
  }, [live.data]);   // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    if (!held) return setFresh(0);
    return ashWs.subscribe((e) => e.type === 'siphon_live' && setFresh((n) => n + Number(e.data?.count ?? 0)));
  }, [held]);
  useEffect(() => setHeld(false), [expr, tab]);
  const hold = useCallback((h: boolean) => setHeld(h), []);

  const name = useCallback(
    (ip: string) => {
      const d = devices.byIp.get(ip);
      return d ? nameOf(d) : ip;
    },
    [devices],
  );

  const go = (param: string) => onNavigate('siphon', param);

  async function older() {
    try {
      const r = await api.get<PacketsAnswer>(url(PAGE, packets.length)), had = packets[0]?.num ?? Infinity;
      setPackets((p) => [...r.packets.filter((x) => x.num < had), ...p]);
    } catch (e) {
      push(e instanceof Error ? e.message : 'The earlier packets did not load', 'error');
    }
  }

  /** The engine pages from the newest packet backwards, not by time: guess the place, look, correct. */
  async function jumpTo(t: number) {
    setHeld(true);
    let page = packets;
    const b = graph.data?.buckets ?? [], all = b.reduce((n, x) => n + x.pkts, 0), matched = now?.matched ?? 0;
    let offset = Math.max(0, Math.round((matched * b.filter((x) => x.t >= t).reduce((n, x) => n + x.pkts, 0)) / Math.max(1, all)) - PAGE / 2);
    try {
      for (let i = 0; i < 5 && !(page.length && page[0].ts <= t && page[page.length - 1].ts >= t); i++) {
        page = (await api.get<PacketsAnswer>(url(PAGE, offset))).packets;
        if (!page.length || (page[0].ts > t && page.length < PAGE) || (offset === 0 && page[page.length - 1].ts < t)) break;
        const rate = page.length / Math.max(0.001, page[page.length - 1].ts - page[0].ts), mid = (page[0].ts + page[page.length - 1].ts) / 2;
        offset = Math.max(0, Math.round(offset + (mid - t) * rate));
      }
    } catch (e) {
      return push(e instanceof Error ? e.message : 'These packets did not load', 'error');
    }
    setPackets(page);
    setJump({ t });
  }

  async function ask() {
    if (!text.trim()) return;
    try {
      const r = await api.post<{ filter?: string }>('/api/ai/chat', { nl_filter: text.trim() });
      if (r.filter) go(r.filter);
      else push('The AI Analyst found no filter for this', 'error');
    } catch (e) {
      push(e instanceof Error ? e.message : 'The AI Analyst did not answer', 'error');
    }
  }

  const only = /^\s*ip\s*==\s*([0-9a-fA-F:.]+)\s*$/.exec(filter)?.[1], target = only ? devices.byIp.get(only) : undefined;

  async function toggle() {
    const on = (now?.capture_mode ?? 0) > 0;
    if (on) return void act.run(() => api.post('/api/siphon/stop', {}), 'Capture stopped');
    if (!(await confirmStart())) return;
    try {
      const r = await api.post<{ message?: string }>('/api/siphon/start', target ? { target_ip: target.ip } : {});
      push(r.message ?? 'Capture started');
    } catch (e) {
      push(e instanceof Error ? e.message : 'The capture did not start', 'error');
    }
  }

  async function clear() {
    const f = now?.loaded_pcap;
    if (!f && !(await confirm({ title: 'Throw the packets away?', effects: ['SIPHON forgets every packet it holds. Files and streams made of them are gone as well.', 'Alerts, evidence and recordings stay.', 'This cannot be undone.'], confirmLabel: 'Throw them away', danger: true }))) return;
    if (await act.run(() => api.post('/api/siphon/clear'), f ? `${f.filename} is closed` : 'SIPHON starts empty')) {
      setPackets([]);
      setChosen(0);
      setHeld(false);
    }
  }

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && chosen && !device && !(e.target as HTMLElement).closest?.('input, textarea, [role="menu"]') && !document.querySelector('[role="dialog"], [role="alertdialog"]')) setChosen(0);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [chosen, device]);

  if (!now) return live.error ? <StateView kind="error" title="The packets did not load" action={<button type="button" className="btn btn-white" onClick={live.reload}>Try again</button>}>{live.error}</StateView> : <Skeleton rows={9} />;

  const on = now.capture_mode > 0, file = now.loaded_pcap, lost = now.stats.pcap_drop + now.stats.pcap_ifdrop;
  const head = tab ? TABS.find(([k]) => k === tab)![1] : file ? file.filename : on ? 'Live' : 'Not capturing';
  const invalid = Boolean(filter) && !now.filter_valid;
  const blind = on && target && !target.is_local && !target.is_gateway && !target.redirected && !now.mirror_suspected && !status?.demo_mode && status?.capture_policy === 'passive' && !['Agent', 'Router Flow'].includes(target.scope_mode);

  return (
    <div className="ward-row">
      <section className="panel ward siphon" aria-label="SIPHON">
        <header className="ward-top">
          <h2>{head}</h2>
          {!tab && (
            <p className="secondary">
              {expr && now.matched !== now.ring_total ? `${formatNum(now.matched)} of ${formatNum(now.ring_total)} packets` : `${formatNum(now.ring_total)} packets held`}
              {lost > 0 && `, ${formatNum(lost)} lost`}
            </p>
          )}
          <nav className="seg" aria-label="Parts of SIPHON">
            {TABS.map(([k, t]) => (
              <button key={k} type="button" aria-pressed={tab === k} onClick={() => go(k)}>
                {t}
              </button>
            ))}
          </nav>
        </header>

        {file && (
          <p className="ward-lost">
            <span>
              <b>{file.filename}</b> is open: {formatNum(file.packets)} packets, {formatBytes(file.bytes)}
              {file.span_sec > 0 && `, ${file.span_sec.toFixed(1)} s`}
              {file.hosts > 0 && `, ${file.hosts} devices`}. {file.mode === 'ids_replay' ? `WARDEN raised ${file.alerts} alert${file.alerts === 1 ? '' : 's'} for it.` : 'WARDEN did not look at it.'}
              {file.packets > now.ring_total && ` SIPHON has room for ${formatNum(now.ring_total)}: the last ones are shown.`}
            </span>
            {isAdmin && (
              <button type="button" className="btn btn-sm" onClick={() => void clear()}>
                Close the file
              </button>
            )}
          </p>
        )}
        {on && now.capture_mode === 1 && <p className="ward-lost">Only the connections of this computer are visible, without their content. Start Ashwire as root to see packets.</p>}
        {now.dai_warning && <p className="ward-lost">The switch seems to drop the redirection (DAI or client isolation): no traffic of other devices arrived. A mirror port works instead.</p>}

        {tab === 'conversations' && <Conversations onFilter={go} />}
        {tab === 'stream' && <Stream param={at} onOpen={go} />}
        {tab === 'files' && <Files onPacket={setChosen} />}
        {tab === 'evidence' && <Evidence isAdmin={isAdmin} onGo={onNavigate} onOpened={() => go('')} />}
        {tab === 'capture' && <Capture now={now} isAdmin={isAdmin} demo={Boolean(status?.demo_mode)} />}

        {!tab && (
          <>
            <form
              className="hunt-ask"
              onSubmit={(e) => {
                e.preventDefault();
                go(text.trim());
              }}
            >
              <label className="dash-search" data-bad={invalid}>
                <input value={text} onChange={(e) => setText(e.target.value)} list="siphon-ready" placeholder="ip == 10.0.0.5 && tcp.port == 443, or a question for the AI" aria-label="Filter" aria-invalid={invalid} spellCheck={false} />
                <datalist id="siphon-ready">
                  {READY.map(([f, t]) => (
                    <option key={f} value={f}>
                      {t}
                    </option>
                  ))}
                  {devices.list.map((d) => (
                    <option key={d.ip} value={`ip == ${d.ip}`}>
                      {nameOf(d)}
                    </option>
                  ))}
                </datalist>
              </label>
              <button type="submit" className="btn btn-white">
                Filter
              </button>
              {filter && (
                <button type="button" className="btn" onClick={() => go('')}>
                  Clear
                </button>
              )}
              <button type="button" className="btn" disabled={!text.trim()} onClick={() => void ask()} title="Turns a question in your words into a filter">
                <Sparkles size={14} aria-hidden="true" />
                Ask AI
              </button>
              {isAdmin && (
                <button type="button" className="btn siphon-toggle" onClick={() => void toggle()}>
                  {on ? 'Stop' : 'Start'} capture
                </button>
              )}
              <ActionMenu
                label="More"
                items={[
                  { label: 'Export these packets', onClick: () => window.open('/api/siphon/export') },
                  { label: 'Open a recording', onClick: () => go('evidence') },
                  ...(isAdmin ? [{ label: now.recording ? 'Recording. Stop it' : 'Write to a file', onClick: () => go('capture') }, { label: 'Throw the packets away', danger: true, onClick: () => void clear() }] : []),
                ]}
              />
            </form>
            {invalid && <p className="ward-lost" role="alert">SIPHON does not understand this filter, so it shows everything. {FIELDS}</p>}
            {blind && (
              <p className="ward-lost">
                Only what {nameOf(target)} sends to this computer or to everybody is visible.
                {isAdmin && (
                  <button type="button" className="btn btn-sm btn-white" onClick={() => void act.redirect(target, true)}>
                    Redirect its traffic
                  </button>
                )}
              </p>
            )}
            <div className="ward-tools">
              <div className="dash-chips" role="group" aria-label="Protocol">
                {PROTOS.map((p) => {
                  const n = now.stats[p.toLowerCase() as 'tcp'];
                  return (
                    <button key={p} type="button" className="fchip" aria-pressed={proto === p} onClick={() => setProto(proto === p ? '' : p)}>
                      {p} {n > 0 && !file && <span>{formatNum(n)}</span>}
                    </button>
                  );
                })}
              </div>
              <button type="button" className="fchip" aria-pressed={arp} onClick={() => setArp(!arp)} title="Devices ask for each other's address all the time">
                Show ARP noise
              </button>
            </div>
            {graph.data && graph.data.buckets.length > 1 && (
              <Timeline
                buckets={graph.data.buckets}
                bucketSec={graph.data.bucket_sec}
                shown={packets.length > 1 ? [packets[0].ts, packets[packets.length - 1].ts] : null}
                at={packets.find((p) => p.num === chosen)?.ts ?? 0}
                onJump={(t) => void jumpTo(t)}
              />
            )}
            {packets.length ? (
              <PacketList packets={packets} held={held} fresh={fresh} chosen={chosen} name={name} older={packets.length < now.matched} jump={jump} onHold={hold} onOlder={() => void older()} onChoose={setChosen} />
            ) : now.ring_total ? (
              <StateView kind="empty" title="No packet matches" action={<button type="button" className="btn" onClick={() => { setProto(''); setArp(true); go(''); }}>Show all packets</button>}>
                {formatNum(now.ring_total)} packets are held. {filter && FIELDS}
              </StateView>
            ) : (
              <StateView
                kind="empty"
                title={on ? 'No packet yet' : 'Nothing is captured'}
                action={isAdmin && !on && <button type="button" className="btn btn-white" onClick={() => void toggle()}>Start capture</button>}
              >
                {on ? 'The capture runs, but no traffic arrived so far.' : 'Start the capture, or open a recording under Evidence.'}
              </StateView>
            )}
          </>
        )}
      </section>
      {chosen > 0 && !device && (!tab || tab === 'files') && <PacketPanel num={chosen} onFilter={(f) => go(f)} onGo={onNavigate} onClose={() => setChosen(0)} />}
    </div>
  );
}
