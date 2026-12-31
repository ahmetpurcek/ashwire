import * as Dialog from '@radix-ui/react-dialog';
import { Download, FolderOpen, Sparkles, X } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import type { NavKey } from '../App';
import { useConfirm } from '../components/ConfirmContext';
import { Skeleton, StateView } from '../components/State';
import { useToast } from '../components/ToastContext';
import { useDeviceActions } from '../lib/actions';
import { api } from '../lib/api';
import { nameOf } from '../lib/device';
import { formatBytes, formatNum } from '../lib/format';
import { useDevices } from '../lib/live';
import type { Bucket, PacketsAnswer } from '../lib/packets';
import { readRoute, replaceParam } from '../lib/route';
import type { SiphonPacketSummary, SystemStatus } from '../lib/types';
import { useLoad } from '../lib/useLoad';
import { ashWs } from '../lib/ws';
import { singleKeysOn } from '../shell/Shortcuts';
import { Conversations } from './siphon/Conversations';
import { Evidence } from './siphon/Evidence';
import { Files } from './siphon/Files';
import { Graph } from './siphon/Graph';
import { Inspector } from './siphon/Inspector';
import { PacketList } from './siphon/PacketList';
import { Rail } from './siphon/Rail';
import { Stream } from './siphon/Stream';

const VIEWS = [['', 'Packets'], ['conversations', 'Conversations'], ['graph', 'Traffic graph'], ['files', 'Files'], ['stream', 'Stream']] as const;
const PROTOS = ['TCP', 'UDP', 'DNS', 'HTTP', 'TLS', 'QUIC', 'ARP', 'ICMP', 'DHCP', 'SMB2', 'KRB', 'MQTT', 'MODBUS'];
const TIMES = [['clock', 'Clock'], ['rel', 'Relative'], ['delta', 'Delta']] as const;
const READY: Array<[string, string]> = [
  ['tcp.flags.syn == 1 && tcp.flags.ack == 0', 'New connections'],
  ['tcp.flags.rst == 1', 'Refused or broken off'],
  ['port == 445 || port == 139', 'File sharing'],
  ['port == 22 || port == 3389 || port == 5900', 'Remote access'],
];
const PAGE = 500;
const FIELDS = 'Compare with ==, != or contains, join with && or ||. Fields: ip, ip.src, ip.dst, port, tcp.port, udp.port, mac, proto, domain, tls.sni, http.host, dns.qry.name, frame.len, tcp.flags, info.';

/* `ip == 10.0.0.5` in the address is the device chosen on the left, the rest is the filter. */
const split = (param: string): [target: string, filter: string] => {
  const m = /^\s*ip\s*==\s*([0-9a-fA-F:.]+)\s*(?:&&\s*\((.*)\)\s*)?$/.exec(param);
  return m ? [m[1], m[2] ?? ''] : ['', param];
};
const join = (target: string, filter: string) => (target ? `ip == ${target}${filter ? ` && (${filter})` : ''}` : filter);

export function SiphonPage({ status, isAdmin, device, confirmStart, onNavigate }: { status: SystemStatus | null; isAdmin: boolean; device: string; confirmStart: () => Promise<boolean>; onNavigate: (page: NavKey, param?: string) => void }) {
  const [at, setAt] = useState(() => readRoute().param);
  useEffect(() => {
    const f = () => readRoute().page === 'siphon' && setAt(readRoute().param);
    window.addEventListener('hashchange', f);
    return () => window.removeEventListener('hashchange', f);
  }, []);
  /* a stream or the evidence has an address of its own; device and filter stay as they were */
  const special = at.startsWith('stream:') || at === 'evidence' || VIEWS.some(([k]) => k && k === at);
  const [last, setLast] = useState(special ? '' : at);
  useEffect(() => {
    if (!special) setLast(at);
  }, [at, special]);
  const [target, filter] = split(last), view = at.startsWith('stream:') ? 'stream' : special && at !== 'evidence' ? at : '';

  const devices = useDevices(), act = useDeviceActions(), confirm = useConfirm(), { push } = useToast();
  const [text, setText] = useState(filter), [proto, setProto] = useState(''), [hideArp, setHideArp] = useState(true), [time, setTime] = useState<'clock' | 'rel' | 'delta'>('clock');
  const [files, setFiles] = useState(at === 'evidence');
  const [paused, setPaused] = useState(false), [scrolled, setScrolled] = useState(false), [fresh, setFresh] = useState(0), [chosen, setChosen] = useState(0), [jump, setJump] = useState<{ t: number } | null>(null);
  const held = paused || scrolled;
  useEffect(() => setText(filter), [filter]);
  useEffect(() => {
    if (at === 'evidence') setFiles(true);
  }, [at]);

  const expr = [target && `ip == ${target}`, hideArp && proto !== 'ARP' && !/\barp\b/i.test(filter) && '!arp', proto.toLowerCase(), filter && `(${filter})`].filter(Boolean).join(' && ');
  const url = useCallback((limit: number, offset = 0) => `/api/siphon/packets?${new URLSearchParams({ limit: String(limit), offset: String(offset), filter: expr })}`, [expr]);
  /* Held: only the state of the capture goes on, the packets stay. */
  const live = useLoad<PacketsAnswer>(url(view || held ? 1 : PAGE), { on: ['siphon_live'], every: 5, gap: view || held ? 3 : 1 });
  const [now, setNow] = useState<PacketsAnswer | null>(null), [packets, setPackets] = useState<SiphonPacketSummary[]>([]);
  useEffect(() => {
    if (!live.data) return;
    setNow(live.data);
    if (!held && !view) setPackets(live.data.packets);
  }, [live.data]);   // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    if (!held) return setFresh(0);
    return ashWs.subscribe((e) => e.type === 'siphon_live' && setFresh((n) => n + Number(e.data?.count ?? 0)));
  }, [held]);
  useEffect(() => {
    setScrolled(false);
    setPaused(false);
  }, [expr]);

  const name = useCallback(
    (ip: string) => {
      const d = devices.byIp.get(ip);
      return d?.hostname ?? '';
    },
    [devices],
  );
  const go = (param: string) => onNavigate('siphon', param);
  const show = (t: string, f: string) => go(join(t, f));
  const follow = () => {
    setPaused(false);
    setScrolled(false);
  };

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
    go(last);
    setPaused(true);
    let page: SiphonPacketSummary[] = [];
    try {
      const { buckets: b } = await api.get<{ buckets: Bucket[] }>('/api/siphon/iograph'), all = b.reduce((n, x) => n + x.pkts, 0), after = b.filter((x) => x.t >= t).reduce((n, x) => n + x.pkts, 0);
      let offset = Math.max(0, Math.round(((now?.matched ?? 0) * after) / Math.max(1, all)) - PAGE / 2);
      for (let i = 0; i < 6; i++) {
        page = (await api.get<PacketsAnswer>(url(PAGE, offset))).packets;
        if (!page.length || (page[0].ts <= t && page[page.length - 1].ts >= t) || (page[0].ts > t && page.length < PAGE) || (offset === 0 && page[page.length - 1].ts < t)) break;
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
    try {
      const r = await api.post<{ filter?: string }>('/api/ai/chat', { nl_filter: text.trim() });
      if (r.filter) show(target, r.filter);
      else push('The AI Analyst found no filter for this', 'error');
    } catch (e) {
      push(e instanceof Error ? e.message : 'The AI Analyst did not answer', 'error');
    }
  }

  async function toggle() {
    if ((now?.capture_mode ?? 0) > 0) return void act.run(() => api.post('/api/siphon/stop', {}), 'Capture stopped');
    if (!(await confirmStart())) return;
    try {
      const r = await api.post<{ message?: string }>('/api/siphon/start', target ? { target_ip: target } : {});
      push(r.message ?? 'Capture started');
    } catch (e) {
      push(e instanceof Error ? e.message : 'The capture did not start', 'error');
    }
  }

  async function clear() {
    const f = now?.loaded_pcap;
    if (!f && !(await confirm({ title: 'Clear the packet list?', effects: ['SIPHON forgets every packet it holds, also for streams and files.', 'Alerts, evidence and recordings stay.', 'This cannot be undone.'], confirmLabel: 'Clear the list', danger: true }))) return;
    if (await act.run(() => api.post('/api/siphon/clear'), f ? `${f.filename} is closed` : 'The list is empty')) {
      setPackets([]);
      setChosen(0);
      follow();
    }
  }

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const el = e.target as HTMLElement;
      if (el.closest?.('input, textarea, select, button, a, summary, [role="menu"]') || document.querySelector('[role="dialog"], [role="alertdialog"]')) return;
      if (e.key === 'Escape' && chosen && !device) setChosen(0);
      else if (e.key === ' ' && singleKeysOn()) {
        e.preventDefault();
        if (held) follow();
        else setPaused(true);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  });

  if (!now) return live.error ? <StateView kind="error" title="The packets did not load" action={<button type="button" className="btn btn-white" onClick={live.reload}>Try again</button>}>{live.error}</StateView> : <Skeleton rows={9} />;

  const on = now.capture_mode > 0, pcap = now.loaded_pcap, d = devices.byIp.get(target), invalid = Boolean(filter) && !now.filter_valid;
  const blind = on && !pcap && d && !d.is_local && !d.is_gateway && !d.redirected && !now.mirror_suspected && !status?.demo_mode && status?.capture_policy !== 'mirror' && !['Agent', 'Router Flow'].includes(d.scope_mode) ? d : null;

  return (
    <div className="bench">
      <Rail
        now={now}
        isAdmin={isAdmin}
        demo={Boolean(status?.demo_mode)}
        target={target}
        blind={blind}
        paused={held}
        hideArp={hideArp}
        proto={proto}
        onTarget={(ip) => show(ip, filter)}
        onToggle={() => void toggle()}
        onPause={() => (held ? follow() : setPaused(true))}
        onClear={() => void clear()}
        onHideArp={setHideArp}
        onProto={(p) => {
          setProto(p);
          if (view) go(last);
        }}
      />
      <div className="bench-work">
        <section className="panel bench-main ward" aria-label="Traffic">
          <header className="bench-head">
            <h2 className="truncate">{target ? (d ? nameOf(d) : target) : 'All traffic'}</h2>
            <p className="secondary">
              {expr && now.matched !== now.ring_total ? `${formatNum(now.matched)} of ${formatNum(now.ring_total)}` : formatNum(now.ring_total)} packets
            </p>
            <div className="seg seg-small" role="group" aria-label="View">
              {VIEWS.map(([k, t]) => (
                <button key={k} type="button" aria-pressed={view === k} onClick={() => go(k || last)}>
                  {t}
                </button>
              ))}
            </div>
            <div className="tools-row">
              <a className="btn btn-sm" href="/api/siphon/export" download>
                <Download size={13} aria-hidden="true" />
                Export
              </a>
              <button type="button" className="btn btn-sm" onClick={() => setFiles(true)}>
                <FolderOpen size={13} aria-hidden="true" />
                Open file
              </button>
            </div>
          </header>

          {pcap && (
            <p className="ward-lost">
              <span>
                <b>{pcap.filename}</b> is open{pcap.source === 'evidence' && ', evidence'}: {formatNum(pcap.packets)} packets, {formatBytes(pcap.bytes)}
                {pcap.span_sec > 0 && `, ${pcap.span_sec.toFixed(1)} s`}
                {pcap.hosts > 0 && `, ${pcap.hosts} devices`}. {pcap.mode === 'ids_replay' ? `WARDEN raised ${pcap.alerts} alert${pcap.alerts === 1 ? '' : 's'}.` : 'WARDEN did not check it.'}
                {pcap.packets > now.ring_total && ` The last ${formatNum(now.ring_total)} are held.`}
              </span>
              {isAdmin && (
                <button type="button" className="btn btn-sm" onClick={() => void clear()}>
                  Close file
                </button>
              )}
            </p>
          )}

          {view === 'conversations' && <Conversations target={target} paused={held} onPick={(a, b) => show('', `ip == ${a} && ip == ${b}`)} />}
          {view === 'graph' && <Graph paused={held} onJump={(t) => void jumpTo(t)} />}
          {view === 'files' && (
            <Files
              onPacket={(n) => {
                setChosen(n);
                go(last);
              }}
            />
          )}
          {view === 'stream' && <Stream param={at} onOpen={go} />}

          {!view && (
            <>
              <form
                className="bench-filter"
                onSubmit={(e) => {
                  e.preventDefault();
                  show(target, text.trim());
                }}
              >
                <label className="dash-search" data-bad={invalid}>
                  <input value={text} onChange={(e) => setText(e.target.value)} list="siphon-ready" placeholder="tcp.port == 443 && !dns, or plain English and AI filter" aria-label="Filter" aria-invalid={invalid} spellCheck={false} />
                  <datalist id="siphon-ready">
                    {READY.map(([f, t]) => (
                      <option key={f} value={f}>
                        {t}
                      </option>
                    ))}
                  </datalist>
                  {(text || filter) && (
                    <button type="button" className="find-clear" aria-label="Clear the filter" onClick={() => (filter ? show(target, '') : setText(''))}>
                      <X size={14} aria-hidden="true" />
                    </button>
                  )}
                </label>
                <button type="submit" className="btn btn-white">
                  Apply
                </button>
                <button type="button" className="btn" disabled={!text.trim()} onClick={() => void ask()}>
                  <Sparkles size={14} aria-hidden="true" />
                  AI filter
                </button>
              </form>
              <div className="ward-tools">
                <div className="dash-chips" role="group" aria-label="Protocol">
                  <button type="button" className="fchip" aria-pressed={!proto} onClick={() => setProto('')}>
                    All
                  </button>
                  {PROTOS.map((p) => (
                    <button key={p} type="button" className="fchip" aria-pressed={proto === p} onClick={() => setProto(proto === p ? '' : p)}>
                      {p}
                    </button>
                  ))}
                </div>
                <button type="button" className="fchip" aria-pressed={!held} onClick={() => (held ? follow() : setPaused(true))} title="Stay at the newest packet">
                  Auto-scroll
                </button>
                <div className="seg seg-small" role="group" aria-label="Time">
                  {TIMES.map(([k, t]) => (
                    <button key={k} type="button" aria-pressed={time === k} onClick={() => setTime(k)}>
                      {t}
                    </button>
                  ))}
                </div>
              </div>
              {invalid && <p className="ward-lost" role="alert">SIPHON does not understand this filter, so it shows everything. {FIELDS}</p>}
              {packets.length ? (
                <PacketList packets={packets} held={held} fresh={fresh} chosen={chosen} time={time} name={name} older={packets.length < now.matched} jump={jump} onHold={setScrolled} onFollow={follow} onOlder={() => void older()} onChoose={setChosen} />
              ) : now.ring_total ? (
                <StateView kind="empty" title="No packet matches" action={<button type="button" className="btn" onClick={() => { setProto(''); setHideArp(false); go(''); }}>Show all packets</button>}>
                  {filter ? FIELDS : d ? `Nothing of ${nameOf(d)} passed here yet.` : ''}
                </StateView>
              ) : (
                <StateView kind="empty" title={on ? 'No packet yet' : 'Nothing is captured'} action={isAdmin && !on && <button type="button" className="btn btn-white" onClick={() => void toggle()}>Start capture</button>}>
                  {on ? 'The capture runs, but no traffic arrived so far.' : 'Start the capture on the left, or open a file.'}
                </StateView>
              )}
            </>
          )}
        </section>
        {!view && chosen > 0 && <Inspector num={chosen} onFollow={go} onConnection={(a, b) => show('', `ip == ${a} && ip == ${b}`)} onClose={() => setChosen(0)} />}
      </div>

      <Dialog.Root
        open={files}
        onOpenChange={(o) => {
          setFiles(o);
          if (!o && at === 'evidence') {
            replaceParam('siphon', last);
            setAt(last);
          }
        }}
      >
        <Dialog.Portal>
          <Dialog.Overlay className="dialog-overlay" />
          <Dialog.Content className="dialog-content bench-dialog" aria-describedby={undefined}>
            <div className="dialog-header">
              <Dialog.Title asChild>
                <h2>Open a capture or saved evidence</h2>
              </Dialog.Title>
              <Dialog.Close asChild>
                <button type="button" className="btn btn-ghost btn-icon" aria-label="Close">
                  <X size={15} aria-hidden="true" />
                </button>
              </Dialog.Close>
            </div>
            <Evidence
              isAdmin={isAdmin}
              onGo={onNavigate}
              onOpened={() => {
                setFiles(false);
                setChosen(0);
                go('');
              }}
            />
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </div>
  );
}
