import * as Dialog from '@radix-ui/react-dialog';
import { ChevronDown, Download, FolderOpen, Network, SlidersHorizontal, Sparkles, X } from 'lucide-react';
import { useCallback, useEffect, useMemo, useState } from 'react';
import type { NavKey } from '../App';
import { useConfirm } from '../components/ConfirmContext';
import { DevicePicker } from '../components/DevicePicker';
import { Pop } from '../components/Pop';
import { Skeleton, StateView } from '../components/State';
import { useToast } from '../components/ToastContext';
import { useDeviceActions } from '../lib/actions';
import { api } from '../lib/api';
import { ATTACKING, measured, nameOf } from '../lib/device';
import { formatBytes, formatNum, formatRate } from '../lib/format';
import { useDevices } from '../lib/live';
import type { Bucket, Conversation, PacketsAnswer } from '../lib/packets';
import { readRoute, replaceParam } from '../lib/route';
import { RISK_HIGH } from '../lib/risk';
import type { AtlasGraphResponse, DeviceItem, SiphonPacketSummary, SystemStatus } from '../lib/types';
import { useLoad } from '../lib/useLoad';
import { ashWs } from '../lib/ws';
import { singleKeysOn } from '../shell/Shortcuts';
import { Conversations } from './siphon/Conversations';
import { Evidence } from './siphon/Evidence';
import { Files } from './siphon/Files';
import { Graph } from './siphon/Graph';
import { Inspector } from './siphon/Inspector';
import { PacketList } from './siphon/PacketList';
import { CaptureOptions } from './siphon/CaptureOptions';
import { Stream } from './siphon/Stream';
import { Busiest, Pulse, Talkers } from './siphon/Pulse';
import { Wire } from './siphon/Wire';

const VIEWS = [['', 'Packets'], ['conversations', 'Conversations'], ['graph', 'Graph'], ['files', 'Files'], ['stream', 'Stream']] as const;
/* the engine counts these for all packets it holds */
const COUNTED: Record<string, keyof PacketsAnswer['stats']> = { TCP: 'tcp', UDP: 'udp', DNS: 'dns', HTTP: 'http', TLS: 'tls', ARP: 'arp', ICMP: 'icmp', DHCP: 'dhcp' };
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
  const [easy, setEasy] = useState(() => localStorage.getItem('ashwire.packets') !== 'technical');
  const [wire, setWire] = useState(() => localStorage.getItem('ashwire.packets') === 'wireshark'), panes = wire && !view;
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

  /* ---- who talks to whom ---- */
  const [layer, setLayer] = useState(-1);
  const conv = useLoad<{ conversations: Conversation[] }>('/api/siphon/conversations?sort=0', { every: held ? 0 : 5 }), graph = useLoad<AtlasGraphResponse>('/api/atlas/graph?external=1', { every: 15 });
  const talks = conv.data?.conversations ?? [], outside = useMemo(() => (graph.data?.nodes ?? []).filter((n) => n.kind === 7), [graph.data]);
  const sites = useMemo(() => new Map(outside.map((n) => [n.ip, n.domain || n.ptr_host || n.ip])), [outside]);

  const name = useCallback(
    (ip: string) => {
      const d = devices.byIp.get(ip);
      return d ? d.hostname ?? '' : sites.get(ip) ?? '';
    },
    [devices, sites],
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

  const loud = [...devices.list].sort((a, b) => (b.bps_out ?? 0) - (a.bps_out ?? 0))[0];
  const mine = target ? talks.filter((c) => c.ip_a === target || c.ip_b === target) : [], partners = new Set(mine.map((c) => (c.ip_a === target ? c.ip_b : c.ip_a))).size, stopped = pcap ? 0 : outside.filter((n) => n.is_blocked && n.ext_lan_peers?.includes(target)).length;
  const headline = pcap ? pcap.filename : !on ? 'Nothing is captured' : target ? `${d ? nameOf(d) : target} ${partners ? `talks to ${partners} address${partners === 1 ? '' : 'es'}` : 'is quiet'}` : loud && (loud.bps_out ?? 0) > 0 ? `${nameOf(loud)} sends the most` : 'The network is quiet';

  return (
    <div className="deck" data-wire={panes || undefined}>
      <section className="panel deck-main ward" aria-label="Traffic">
          <header className="bench-head">
            <h2 className="truncate">{headline}</h2>
            <p className="secondary">
              {expr && now.matched !== now.ring_total ? `${formatNum(now.matched)} of ${formatNum(now.ring_total)}` : formatNum(now.ring_total)} packets
              {stopped > 0 && `, ${stopped} of its sites blocked`}
            </p>
            <div className="seg seg-small" role="group" aria-label="View">
              {VIEWS.map(([k, t]) => (
                <button key={k} type="button" aria-pressed={view === k} onClick={() => go(k || last)}>
                  {t}
                </button>
              ))}
            </div>
          </header>

          <Talkers
            target={target}
            talks={pcap ? talks : null}
            onChoose={(ip) => show(ip === target ? '' : ip, filter)}
            all={
              <Pop title="Whose traffic" className="talker-all" wide={360} label={<>{!target ? 'All devices' : d ? nameOf(d) : target} <ChevronDown size={14} aria-hidden="true" /></>}>
                {(close) => (
                  <div className="pop-picker">
                    <DevicePicker
                      chosen={new Set([target])}
                      first={
                        <button
                          type="button"
                          role="option"
                          aria-selected={!target}
                          className="picker-row picker-all"
                          onClick={() => {
                            show('', filter);
                            close();
                          }}
                        >
                          <Network size={22} strokeWidth={1.6} aria-hidden="true" />
                          <span>
                            <b>All devices</b>
                            <small>{formatNum(devices.list.length)} in total</small>
                          </span>
                        </button>
                      }
                      onChoose={(x) => {
                        show(x.ip === target ? '' : x.ip, filter);
                        close();
                      }}
                      note={(x: DeviceItem) => ((x.attack_score ?? 0) >= ATTACKING || x.arp_blocked || (measured(x) && x.risk >= RISK_HIGH) ? <small className="picker-note">{x.arp_blocked ? 'cut off' : (x.attack_score ?? 0) >= ATTACKING ? 'attacks' : 'high risk'}</small> : null)}
                    />
                  </div>
                )}
              </Pop>
            }
          />
          <Pulse paused={held} onJump={(t) => void jumpTo(t)} onGraph={() => go('graph')}>
            {!view && (
              <>
                <button type="button" className="fchip" aria-pressed={!held} onClick={() => (held ? follow() : setPaused(true))} title="Stay at the newest packet">
                  Auto-scroll
                </button>
                {(!easy || wire) && (
                  <div className="seg seg-small" role="group" aria-label="Time">
                    {TIMES.map(([k, t]) => (
                      <button key={k} type="button" aria-pressed={time === k} onClick={() => setTime(k)}>
                        {t}
                      </button>
                    ))}
                  </div>
                )}
              </>
            )}
          </Pulse>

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
                  {PROTOS.filter((p) => p === proto || (COUNTED[p] && now.stats[COUNTED[p]] > 0)).map((p) => (
                    <button key={p} type="button" className="fchip" aria-pressed={proto === p} onClick={() => setProto(proto === p ? '' : p)}>
                      {p}
                      {COUNTED[p] && <span>{formatNum(now.stats[COUNTED[p]])}</span>}
                    </button>
                  ))}
                  <Pop title="Other protocols" className="fchip" wide={250} label={<>Other <ChevronDown size={13} aria-hidden="true" /></>}>
                    {(close) => (
                      <div className="pop-chips">
                        {PROTOS.filter((p) => p !== proto && !(COUNTED[p] && now.stats[COUNTED[p]] > 0)).map((p) => (
                          <button
                            key={p}
                            type="button"
                            className="fchip"
                            onClick={() => {
                              setProto(p);
                              close();
                            }}
                          >
                            {p}
                          </button>
                        ))}
                      </div>
                    )}
                  </Pop>
                </div>
                <div className="seg seg-small" role="group" aria-label="How to show the packets">
                  {([[false, 'Normal', 'Every packet in one line, with its technical details'], [true, 'Advanced', 'What each packet does, in plain words, with the devices']] as const).map(([k, t, what]) => (
                    <button
                      key={t}
                      type="button"
                      aria-pressed={!wire && easy === k}
                      title={what}
                      onClick={() => {
                        setWire(false);
                        localStorage.setItem('ashwire.packets', k ? 'easy' : 'technical');
                        setEasy(k);
                      }}
                    >
                      {t}
                    </button>
                  ))}
                  <button
                    type="button"
                    aria-pressed={wire}
                    title="Packet list, fields and bytes in three panes"
                    onClick={() => {
                      localStorage.setItem('ashwire.packets', 'wireshark');
                      setWire(true);
                    }}
                  >
                    Wireshark
                  </button>
                </div>
              </div>
              {invalid && <p className="ward-lost" role="alert">SIPHON does not understand this filter, so it shows everything. {FIELDS}</p>}
              {packets.length && wire ? (
                <Wire packets={packets} matched={now.matched} total={now.ring_total} held={held} fresh={fresh} chosen={chosen} time={time} name={name} older={packets.length < now.matched} jump={jump} onHold={setScrolled} onFollow={follow} onOlder={() => void older()} onChoose={setChosen} onFilter={(f) => show(target, filter ? `(${filter}) && ${f}` : f)} onStream={go} onConnection={(a, b) => show('', `ip == ${a} && ip == ${b}`)} />
              ) : packets.length ? (
                <PacketList packets={packets} easy={easy} held={held} fresh={fresh} chosen={chosen} time={easy ? 'clock' : time} name={name} older={packets.length < now.matched} jump={jump} onHold={setScrolled} onFollow={follow} onOlder={() => void older()} onChoose={setChosen} />
              ) : now.ring_total ? (
                <StateView kind="empty" title="No packet matches" action={<button type="button" className="btn" onClick={() => { setProto(''); setHideArp(false); go(''); }}>Show all packets</button>}>
                  {filter ? FIELDS : d ? `Nothing of ${nameOf(d)} passed here yet.` : ''}
                </StateView>
              ) : (
                <StateView kind="empty" title={on ? 'No packet yet' : 'Nothing is captured'} action={isAdmin && !on && <button type="button" className="btn btn-white" onClick={() => void toggle()}>Start capture</button>}>
                  {on ? 'The capture runs, but no traffic arrived so far.' : 'Start the capture, or open a file.'}
                </StateView>
              )}
            </>
          )}
        </section>

      <div className="deck-side">
        <section className="panel cap" aria-label="Capture">
          <header>
            <span className="cap-state" data-on={on && !held}>
              {pcap ? 'A file is open' : !on ? 'Capture is off' : held ? 'List paused' : 'Capturing'}
            </span>
            <small>{pcap ? pcap.filename : now.mirror_suspected ? 'from the mirror port' : now.arp_spoof_running ? `${now.arp_spoof_targets} devices redirected` : on ? 'this computer and broadcasts' : ''}</small>
          </header>
          <div className="tools-row">
            {isAdmin && (
              <button type="button" className={`btn btn-sm ${on ? '' : 'btn-white'}`} onClick={() => void toggle()}>
                {on ? 'Stop' : 'Start capture'}
              </button>
            )}
            <button type="button" className="btn btn-sm" aria-pressed={held} onClick={() => (held ? follow() : setPaused(true))} title="Space">
              {held ? 'Resume' : 'Pause'}
            </button>
            {isAdmin && (
              <button type="button" className="btn btn-sm" onClick={() => void clear()}>
                {pcap ? 'Close file' : 'Clear'}
              </button>
            )}
            <button type="button" className="btn btn-sm" onClick={() => setFiles(true)}>
              <FolderOpen size={14} aria-hidden="true" />
              Open file
            </button>
            <a className="btn btn-sm" href="/api/siphon/export" download>
              <Download size={14} aria-hidden="true" />
              Export
            </a>
            <Pop
              title="Recording, capture filter and TLS keys"
              label={
                <>
                  <SlidersHorizontal size={14} aria-hidden="true" />
                  {now.recording ? `Recording, ${formatBytes(now.record_bytes)}` : 'Record and more'}
                </>
              }
              wide={380}
            >
              {() => <CaptureOptions now={now} isAdmin={isAdmin} demo={Boolean(status?.demo_mode)} hideArp={hideArp} onHideArp={setHideArp} />}
            </Pop>
          </div>
          {blind && (
            <div className="dv-warn">
              Most traffic of {nameOf(blind)} does not pass here.
              {isAdmin && (
                <button type="button" className="btn btn-sm btn-white" onClick={() => void act.redirect(blind, true)}>
                  Redirect it
                </button>
              )}
            </div>
          )}
          {on && now.capture_mode === 1 && !pcap && <p className="dv-warn">Only connections of this computer, without content. Start Ashwire as root to see packets.</p>}
        </section>
        {!panes && <section className="panel" aria-label="Details">
          {chosen > 0 ? (
            <Inspector num={chosen} near={packets} name={name} layer={layer} onLayer={setLayer} onStep={setChosen} onFollow={go} onConnection={(a, b) => show('', `ip == ${a} && ip == ${b}`)} onClose={() => setChosen(0)} />
          ) : (
            <Busiest list={talks} target={target} site={(ip) => sites.get(ip)} onPick={(a, b) => show('', `ip == ${a} && ip == ${b}`)} onAll={() => go('conversations')} />
          )}
        </section>}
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
