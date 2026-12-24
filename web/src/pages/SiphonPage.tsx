import React, { useCallback, useEffect, useState } from 'react';
import * as Switch from '@radix-ui/react-switch';
import { ChevronDown, ChevronRight, Download, KeyRound, Sparkles, Upload } from 'lucide-react';
import { api } from '../lib/api';
import { formatBytes, formatHexDump, formatNum, hexToAscii } from '../lib/format';
import type { DeviceItem, DevicesResponse, SiphonPacketDetail, SiphonPacketSummary } from '../lib/types';
import { useToast } from '../components/ToastContext';

interface PacketsResp {
  filter_valid: boolean;
  capture_mode: number;
  ring_total: number;
  matched: number;
  bpf?: string;
  packets: SiphonPacketSummary[];
  stats: {
    total: number;
    tcp: number;
    udp: number;
    dns: number;
    tls?: number;
    http?: number;
    arp: number;
    icmp: number;
    dhcp?: number;
  };
}

interface IoGraphResp {
  bucket_sec: number;
  total_pkts: number;
  total_bytes: number;
  buckets: Array<{ t: number; pkts: number; bytes: number; tcp: number; udp: number; web: number; dns: number }>;
}

interface ConvResp {
  conversations: Array<{
    ip_a: string;
    ip_b: string;
    proto: string;
    top_app: string;
    top_port: number;
    total_pkts: number;
    total_bytes: number;
  }>;
}

interface ObjectsResp {
  objects: Array<{
    index: number;
    packet_no: number;
    protocol: string;
    src_ip: string;
    dst_ip: string;
    filename: string;
    content_type: string;
    size: number;
  }>;
}

const PROTO_CHIPS = [
  'ALL',
  'TCP',
  'UDP',
  'DNS',
  'HTTP',
  'TLS',
  'QUIC',
  'ARP',
  'ICMP',
  '!ARP',
  'SMB2',
  'KRB',
  'MQTT',
  'MODBUS',
];

function protoColor(p: string): string {
  const u = (p || '').toUpperCase();
  if (u === 'HTTP' || u === 'TLS' || u === 'HTTPS') return 'var(--amber)';
  if (u === 'DNS' || u === 'UDP') return '#7BA6D4';
  if (u === 'ICMP' || u === 'ARP') return '#FF6B70';
  return 'var(--ink-primary)';
}

export function SiphonPage({ isAdmin, initialFilter = '' }: { isAdmin: boolean; initialFilter?: string }) {
  const { push } = useToast();
  const [view, setView] = useState<'packets' | 'conversations' | 'graph' | 'files' | 'stream'>('packets');
  const [devices, setDevices] = useState<DeviceItem[]>([]);
  const [selectedDevice, setSelectedDevice] = useState('');
  const [hideArp, setHideArp] = useState(true);
  const [protoChip, setProtoChip] = useState('ALL');
  const [timeFmt, setTimeFmt] = useState<'clock' | 'rel' | 'delta'>('clock');
  const [paused, setPaused] = useState(false);

  const [filterInput, setFilterInput] = useState(initialFilter);
  const [appliedFilter, setAppliedFilter] = useState(initialFilter);
  const [advOpen, setAdvOpen] = useState(false);
  const [bpfInput, setBpfInput] = useState('');

  const [pktResp, setPktResp] = useState<PacketsResp | null>(null);
  const [detail, setDetail] = useState<SiphonPacketDetail | null>(null);
  const [showHex, setShowHex] = useState(false);
  const [expandedLayer, setExpandedLayer] = useState<number>(-1);

  const [convs, setConvs] = useState<ConvResp['conversations']>([]);
  const [ioGraph, setIoGraph] = useState<IoGraphResp | null>(null);
  const [objects, setObjects] = useState<ObjectsResp['objects']>([]);

  const [streamReq, setStreamReq] = useState({ ip_a: '', port_a: '', ip_b: '', port_b: '' });
  const [streamData, setStreamData] = useState<{
    decrypted: boolean;
    tls_info: string;
    c2s_bytes: number;
    s2c_bytes: number;
    c2s_hex: string;
    s2c_hex: string;
  } | null>(null);

  useEffect(() => {
    api
      .get<DevicesResponse>('/api/devices')
      .then((r) => setDevices(r.devices || []))
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (initialFilter) {
      setFilterInput(initialFilter);
      setAppliedFilter(initialFilter);
    }
  }, [initialFilter]);

  const composeFilter = useCallback(() => {
    const parts: string[] = [];
    if (selectedDevice) parts.push(`ip == ${selectedDevice}`);
    if (hideArp && protoChip !== 'ARP') parts.push('!arp');
    if (protoChip !== 'ALL') {
      if (protoChip === '!ARP') parts.push('!arp');
      else parts.push(protoChip.toLowerCase());
    }
    if (appliedFilter.trim()) parts.push(`(${appliedFilter.trim()})`);
    return parts.join(' && ');
  }, [selectedDevice, hideArp, protoChip, appliedFilter]);

  const loadPackets = useCallback(() => {
    if (paused) return;
    const expr = composeFilter();
    const params = new URLSearchParams({ limit: '160' });
    if (expr) params.set('filter', expr);
    api
      .get<PacketsResp>(`/api/siphon/packets?${params.toString()}`)
      .then((res) => {
        setPktResp(res);
        if (res.bpf !== undefined && !bpfInput) setBpfInput(res.bpf);
      })
      .catch(() => {});
  }, [composeFilter, paused, bpfInput]);

  useEffect(() => {
    loadPackets();
    const t = window.setInterval(loadPackets, 3000);
    return () => window.clearInterval(t);
  }, [loadPackets]);

  useEffect(() => {
    if (view === 'conversations') {
      api
        .get<ConvResp>('/api/siphon/conversations?sort=0')
        .then((r) => setConvs(r.conversations || []))
        .catch(() => {});
    }
    if (view === 'graph') {
      api.get<IoGraphResp>('/api/siphon/iograph').then(setIoGraph).catch(() => {});
    }
    if (view === 'files') {
      api
        .get<ObjectsResp>('/api/siphon/objects')
        .then((r) => setObjects(r.objects || []))
        .catch(() => {});
    }
  }, [view]);

  function inspectPacket(num: number) {
    setExpandedLayer(-1);
    api.get<SiphonPacketDetail>(`/api/siphon/packets/${num}`).then(setDetail).catch(() => {});
  }

  async function runAiFilter() {
    if (!filterInput.trim()) return;
    try {
      const res = await api.post<{ ok: boolean; filter: string }>('/api/ai/chat', { nl_filter: filterInput.trim() });
      if (res.filter) {
        setFilterInput(res.filter);
        setAppliedFilter(res.filter);
        push(`AI Filter: ${res.filter}`);
      }
    } catch (err) {
      push(err instanceof Error ? err.message : 'AI filter failed', 'error');
    }
  }

  async function handlePcapUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const buf = await file.arrayBuffer();
      const res = await api.postRaw<{ packets: number; alerts: number; hosts: number }>(
        '/api/siphon/pcap/upload?run_ids=1',
        buf,
      );
      push(`PCAP loaded: ${res.packets} packets, ${res.alerts} alerts`);
      loadPackets();
    } catch (err) {
      push(err instanceof Error ? err.message : 'PCAP upload failed', 'error');
    } finally {
      e.target.value = '';
    }
  }

  async function handleKeylogUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const res = await api.postRaw<{ entries_loaded: number }>('/api/siphon/keylog', text, 'text/plain');
      push(`Loaded ${res.entries_loaded} TLS session keys`);
    } catch (err) {
      push(err instanceof Error ? err.message : 'Keylog upload failed', 'error');
    } finally {
      e.target.value = '';
    }
  }

  async function loadStream(req = streamReq) {
    if (!req.ip_a || !req.port_a || !req.ip_b || !req.port_b) return;
    try {
      const q = new URLSearchParams(req).toString();
      const res = await api.get<NonNullable<typeof streamData>>(`/api/siphon/stream?${q}`);
      setStreamData(res);
    } catch (err) {
      push(err instanceof Error ? err.message : 'Follow stream failed', 'error');
    }
  }

  const pkts = pktResp?.packets || [];
  const baseTs = pkts[0]?.ts || 0;
  const activeLayer = expandedLayer >= 0 ? detail?.layers[expandedLayer] : null;
  const capturing = (pktResp?.capture_mode ?? 0) > 0;

  // I/O Graph SVG
  const buckets = ioGraph?.buckets || [];
  const maxPkts = Math.max(1, ...buckets.map((b) => b.pkts));
  const chartW = 760,
    chartH = 210,
    padL = 42,
    padR = 14,
    padT = 14,
    padB = 26;
  const plotW = chartW - padL - padR,
    plotH = chartH - padT - padB;
  const mkPath = (fn: (b: IoGraphResp['buckets'][number]) => number) =>
    buckets
      .map((b, i) => {
        const x = padL + (buckets.length <= 1 ? 0 : (i / (buckets.length - 1)) * plotW);
        const y = padT + plotH - (fn(b) / maxPkts) * plotH;
        return `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');

  return (
    <div className="console-split">
      {/* LEFT RAIL: Select Device + Capture Controls + PCAP + Protocol Mix (exact siphon.png) */}
      <aside className="console-rail">
        <div className="panel-head-plain">
          <div>
            <div className="panel-title">SIPHON</div>
            <div className="muted" style={{ fontSize: 11.5 }}>
              Packet Inspector — live device traffic
            </div>
          </div>
          <span className="pill pill-amber">
            <span className={`dot ${capturing ? 'dot-ember' : ''}`} />
            {capturing ? 'Live Capture' : 'Idle'}
          </span>
        </div>

        {/* Select Device */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
          <div className="panel-head-plain">
            <span className="field-label">Select Device</span>
            <span className="mono" style={{ fontSize: 11.5, color: 'var(--amber)' }}>
              {selectedDevice || 'All devices'}
            </span>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 3, maxHeight: 175, overflowY: 'auto' }}>
            <button
              type="button"
              className="rail-row"
              data-selected={selectedDevice === ''}
              style={{ padding: '5px 9px', textAlign: 'left' }}
              onClick={() => setSelectedDevice('')}
            >
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 7, fontSize: 12 }}>
                <span className="dot dot-amber" /> All LAN devices
              </span>
            </button>
            {devices.map((d) => (
              <button
                key={d.ip}
                type="button"
                className="rail-row"
                data-selected={selectedDevice === d.ip}
                style={{ padding: '5px 9px', textAlign: 'left' }}
                onClick={() => setSelectedDevice(d.ip)}
              >
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 7 }}>
                  <span className={`dot ${d.arp_blocked || d.risk >= 60 ? 'dot-ember' : 'dot-amber'}`} />
                  <span className="mono" style={{ fontSize: 12 }}>
                    {d.ip}
                  </span>
                </span>
                <span className="muted truncate" style={{ fontSize: 11, maxWidth: 95 }}>
                  {d.hostname}
                </span>
              </button>
            ))}
          </div>
        </div>

        {/* Capture Controls */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8, paddingTop: 6, borderTop: '1px solid var(--border-subtle)' }}>
          <div className="panel-head-plain">
            <span className="field-label">Capture Controls</span>
            <span className="mono" style={{ fontSize: 11, color: paused ? 'var(--ink-muted)' : 'var(--amber)' }}>
              {paused ? 'paused' : 'live'}
            </span>
          </div>
          <div style={{ display: 'flex', gap: 6 }}>
            <button type="button" className={`btn btn-sm ${paused ? 'btn-amber' : ''}`} onClick={() => setPaused((v) => !v)}>
              {paused ? 'Resume' : 'Pause'}
            </button>
            {isAdmin && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() =>
                  api
                    .post('/api/siphon/clear')
                    .then(() => {
                      setDetail(null);
                      push('Packet list cleared');
                      loadPackets();
                    })
                    .catch((err) => push(err.message, 'error'))
                }
              >
                Clear List
              </button>
            )}
          </div>
          <div className="kv-row">
            <span style={{ fontSize: 12, color: 'var(--ink-secondary)' }}>Hide background ARP noise</span>
            <Switch.Root className="switch-root" checked={hideArp} onCheckedChange={setHideArp}>
              <Switch.Thumb className="switch-thumb" />
            </Switch.Root>
          </div>
        </div>

        {/* Advanced Capture (BPF + TLS Keylog) */}
        <div className="panel" style={{ padding: '7px 10px', gap: 7 }}>
          <button
            type="button"
            className="btn-ghost"
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              width: '100%',
              border: 0,
              padding: 0,
              fontSize: 12,
              fontWeight: 500,
            }}
            onClick={() => setAdvOpen((v) => !v)}
          >
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
              {advOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
              Advanced Capture
            </span>
            <span className="mono muted" style={{ fontSize: 10.5 }}>
              BPF · TLS Decrypt
            </span>
          </button>

          {advOpen && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 7, paddingTop: 6, borderTop: '1px solid var(--border-subtle)' }}>
              <div style={{ display: 'flex', gap: 5 }}>
                <input
                  className="input mono"
                  value={bpfInput}
                  onChange={(e) => setBpfInput(e.target.value)}
                  placeholder="BPF kernel filter (e.g. port 443)"
                  disabled={!isAdmin}
                />
                {isAdmin && (
                  <button
                    type="button"
                    className="btn btn-sm btn-amber"
                    onClick={() =>
                      api
                        .post('/api/siphon/bpf', { bpf: bpfInput.trim() })
                        .then(() => push('Kernel BPF updated'))
                        .catch((err) => push(err.message, 'error'))
                    }
                  >
                    Set
                  </button>
                )}
              </div>
              {isAdmin && (
                <label className="btn btn-sm" style={{ cursor: 'pointer', justifyContent: 'center' }}>
                  <KeyRound size={12} />
                  Upload SSLKEYLOGFILE
                  <input type="file" hidden onChange={handleKeylogUpload} />
                </label>
              )}
            </div>
          )}
        </div>

        {/* Protocol Mix (exact siphon.png 2x4 grid) */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6, paddingTop: 6, borderTop: '1px solid var(--border-subtle)' }}>
          <div className="panel-head-plain">
            <span className="field-label">Protocol Mix</span>
            <span className="mono muted" style={{ fontSize: 11 }}>
              {formatNum(pktResp?.stats.total ?? 0)} total
            </span>
          </div>
          <div className="grid-2" style={{ gap: '4px 12px', fontSize: 12 }}>
            {[
              { name: 'TCP', val: pktResp?.stats.tcp ?? 0, dot: 'dot-ember' },
              { name: 'UDP', val: pktResp?.stats.udp ?? 0, dot: 'dot-amber' },
              { name: 'DNS', val: pktResp?.stats.dns ?? 0, dot: 'dot-steel' },
              { name: 'TLS', val: pktResp?.stats.tls ?? 0, dot: 'dot-amber' },
              { name: 'HTTP', val: pktResp?.stats.http ?? 0, dot: 'dot-amber' },
              { name: 'ARP', val: pktResp?.stats.arp ?? 0, dot: 'dot-ember' },
              { name: 'ICMP', val: pktResp?.stats.icmp ?? 0, dot: 'dot-ember' },
              { name: 'DHCP', val: pktResp?.stats.dhcp ?? 0, dot: '' },
            ].map((pm) => (
              <div key={pm.name} className="kv-row">
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 11.5 }}>
                  <span className={`dot ${pm.dot}`} />
                  {pm.name}
                </span>
                <span className="mono" style={{ color: pm.val > 0 ? 'var(--amber)' : 'var(--ink-faint)', fontSize: 11.5 }}>
                  {formatNum(pm.val)}
                </span>
              </div>
            ))}
          </div>
        </div>
      </aside>

      {/* RIGHT WORKSPACE */}
      <section className="console-work">
        <div className="panel panel-flush">
          {/* Top Traffic Bar */}
          <div className="panel-head">
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <span className="panel-title mono">
                TRAFFIC · {selectedDevice || 'ALL'}
              </span>
              <span className="pill pill-amber mono">{formatNum(pktResp?.matched ?? pkts.length)} pkts</span>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
              <div className="seg-group">
                <button type="button" className="seg-btn" data-active={view === 'packets'} onClick={() => setView('packets')}>
                  Packets
                </button>
                <button type="button" className="seg-btn" data-active={view === 'conversations'} onClick={() => setView('conversations')}>
                  Conversations
                </button>
                <button type="button" className="seg-btn" data-active={view === 'graph'} onClick={() => setView('graph')}>
                  Traffic Graph
                </button>
                <button type="button" className="seg-btn" data-active={view === 'files'} onClick={() => setView('files')}>
                  Files
                </button>
                <button type="button" className="seg-btn" data-active={view === 'stream'} onClick={() => setView('stream')}>
                  Stream
                </button>
              </div>
              <a className="btn btn-sm" href="/api/siphon/export">
                <Download size={12} />
                Export
              </a>
              {isAdmin && (
                <label className="btn btn-sm" style={{ cursor: 'pointer' }}>
                  <Upload size={12} />
                  Open File
                  <input type="file" accept=".pcap,.pcapng,.cap" hidden onChange={handlePcapUpload} />
                </label>
              )}
              <div className="seg-group">
                {(['clock', 'rel', 'delta'] as const).map((tf) => (
                  <button
                    key={tf}
                    type="button"
                    className="seg-btn"
                    style={{ height: 24, padding: '0 7px', fontSize: 11 }}
                    data-active={timeFmt === tf}
                    onClick={() => setTimeFmt(tf)}
                  >
                    {tf === 'clock' ? 'Clock' : tf === 'rel' ? 'Rel' : 'Delta'}
                  </button>
                ))}
              </div>
            </div>
          </div>

          {/* Display Filter + 14 Quick Protocol Chips */}
          {view === 'packets' && (
            <div style={{ padding: '10px 12px', display: 'flex', flexDirection: 'column', gap: 8, borderBottom: '1px solid var(--border-hairline)' }}>
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  setAppliedFilter(filterInput);
                }}
                style={{ display: 'flex', alignItems: 'center', gap: 8 }}
              >
                <span className="muted" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
                  Filter:
                </span>
                <input
                  className="input mono"
                  value={filterInput}
                  onChange={(e) => setFilterInput(e.target.value)}
                  placeholder="e.g. !arp and tcp.port == 443 · or type plain English & click AI FILTER"
                  style={{ borderColor: pktResp && !pktResp.filter_valid ? 'var(--ember)' : undefined }}
                />
                <button type="submit" className="btn btn-sm btn-amber" style={{ height: 32 }}>
                  Apply
                </button>
                <button type="button" className="btn btn-sm" style={{ height: 32 }} onClick={runAiFilter}>
                  <Sparkles size={12} />
                  AI FILTER
                </button>
              </form>

              <div className="chip-group">
                {PROTO_CHIPS.map((c) => (
                  <button
                    key={c}
                    type="button"
                    className="chip"
                    data-active={protoChip === c}
                    onClick={() => setProtoChip(c)}
                  >
                    {c}
                  </button>
                ))}
              </div>
            </div>
          )}

          {/* View Body */}
          {view === 'packets' && (
            <div className="table-wrap" style={{ maxHeight: 330, overflowY: 'auto' }}>
              <table className="data-table mono" style={{ fontSize: 12 }}>
                <thead>
                  <tr>
                    <th>NO</th>
                    <th>TIME</th>
                    <th>SOURCE</th>
                    <th>DESTINATION</th>
                    <th>PROTO</th>
                    <th>LEN</th>
                    <th>INFO</th>
                  </tr>
                </thead>
                <tbody>
                  {pkts.length === 0 ? (
                    <tr>
                      <td colSpan={7}>
                        <div className="empty-state">No packets matching filter.</div>
                      </td>
                    </tr>
                  ) : (
                    pkts.map((p, idx) => {
                      const prevTs = idx > 0 ? pkts[idx - 1].ts : p.ts;
                      const timeStr =
                        timeFmt === 'rel'
                          ? `${(p.ts - baseTs).toFixed(3)}s`
                          : timeFmt === 'delta'
                            ? `+${(p.ts - prevTs).toFixed(3)}s`
                            : p.ts > 1e9
                              ? new Date(p.ts * 1000).toLocaleTimeString('en-GB', { hour12: false })
                              : `${p.ts.toFixed(2)}s`;
                      return (
                        <tr
                          key={p.num}
                          data-selected={detail?.num === p.num}
                          style={{ cursor: 'pointer' }}
                          onClick={() => inspectPacket(p.num)}
                        >
                          <td className="muted">{p.num}</td>
                          <td className="muted">{timeStr}</td>
                          <td>{p.src_ip}</td>
                          <td>{p.dst_ip}</td>
                          <td style={{ color: protoColor(p.protocol), fontWeight: 600 }}>{p.protocol}</td>
                          <td className="muted">{p.length}</td>
                          <td className="secondary truncate" style={{ maxWidth: 440 }}>
                            {p.info} {p.domain ? `[Host: ${p.domain}]` : ''}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          )}

          {view === 'conversations' && (
            <div className="table-wrap" style={{ maxHeight: 460, overflowY: 'auto' }}>
              <table className="data-table mono" style={{ fontSize: 12 }}>
                <thead>
                  <tr>
                    <th>Endpoint A ↔ Endpoint B</th>
                    <th>Proto / App</th>
                    <th>Port</th>
                    <th className="cell-right">Packets</th>
                    <th className="cell-right">Bytes</th>
                  </tr>
                </thead>
                <tbody>
                  {convs.map((c, i) => (
                    <tr key={i}>
                      <td>
                        {c.ip_a} ↔ {c.ip_b}
                      </td>
                      <td style={{ color: 'var(--amber)' }}>
                        {c.proto} · {c.top_app}
                      </td>
                      <td className="muted">{c.top_port || '—'}</td>
                      <td className="cell-right">{formatNum(c.total_pkts)}</td>
                      <td className="cell-right">{formatBytes(c.total_bytes)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {view === 'graph' && (
            <div style={{ padding: 14 }}>
              <div className="panel-head-plain" style={{ marginBottom: 8 }}>
                <span className="panel-title">
                  Traffic I/O Graph ({formatNum(ioGraph?.total_pkts ?? 0)} pkts · {formatBytes(ioGraph?.total_bytes ?? 0)})
                </span>
                <div style={{ display: 'flex', gap: 12, fontSize: 11.5 }}>
                  <span>
                    <span className="dot" style={{ background: '#ECE8E2', marginRight: 5 }} /> Total
                  </span>
                  <span>
                    <span className="dot dot-amber" style={{ marginRight: 5 }} /> TCP
                  </span>
                  <span>
                    <span className="dot dot-steel" style={{ marginRight: 5 }} /> DNS
                  </span>
                </div>
              </div>
              {buckets.length > 0 ? (
                <svg viewBox={`0 0 ${chartW} ${chartH}`} style={{ width: '100%', height: 'auto', display: 'block' }}>
                  {[0, 0.5, 1].map((fr) => {
                    const y = padT + plotH * (1 - fr);
                    return (
                      <g key={fr}>
                        <line x1={padL} x2={chartW - padR} y1={y} y2={y} stroke="rgba(236,232,226,0.08)" />
                        <text x={padL - 6} y={y + 3} textAnchor="end" fill="#8A847E" fontSize="10" fontFamily="monospace">
                          {Math.round(maxPkts * fr)}
                        </text>
                      </g>
                    );
                  })}
                  <path d={mkPath((b) => b.pkts)} fill="none" stroke="#ECE8E2" strokeWidth="1.6" />
                  <path d={mkPath((b) => b.tcp)} fill="none" stroke="#FAB024" strokeWidth="1.3" />
                  <path d={mkPath((b) => b.dns)} fill="none" stroke="#7BA6D4" strokeWidth="1.3" />
                </svg>
              ) : (
                <div className="empty-state">No packets to chart yet.</div>
              )}
            </div>
          )}

          {view === 'files' && (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Filename</th>
                    <th>Protocol</th>
                    <th>Source → Destination</th>
                    <th className="cell-right">Size</th>
                    <th className="cell-right">Download</th>
                  </tr>
                </thead>
                <tbody>
                  {objects.length === 0 ? (
                    <tr>
                      <td colSpan={5}>
                        <div className="empty-state">No HTTP/SMB2 files carved from current capture buffer.</div>
                      </td>
                    </tr>
                  ) : (
                    objects.map((o) => (
                      <tr key={o.index}>
                        <td className="mono">{o.filename}</td>
                        <td>
                          <span className="pill pill-amber">{o.protocol}</span>
                        </td>
                        <td className="mono">
                          {o.src_ip} → {o.dst_ip}
                        </td>
                        <td className="cell-right mono">{formatBytes(o.size)}</td>
                        <td className="cell-right">
                          <a className="btn btn-sm" href={`/api/siphon/objects/${o.index}/download`}>
                            Save
                          </a>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          )}

          {view === 'stream' && (
            <div style={{ padding: 12, display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                <input
                  className="input mono"
                  style={{ width: 150 }}
                  value={streamReq.ip_a}
                  onChange={(e) => setStreamReq({ ...streamReq, ip_a: e.target.value })}
                  placeholder="Client IP"
                />
                <input
                  className="input mono"
                  style={{ width: 85 }}
                  value={streamReq.port_a}
                  onChange={(e) => setStreamReq({ ...streamReq, port_a: e.target.value })}
                  placeholder="Port A"
                />
                <input
                  className="input mono"
                  style={{ width: 150 }}
                  value={streamReq.ip_b}
                  onChange={(e) => setStreamReq({ ...streamReq, ip_b: e.target.value })}
                  placeholder="Server IP"
                />
                <input
                  className="input mono"
                  style={{ width: 85 }}
                  value={streamReq.port_b}
                  onChange={(e) => setStreamReq({ ...streamReq, port_b: e.target.value })}
                  placeholder="Port B"
                />
                <button type="button" className="btn btn-amber" onClick={() => loadStream()}>
                  Follow Stream
                </button>
              </div>
              {streamData && (
                <div className="grid-2">
                  <div>
                    <div className="field-label" style={{ marginBottom: 4 }}>
                      Client → Server ({formatBytes(streamData.c2s_bytes)})
                      {streamData.decrypted && <span className="pill pill-signal" style={{ marginLeft: 8 }}>TLS Decrypted</span>}
                    </div>
                    <pre className="hex-dump">{hexToAscii(streamData.c2s_hex) || '(empty)'}</pre>
                  </div>
                  <div>
                    <div className="field-label" style={{ marginBottom: 4 }}>
                      Server → Client ({formatBytes(streamData.s2c_bytes)})
                    </div>
                    <pre className="hex-dump">{hexToAscii(streamData.s2c_hex) || '(empty)'}</pre>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Bottom Collapsible PDU Layer Inspector (exact siphon.png bottom panel!) */}
        {view === 'packets' && detail && (
          <div className="panel" style={{ gap: 8 }}>
            <div className="panel-head-plain">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <span className="panel-title mono">Packet #{detail.num}</span>
                <span className="pill pill-amber mono">{detail.protocol}</span>
                <span className="pill mono">{detail.length} B</span>
                {detail.ttl > 0 && <span className="pill mono">TTL {detail.ttl}</span>}
              </div>
              <div style={{ display: 'flex', gap: 6 }}>
                {detail.src_port &&
                  detail.dst_port &&
                  !['UDP', 'DNS', 'ICMP', 'ARP'].includes(detail.protocol.toUpperCase()) && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => {
                        const req = {
                          ip_a: detail.src_ip,
                          port_a: detail.src_port,
                          ip_b: detail.dst_ip,
                          port_b: detail.dst_port,
                        };
                        setStreamReq(req);
                        setView('stream');
                        loadStream(req);
                      }}
                    >
                      Follow Stream
                    </button>
                  )}
                <button
                  type="button"
                  className={`btn btn-sm ${showHex ? 'btn-amber' : ''}`}
                  onClick={() => setShowHex((v) => !v)}
                >
                  Raw Hex
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => {
                    const f = `ip == ${detail.src_ip} && ip == ${detail.dst_ip}`;
                    setFilterInput(f);
                    setAppliedFilter(f);
                  }}
                >
                  Filter Connection
                </button>
              </div>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
              {detail.layers.map((lay, i) => {
                const open = expandedLayer === i;
                const layerColor =
                  i === 0 ? 'var(--amber)' : i === 1 ? 'var(--ember-bright)' : i === 2 ? '#e6a055' : 'var(--amber)';
                return (
                  <div
                    key={i}
                    style={{
                      borderRadius: 'var(--radius-sm)',
                      backgroundColor: '#0c0c10',
                      border: `1px solid ${open ? 'var(--amber-border)' : 'var(--border-subtle)'}`,
                      padding: '6px 10px',
                    }}
                  >
                    <button
                      type="button"
                      className="btn-ghost"
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        width: '100%',
                        border: 0,
                        padding: 0,
                        textAlign: 'left',
                      }}
                      onClick={() => setExpandedLayer(open ? -1 : i)}
                    >
                      <span className="mono" style={{ fontSize: 12, color: layerColor }}>
                        {open ? '−' : '+'} {lay.name}: {lay.summary}
                      </span>
                      <span className="mono muted" style={{ fontSize: 11 }}>
                        {lay.length}B
                      </span>
                    </button>
                    {open && lay.fields && (
                      <pre className="mono muted" style={{ margin: '6px 0 0 14px', fontSize: 11.5, whiteSpace: 'pre-wrap' }}>
                        {lay.fields}
                      </pre>
                    )}
                  </div>
                );
              })}
            </div>

            {showHex && (
              <pre className="hex-dump">
                {formatHexDump(
                  detail.raw_hex,
                  activeLayer ? activeLayer.offset : -1,
                  activeLayer ? activeLayer.length : 0,
                )}
              </pre>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
