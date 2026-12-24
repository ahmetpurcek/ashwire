import React, { useCallback, useEffect, useState } from 'react';
import * as Tabs from '@radix-ui/react-tabs';
import { Download, KeyRound, Play, Sparkles, Square, Trash2, Upload } from 'lucide-react';
import { api } from '../lib/api';
import { formatBytes, formatHexDump, formatNum, hexToAscii } from '../lib/format';
import type { SiphonPacketDetail, SiphonPacketSummary } from '../lib/types';
import { useToast } from '../components/ToastContext';

interface PacketsResp {
  filter_valid: boolean;
  capture_mode: number;
  ring_total: number;
  matched: number;
  packets: SiphonPacketSummary[];
  stats: { total: number; tcp: number; udp: number; dns: number; arp: number; icmp: number };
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

export function SiphonPage({ isAdmin, initialFilter = '' }: { isAdmin: boolean; initialFilter?: string }) {
  const { push } = useToast();
  const [tab, setTab] = useState('packets');
  const [filterInput, setFilterInput] = useState(initialFilter);
  const [appliedFilter, setAppliedFilter] = useState(initialFilter);
  const [nlPrompt, setNlPrompt] = useState('');
  const [pktResp, setPktResp] = useState<PacketsResp | null>(null);
  const [detail, setDetail] = useState<SiphonPacketDetail | null>(null);
  const [activeLayerIdx, setActiveLayerIdx] = useState(-1);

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
    if (initialFilter) {
      setFilterInput(initialFilter);
      setAppliedFilter(initialFilter);
    }
  }, [initialFilter]);

  const loadPackets = useCallback(() => {
    const params = new URLSearchParams({ limit: '120' });
    if (appliedFilter.trim()) params.set('filter', appliedFilter.trim());
    api.get<PacketsResp>(`/api/siphon/packets?${params.toString()}`).then(setPktResp).catch(() => {});
  }, [appliedFilter]);

  const loadPacketDetail = useCallback((num: number) => {
    setActiveLayerIdx(-1);
    api.get<SiphonPacketDetail>(`/api/siphon/packets/${num}`).then(setDetail).catch(() => {});
  }, []);

  useEffect(() => {
    loadPackets();
    const id = window.setInterval(loadPackets, 4000);
    return () => window.clearInterval(id);
  }, [loadPackets]);

  useEffect(() => {
    if (tab === 'conversations') {
      api
        .get<ConvResp>('/api/siphon/conversations?sort=0')
        .then((r) => setConvs(r.conversations || []))
        .catch(() => {});
    }
    if (tab === 'iograph') {
      api.get<IoGraphResp>('/api/siphon/iograph').then(setIoGraph).catch(() => {});
    }
    if (tab === 'objects') {
      api
        .get<ObjectsResp>('/api/siphon/objects')
        .then((r) => setObjects(r.objects || []))
        .catch(() => {});
    }
  }, [tab]);

  async function translateNaturalFilter() {
    if (!nlPrompt.trim()) return;
    try {
      const res = await api.post<{ ok: boolean; filter: string }>('/api/ai/chat', { nl_filter: nlPrompt.trim() });
      if (res.filter) {
        setFilterInput(res.filter);
        setAppliedFilter(res.filter);
        push(`Filter generated: ${res.filter}`);
      }
    } catch (err) {
      push(err instanceof Error ? err.message : 'Unable to generate filter', 'error');
    }
  }

  async function loadStream(e?: React.FormEvent) {
    if (e) e.preventDefault();
    const { ip_a, port_a, ip_b, port_b } = streamReq;
    if (!ip_a || !port_a || !ip_b || !port_b) return;
    try {
      const q = new URLSearchParams({ ip_a, port_a, ip_b, port_b }).toString();
      const res = await api.get<NonNullable<typeof streamData>>(`/api/siphon/stream?${q}`);
      setStreamData(res);
    } catch (err) {
      push(err instanceof Error ? err.message : 'Stream reconstruction failed', 'error');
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
      push(`PCAP replayed: ${res.packets} packets, ${res.alerts} alerts across ${res.hosts} hosts`);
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
      push(`Loaded ${res.entries_loaded} TLS keylog entries`);
    } catch (err) {
      push(err instanceof Error ? err.message : 'Keylog upload failed', 'error');
    } finally {
      e.target.value = '';
    }
  }

  const activeLayer = activeLayerIdx >= 0 ? detail?.layers[activeLayerIdx] : null;
  const capturing = (pktResp?.capture_mode ?? 0) > 0;

  // Compute SVG chart path for I/O Graph
  const buckets = ioGraph?.buckets || [];
  const maxPkts = Math.max(1, ...buckets.map((b) => b.pkts));
  const chartW = 780;
  const chartH = 220;
  const padL = 44;
  const padR = 16;
  const padT = 16;
  const padB = 28;
  const plotW = chartW - padL - padR;
  const plotH = chartH - padT - padB;
  const linePath = (getter: (b: IoGraphResp['buckets'][number]) => number) =>
    buckets
      .map((b, i) => {
        const x = padL + (buckets.length <= 1 ? 0 : (i / (buckets.length - 1)) * plotW);
        const y = padT + plotH - (getter(b) / maxPkts) * plotH;
        return `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');

  return (
    <>
      <div className="page-header">
        <div className="page-header-copy">
          <h1>Siphon packet forensics</h1>
          <p className="page-subtitle">
            Live packet capture, Wireshark-style display filters, protocol dissection, TCP stream decryption, and offline PCAP analysis.
          </p>
        </div>
        <div className="page-actions">
          <span className="badge mono">
            <span className={`dot ${capturing ? 'dot-signal' : ''}`} />
            {capturing ? 'Capturing' : 'Idle'} · {formatNum(pktResp?.ring_total ?? 0)} in buffer
          </span>
          {isAdmin && (
            <>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() =>
                  api
                    .post('/api/siphon/start', {})
                    .then(() => {
                      push('Live capture started');
                      loadPackets();
                    })
                    .catch((err) => push(err.message, 'error'))
                }
              >
                <Play size={14} strokeWidth={1.5} />
                Start capture
              </button>
              <button
                type="button"
                className="btn"
                onClick={() =>
                  api
                    .post('/api/siphon/stop')
                    .then(() => {
                      push('Capture stopped');
                      loadPackets();
                    })
                    .catch((err) => push(err.message, 'error'))
                }
              >
                <Square size={13} strokeWidth={1.5} />
                Stop
              </button>
              <button
                type="button"
                className="btn"
                onClick={() =>
                  api
                    .post('/api/siphon/clear')
                    .then(() => {
                      push('Packet buffer cleared');
                      setDetail(null);
                      loadPackets();
                    })
                    .catch((err) => push(err.message, 'error'))
                }
              >
                <Trash2 size={14} strokeWidth={1.5} />
                Clear
              </button>
              <label className="btn" style={{ cursor: 'pointer' }}>
                <Upload size={14} strokeWidth={1.5} />
                Upload PCAP
                <input type="file" accept=".pcap,.pcapng,.cap" hidden onChange={handlePcapUpload} />
              </label>
            </>
          )}
        </div>
      </div>

      <Tabs.Root value={tab} onValueChange={setTab}>
        <Tabs.List className="tabs-list">
          <Tabs.Trigger className="tabs-trigger" value="packets">
            Live packets
          </Tabs.Trigger>
          <Tabs.Trigger className="tabs-trigger" value="iograph">
            I/O graph
          </Tabs.Trigger>
          <Tabs.Trigger className="tabs-trigger" value="conversations">
            Conversations
          </Tabs.Trigger>
          <Tabs.Trigger className="tabs-trigger" value="stream">
            Follow stream &amp; TLS
          </Tabs.Trigger>
          <Tabs.Trigger className="tabs-trigger" value="objects">
            Carved files
          </Tabs.Trigger>
        </Tabs.List>

        <Tabs.Content value="packets" style={{ marginTop: 16, display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div className="card">
            <div className="grid-2" style={{ gap: 12 }}>
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  setAppliedFilter(filterInput);
                }}
                className="field"
              >
                <label className="field-label" htmlFor="s-flt">
                  Display filter (BPF / Wireshark syntax)
                </label>
                <div style={{ display: 'flex', gap: 8 }}>
                  <input
                    id="s-flt"
                    className="input mono"
                    value={filterInput}
                    onChange={(e) => setFilterInput(e.target.value)}
                    placeholder="e.g. tcp && dst.port == 443 || dns"
                    style={{
                      borderColor: pktResp && !pktResp.filter_valid ? 'var(--ember)' : undefined,
                    }}
                  />
                  <button type="submit" className="btn btn-primary">
                    Apply
                  </button>
                  {appliedFilter && (
                    <button
                      type="button"
                      className="btn"
                      onClick={() => {
                        setFilterInput('');
                        setAppliedFilter('');
                      }}
                    >
                      Reset
                    </button>
                  )}
                </div>
                <span className="field-hint">
                  Matched {pktResp?.matched ?? 0} packets · TCP {pktResp?.stats.tcp ?? 0} · UDP {pktResp?.stats.udp ?? 0} · DNS{' '}
                  {pktResp?.stats.dns ?? 0}
                </span>
              </form>

              <div className="field">
                <label className="field-label" htmlFor="s-nl">
                  Plain-English filter helper
                </label>
                <div style={{ display: 'flex', gap: 8 }}>
                  <input
                    id="s-nl"
                    className="input"
                    value={nlPrompt}
                    onChange={(e) => setNlPrompt(e.target.value)}
                    placeholder="e.g. show DNS queries from 192.168.1.50"
                  />
                  <button type="button" className="btn" onClick={translateNaturalFilter}>
                    <Sparkles size={14} strokeWidth={1.5} />
                    Convert
                  </button>
                </div>
                <span className="field-hint">Converts plain descriptions into display filter expressions.</span>
              </div>
            </div>
          </div>

          <div className="card card-flush">
            <div className="table-wrap" style={{ maxHeight: 330, overflowY: 'auto' }}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>#</th>
                    <th>Protocol</th>
                    <th>Source</th>
                    <th>Destination</th>
                    <th>Len</th>
                    <th>Info / Domain</th>
                  </tr>
                </thead>
                <tbody>
                  {(pktResp?.packets || []).length === 0 ? (
                    <tr>
                      <td colSpan={6}>
                        <div className="empty-state">
                          <span className="empty-state-title">No packets in buffer</span>
                          <span>Start capture or upload a .pcap file to inspect packets.</span>
                        </div>
                      </td>
                    </tr>
                  ) : (
                    (pktResp?.packets || []).map((p) => (
                      <tr
                        key={p.num}
                        data-selected={detail?.num === p.num}
                        style={{ cursor: 'pointer' }}
                        onClick={() => loadPacketDetail(p.num)}
                      >
                        <td className="mono muted">{p.num}</td>
                        <td>
                          <span className="badge mono">{p.protocol}</span>
                        </td>
                        <td className="mono" style={{ fontSize: 12 }}>
                          {p.src_ip}
                          {p.src_port ? `:${p.src_port}` : ''}
                        </td>
                        <td className="mono" style={{ fontSize: 12 }}>
                          {p.dst_ip}
                          {p.dst_port ? `:${p.dst_port}` : ''}
                        </td>
                        <td className="mono muted">{p.length}</td>
                        <td className="secondary truncate" style={{ maxWidth: 360 }}>
                          {p.domain ? `[${p.domain}] ` : ''}
                          {p.info}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Synchronized PDU Layer Tree + Raw Hex Inspector */}
          <div className="grid-2">
            <div className="card">
              <div className="card-head-plain">
                <h2>Protocol layers {detail ? `— Packet #${detail.num}` : ''}</h2>
                {detail &&
                  detail.src_port &&
                  detail.dst_port &&
                  !['UDP', 'DNS', 'ICMP', 'ARP', 'DHCP', 'NTP', 'QUIC'].includes(detail.protocol.toUpperCase()) && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => {
                        setStreamReq({
                          ip_a: detail.src_ip,
                          port_a: detail.src_port,
                          ip_b: detail.dst_ip,
                          port_b: detail.dst_port,
                        });
                        setTab('stream');
                      }}
                    >
                      Follow TCP stream
                    </button>
                  )}
              </div>
              {detail ? (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  {detail.layers.map((lay, i) => (
                    <button
                      key={i}
                      type="button"
                      className="card"
                      style={{
                        textAlign: 'left',
                        padding: '10px 12px',
                        gap: 4,
                        backgroundColor: activeLayerIdx === i ? 'var(--bg-surface-3)' : 'var(--bg-surface-2)',
                        borderColor: activeLayerIdx === i ? 'var(--border-focus)' : 'var(--border-hairline)',
                      }}
                      onClick={() => setActiveLayerIdx(activeLayerIdx === i ? -1 : i)}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', width: '100%' }}>
                        <span style={{ fontWeight: 500, fontSize: 13 }}>{lay.name}</span>
                        <span className="mono muted" style={{ fontSize: 11.5 }}>
                          offset {lay.offset} · {lay.length} B
                        </span>
                      </div>
                      <span className="secondary" style={{ fontSize: 12 }}>
                        {lay.summary}
                      </span>
                      {lay.fields && (
                        <pre
                          className="mono muted"
                          style={{ margin: '4px 0 0', fontSize: 11.5, whiteSpace: 'pre-wrap' }}
                        >
                          {lay.fields}
                        </pre>
                      )}
                    </button>
                  ))}
                </div>
              ) : (
                <div className="empty-state">
                  <span className="empty-state-title">Select a packet above</span>
                  <span>Click any layer to highlight its exact byte range in the hex inspector.</span>
                </div>
              )}
            </div>

            <div className="card">
              <div className="card-head-plain">
                <h2>Hex &amp; ASCII bytes</h2>
                {activeLayer && (
                  <span className="badge mono">
                    [{activeLayer.offset}..{activeLayer.offset + activeLayer.length}] highlighted
                  </span>
                )}
              </div>
              <pre className="hex-dump">
                {detail
                  ? formatHexDump(detail.raw_hex, activeLayer ? activeLayer.offset : -1, activeLayer ? activeLayer.length : 0)
                  : 'Select a packet to inspect raw Ethernet / IP / transport payload bytes.'}
              </pre>
            </div>
          </div>
        </Tabs.Content>

        <Tabs.Content value="iograph" style={{ marginTop: 16 }}>
          <div className="card">
            <div className="card-head-plain">
              <div>
                <h2>Protocol I/O traffic graph</h2>
                <p className="muted" style={{ fontSize: 12.5 }}>
                  Time-bucketed packet throughput ({ioGraph?.total_pkts ?? 0} packets · {formatBytes(ioGraph?.total_bytes ?? 0)}).
                </p>
              </div>
              <div style={{ display: 'flex', gap: 14, fontSize: 12 }} className="secondary">
                <span>
                  <span className="dot" style={{ background: '#ECE8E2', marginRight: 6 }} />
                  Total
                </span>
                <span>
                  <span className="dot dot-steel" style={{ marginRight: 6 }} />
                  TCP
                </span>
                <span>
                  <span className="dot dot-amber" style={{ marginRight: 6 }} />
                  DNS
                </span>
              </div>
            </div>

            {buckets.length === 0 ? (
              <div className="empty-state">
                <span className="empty-state-title">No packet buckets available yet</span>
              </div>
            ) : (
              <svg viewBox={`0 0 ${chartW} ${chartH}`} style={{ width: '100%', height: 'auto', display: 'block' }}>
                {[0, 0.25, 0.5, 0.75, 1].map((frac) => {
                  const y = padT + plotH * (1 - frac);
                  return (
                    <g key={frac}>
                      <line
                        x1={padL}
                        x2={chartW - padR}
                        y1={y}
                        y2={y}
                        stroke="rgba(236,232,226,0.08)"
                        strokeWidth="1"
                      />
                      <text
                        x={padL - 8}
                        y={y + 4}
                        textAnchor="end"
                        fill="#8A847E"
                        fontSize="10"
                        fontFamily="JetBrains Mono, monospace"
                      >
                        {Math.round(maxPkts * frac)}
                      </text>
                    </g>
                  );
                })}
                <path d={linePath((b) => b.pkts)} fill="none" stroke="#ECE8E2" strokeWidth="1.7" />
                <path d={linePath((b) => b.tcp)} fill="none" stroke="#7BA6D4" strokeWidth="1.3" />
                <path d={linePath((b) => b.dns)} fill="none" stroke="#FAB024" strokeWidth="1.3" />
              </svg>
            )}
          </div>
        </Tabs.Content>

        <Tabs.Content value="conversations" style={{ marginTop: 16 }}>
          <div className="card card-flush">
            <div className="card-head">
              <h2>Top endpoint conversations</h2>
              <span className="badge mono">{convs.length}</span>
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Endpoint A ↔ Endpoint B</th>
                    <th>Protocol / App</th>
                    <th>Port</th>
                    <th className="cell-right">Packets</th>
                    <th className="cell-right">Volume</th>
                  </tr>
                </thead>
                <tbody>
                  {convs.length === 0 ? (
                    <tr>
                      <td colSpan={5}>
                        <div className="empty-state">
                          <span className="empty-state-title">No conversations recorded yet</span>
                        </div>
                      </td>
                    </tr>
                  ) : (
                    convs.map((c, idx) => (
                      <tr key={idx}>
                        <td className="mono" style={{ fontSize: 12 }}>
                          {c.ip_a} ↔ {c.ip_b}
                        </td>
                        <td>
                          <span className="badge mono">{c.proto}</span>{' '}
                          <span className="secondary" style={{ marginLeft: 4 }}>
                            {c.top_app}
                          </span>
                        </td>
                        <td className="mono muted">{c.top_port || '—'}</td>
                        <td className="cell-right mono">{formatNum(c.total_pkts)}</td>
                        <td className="cell-right mono">{formatBytes(c.total_bytes)}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </Tabs.Content>

        <Tabs.Content value="stream" style={{ marginTop: 16, display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div className="card">
            <form onSubmit={loadStream} className="form-row">
              <div className="field" style={{ flex: '1 1 160px' }}>
                <label className="field-label">Client IP</label>
                <input
                  className="input mono"
                  value={streamReq.ip_a}
                  onChange={(e) => setStreamReq({ ...streamReq, ip_a: e.target.value })}
                  placeholder="192.168.1.50"
                />
              </div>
              <div className="field" style={{ width: 100 }}>
                <label className="field-label">Port A</label>
                <input
                  className="input mono"
                  value={streamReq.port_a}
                  onChange={(e) => setStreamReq({ ...streamReq, port_a: e.target.value })}
                  placeholder="54321"
                />
              </div>
              <div className="field" style={{ flex: '1 1 160px' }}>
                <label className="field-label">Server IP</label>
                <input
                  className="input mono"
                  value={streamReq.ip_b}
                  onChange={(e) => setStreamReq({ ...streamReq, ip_b: e.target.value })}
                  placeholder="192.168.1.10"
                />
              </div>
              <div className="field" style={{ width: 100 }}>
                <label className="field-label">Port B</label>
                <input
                  className="input mono"
                  value={streamReq.port_b}
                  onChange={(e) => setStreamReq({ ...streamReq, port_b: e.target.value })}
                  placeholder="443"
                />
              </div>
              <button type="submit" className="btn btn-primary">
                Reconstruct stream
              </button>
              {isAdmin && (
                <label className="btn" style={{ cursor: 'pointer' }}>
                  <KeyRound size={14} strokeWidth={1.5} />
                  Upload SSLKEYLOGFILE
                  <input type="file" hidden onChange={handleKeylogUpload} />
                </label>
              )}
            </form>
          </div>

          {streamData && (
            <div className="grid-2">
              <div className="card">
                <div className="card-head-plain">
                  <h3>Client → Server ({formatBytes(streamData.c2s_bytes)})</h3>
                  {streamData.decrypted && <span className="badge badge-signal">TLS decrypted</span>}
                </div>
                <pre className="hex-dump">{hexToAscii(streamData.c2s_hex) || '(empty)'}</pre>
              </div>
              <div className="card">
                <div className="card-head-plain">
                  <h3>Server → Client ({formatBytes(streamData.s2c_bytes)})</h3>
                  {streamData.tls_info && <span className="muted" style={{ fontSize: 12 }}>{streamData.tls_info}</span>}
                </div>
                <pre className="hex-dump">{hexToAscii(streamData.s2c_hex) || '(empty)'}</pre>
              </div>
            </div>
          )}
        </Tabs.Content>

        <Tabs.Content value="objects" style={{ marginTop: 16 }}>
          <div className="card card-flush">
            <div className="card-head">
              <h2>Carved HTTP &amp; SMB2 files</h2>
              <span className="badge mono">{objects.length}</span>
            </div>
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
                        <div className="empty-state">
                          <span className="empty-state-title">No files carved from current buffer</span>
                          <span>HTTP and SMB2 file transfers appear here automatically for safe offline download.</span>
                        </div>
                      </td>
                    </tr>
                  ) : (
                    objects.map((o) => (
                      <tr key={o.index}>
                        <td className="mono">{o.filename}</td>
                        <td>
                          <span className="badge">{o.protocol}</span>
                        </td>
                        <td className="mono" style={{ fontSize: 12 }}>
                          {o.src_ip} → {o.dst_ip}
                        </td>
                        <td className="cell-right mono">{formatBytes(o.size)}</td>
                        <td className="cell-right">
                          <a className="btn btn-sm" href={`/api/siphon/objects/${o.index}/download`}>
                            <Download size={13} strokeWidth={1.5} />
                            Save file
                          </a>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </Tabs.Content>
      </Tabs.Root>
    </>
  );
}
