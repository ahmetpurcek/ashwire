import React, { useCallback, useEffect, useRef, useState } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import * as Switch from '@radix-ui/react-switch';
import {
  ChevronDown,
  ChevronRight,
  Circle,
  Clock,
  Download,
  FileArchive,
  FolderOpen,
  KeyRound,
  Play,
  Sparkles,
  Square,
  Upload,
  X,
} from 'lucide-react';
import { LongList } from '../components/LongList';
import { api } from '../lib/api';
import { formatBytes, formatNum, hexToAscii } from '../lib/format';
import type { DeviceItem, DevicesResponse, SiphonPacketDetail, SiphonPacketSummary, SystemStatus } from '../lib/types';
import { RISK_HIGH } from '../lib/risk';
import { useConfirm } from '../components/ConfirmContext';
import { useToast } from '../components/ToastContext';

interface PacketsResp {
  filter_valid: boolean;
  capture_mode: number;
  ring_total: number;
  matched: number;
  bpf?: string;
  recording?: boolean;
  record_bytes?: number;
  record_path?: string;
  arp_spoof_running?: boolean;
  arp_spoof_targets?: number;
  ipv4_fwd?: number;
  ipv6_fwd?: number;
  mirror_suspected?: boolean;
  dai_warning?: boolean;
  dai_text?: string;
  own_mac?: string;
  activity_slots?: string;
  loaded_pcap?: {
    active: boolean;
    filename: string;
    source: 'evidence' | 'upload' | string;
    mode: 'inspect' | 'ids_replay' | string;
    packets: number;
    bytes: number;
    alerts: number;
    hosts: number;
    span_sec: number;
    loaded_at: number;
  } | null;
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
    pcap_recv?: number;
    pcap_drop?: number;
    pcap_ifdrop?: number;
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

function protoTone(p: string): 'amber' | 'info' | 'crimson' | 'default' {
  const u = (p || '').toUpperCase();
  if (u === 'HTTP' || u === 'TLS' || u === 'HTTPS') return 'amber';
  if (u === 'DNS' || u === 'UDP') return 'info';
  if (u === 'ICMP' || u === 'ARP') return 'crimson';
  return 'default';
}

function renderHighlightedHex(hex: string, hlOffset: number, hlLen: number): React.ReactNode {
  const clean = (hex || '').replace(/\s+/g, '');
  if (!clean) return <span className="muted">(no raw bytes)</span>;
  const totalBytes = Math.floor(clean.length / 2);
  const rows: React.ReactNode[] = [];

  for (let off = 0; off < totalBytes; off += 16) {
    const hexSpans: React.ReactNode[] = [];
    const ascSpans: React.ReactNode[] = [];

    for (let j = 0; j < 16; j++) {
      const idx = off + j;
      if (idx < totalBytes) {
        const pair = clean.slice(idx * 2, idx * 2 + 2);
        const code = parseInt(pair, 16);
        const ch = code >= 32 && code <= 126 ? String.fromCharCode(code) : '.';
        const isHl = hlOffset >= 0 && idx >= hlOffset && idx < hlOffset + hlLen;
        hexSpans.push(
          <span key={`h${j}`} className={isHl ? 'hex-mark' : undefined}>
            {pair}
          </span>,
        );
        hexSpans.push(j === 7 ? '  ' : ' ');
        ascSpans.push(
          <span key={`a${j}`} className={isHl ? 'hex-mark' : undefined}>
            {ch}
          </span>,
        );
      } else {
        hexSpans.push(j === 7 ? '    ' : '   ');
      }
    }

    rows.push(
      <div key={off}>
        <span className="muted">{off.toString(16).padStart(4, '0')}</span>
        {'  '}
        {hexSpans}
        {'  '}
        <span>{ascSpans}</span>
      </div>,
    );
  }
  return rows;
}

export function SiphonPage({
  status,
  isAdmin,
  initialFilter = '',
  confirmStart,
}: {
  status?: SystemStatus | null;
  isAdmin: boolean;
  initialFilter?: string;
  confirmStart: () => Promise<boolean>;
}) {
  const { push } = useToast();
  const confirm = useConfirm();
  const tableWrapRef = useRef<HTMLDivElement | null>(null);

  const [view, setView] = useState<'packets' | 'conversations' | 'graph' | 'files' | 'stream'>('packets');
  const [devices, setDevices] = useState<DeviceItem[]>([]);
  const [selectedDevice, setSelectedDevice] = useState('');
  const [hideArp, setHideArp] = useState(true);
  const [protoChip, setProtoChip] = useState('ALL');
  const [timeFmt, setTimeFmt] = useState<'clock' | 'rel' | 'delta'>('clock');
  const [paused, setPaused] = useState(false);
  const [autoScroll, setAutoScroll] = useState(false);

  const [filterInput, setFilterInput] = useState(initialFilter);
  const [appliedFilter, setAppliedFilter] = useState(initialFilter);
  const [advOpen, setAdvOpen] = useState(false);
  const [bpfInput, setBpfInput] = useState('');
  const bpfLoadedRef = useRef(false);

  // Live PCAP Disk Recording (basename stored under Ashwire captures directory)
  const [recordPath, setRecordPath] = useState('ashwire.pcap');

  // Open File / Evidence Modal
  const [openModal, setOpenModal] = useState(false);
  const [uploadMode, setUploadMode] = useState<'inspect' | 'ids' | 'sandbox'>('sandbox');
  const [sandboxRep, setSandboxRep] = useState<{
    filename?: string;
    packets: number;
    bytes: number;
    span_sec: number;
    alert_count: number;
    beacon_count: number;
    alerts: Array<{ ts: string; sig_name: string; severity: string; src_ip: string; dst_ip: string; mitre_id: string; description: string }>;
    beacons: string[];
  } | null>(null);
  const [evidenceFiles, setEvidenceFiles] = useState<string[]>([]);
  const [flightRec, setFlightRec] = useState<{
    active: boolean;
    pre_sec: number;
    post_sec: number;
    evidence_count: number;
    pending_count: number;
  }>({ active: false, pre_sec: 30, post_sec: 60, evidence_count: 0, pending_count: 0 });

  const [pktResp, setPktResp] = useState<PacketsResp | null>(null);
  const [detail, setDetail] = useState<SiphonPacketDetail | null>(null);
  const [showHex, setShowHex] = useState(true);
  const [expandedLayer, setExpandedLayer] = useState<number>(0);

  // Conversations & Sort
  const [convSort, setConvSort] = useState<0 | 1 | 2>(0);
  const [convs, setConvs] = useState<ConvResp['conversations']>([]);

  // I/O Graph options
  const [ioGraph, setIoGraph] = useState<IoGraphResp | null>(null);
  const [graphUnit, setGraphUnit] = useState<'pkts' | 'kb'>('pkts');
  const [graphSeries, setGraphSeries] = useState({ total: true, tcp: true, udp: true, web: true, dns: true });

  // Carved objects
  const [objects, setObjects] = useState<ObjectsResp['objects']>([]);

  // Follow Stream
  const [streamReq, setStreamReq] = useState({ ip_a: '', port_a: '', ip_b: '', port_b: '' });
  const [streamFmt, setStreamFmt] = useState<'ascii' | 'hex'>('ascii');
  const [streamRaw, setStreamRaw] = useState(false);
  const [streamData, setStreamData] = useState<{
    decrypted: boolean;
    tls_info: string;
    c2s_bytes: number;
    s2c_bytes: number;
    c2s_hex: string;
    s2c_hex: string;
  } | null>(null);

  useEffect(() => {
    const fetchDevs = () =>
      api
        .get<DevicesResponse>('/api/devices')
        .then((r) => setDevices(r.devices || []))
        .catch(() => {});
    fetchDevs();
    const dt = window.setInterval(fetchDevs, 10000);
    return () => window.clearInterval(dt);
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
        if (res.bpf !== undefined && !bpfLoadedRef.current) {
          bpfLoadedRef.current = true;
          setBpfInput(res.bpf);
        }
        if (res.record_path && res.recording) setRecordPath(res.record_path);
      })
      .catch(() => {});
  }, [composeFilter, paused]);

  useEffect(() => {
    loadPackets();
    const t = window.setInterval(loadPackets, 2800);
    return () => window.clearInterval(t);
  }, [loadPackets]);

  useEffect(() => {
    if (autoScroll && tableWrapRef.current) {
      tableWrapRef.current.scrollTop = tableWrapRef.current.scrollHeight;
    }
  }, [pktResp?.packets, autoScroll]);

  const loadConversations = useCallback(() => {
    api
      .get<ConvResp>(`/api/siphon/conversations?sort=${convSort}`)
      .then((r) => setConvs(r.conversations || []))
      .catch(() => {});
  }, [convSort]);

  useEffect(() => {
    const refreshView = () => {
      if (view === 'conversations') loadConversations();
      if (view === 'graph') api.get<IoGraphResp>('/api/siphon/iograph').then(setIoGraph).catch(() => {});
      if (view === 'files') {
        api
          .get<ObjectsResp>('/api/siphon/objects')
          .then((r) => setObjects(r.objects || []))
          .catch(() => {});
      }
    };
    refreshView();
    if (paused || view === 'packets' || view === 'stream') return;
    const vt = window.setInterval(refreshView, 4000);
    return () => window.clearInterval(vt);
  }, [view, paused, loadConversations]);

  function loadEvidenceAndFlightRec() {
    api
      .get<{ files: string[] }>('/api/siphon/evidence')
      .then((r) => setEvidenceFiles(r.files || []))
      .catch(() => setEvidenceFiles([]));
    api
      .get<typeof flightRec>('/api/siphon/flight-recorder')
      .then((r) => setFlightRec(r))
      .catch(() => {});
  }

  function openEvidenceDialog() {
    setOpenModal(true);
    loadEvidenceAndFlightRec();
  }

  function inspectPacket(num: number) {
    setExpandedLayer(0);
    api.get<SiphonPacketDetail>(`/api/siphon/packets/${num}`).then(setDetail).catch(() => {});
  }

  const selectedDevObj = devices.find((d) => d.ip === selectedDevice);
  const selectedIsRemoteLan = Boolean(
    selectedDevice &&
      !selectedDevObj?.is_local &&
      !selectedDevObj?.is_gateway &&
      selectedDevObj?.scope_mode !== 'Agent' &&
      selectedDevObj?.scope_mode !== 'Router Flow' &&
      selectedDevice !== status?.lan_ip,
  );

  async function toggleLiveCapture() {
    const active = (pktResp?.capture_mode ?? 0) > 0;
    try {
      if (active) {
        await api.post('/api/siphon/stop', {});
        push('Packet capture stopped');
      } else {
        let redirectTarget = false;
        const passiveMode = (status?.capture_policy ?? 'passive') === 'passive';
        if (selectedIsRemoteLan && passiveMode && !status?.demo_mode && !pktResp?.mirror_suspected) {
          redirectTarget = await confirm({
            title: `Redirect traffic for ${selectedDevice}?`,
            description:
              'Capture policy is Passive (local host only). To capture unicast traffic from another LAN device without a switch mirror or agent, enable single-device ARP redirection for this host.',
            confirmLabel: 'Redirect this device',
            cancelLabel: 'Listen passively only',
            danger: true,
          });
        } else if (!(await confirmStart())) {
          return;
        }
        const payload: Record<string, unknown> = {};
        if (selectedDevice) payload.target_ip = selectedDevice;
        if (redirectTarget) payload.redirect_target = true;
        const { message } = await api.post<{ message?: string }>('/api/siphon/start', payload);
        push(message || 'Packet capture started');
      }
      loadPackets();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Capture toggle failed', 'error');
    }
  }

  async function redirectSelectedDevice() {
    if (!selectedDevice) return;
    const ok = await confirm({
      title: `Redirect traffic for ${selectedDevice}?`,
      description:
        'Single-device ARP redirection routes this device through Ashwire so SIPHON can inspect its unicast packets.',
      confirmLabel: 'Redirect this device',
      danger: true,
    });
    if (!ok) return;
    try {
      await api.post(`/api/devices/${encodeURIComponent(selectedDevice)}/mitm`, { enable: true });
      push(`Traffic redirection enabled for ${selectedDevice}`);
      loadPackets();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Failed to enable redirection', 'error');
    }
  }

  async function toggleRecord() {
    const rec = Boolean(pktResp?.recording);
    const fname = (recordPath.trim() || 'ashwire.pcap').split('/').pop() || 'ashwire.pcap';
    try {
      const res = await api.post<{ message?: string; saved_path?: string }>('/api/siphon/record', {
        start: !rec,
        path: fname,
      });
      push(rec ? 'PCAP recording saved' : `Recording packets to ${res.saved_path || fname}`);
      loadPackets();
    } catch (err) {
      push(err instanceof Error ? err.message : 'PCAP recording failed', 'error');
    }
  }

  function appendTimestampPath() {
    const d = new Date();
    const pad = (n: number) => String(n).padStart(2, '0');
    const stamp = `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}_${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
    setRecordPath(`ashwire_${stamp}.pcap`);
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
      if (uploadMode === 'sandbox') {
        const res = await api.postRaw<NonNullable<typeof sandboxRep>>('/api/siphon/pcap/sandbox', buf);
        setSandboxRep({ ...res, filename: file.name });
        push(
          `Sandbox (Virtual Clock): ${res.packets} pkts · ${Math.round(res.span_sec)}s span · ${res.alert_count} alerts · ${res.beacon_count} beacons (live memory untouched)`,
        );
      } else {
        const runIds = uploadMode === 'ids';
        const res = await api.postRaw<{ filename?: string; packets: number; alerts: number; hosts: number }>(
          `/api/siphon/pcap/upload?run_ids=${runIds ? 1 : 0}&filename=${encodeURIComponent(file.name)}`,
          buf,
        );
        push(
          runIds
            ? `${file.name} replayed via WARDEN: ${res.packets} packets, ${res.alerts} alerts`
            : `${file.name} loaded into SIPHON: ${res.packets} packets`,
        );
        setOpenModal(false);
        setView('packets');
        loadPackets();
      }
    } catch (err) {
      push(err instanceof Error ? err.message : 'PCAP upload failed', 'error');
    } finally {
      e.target.value = '';
    }
  }

  async function sandboxEvidence(filename: string) {
    try {
      const res = await api.post<NonNullable<typeof sandboxRep>>('/api/siphon/evidence/sandbox', { filename });
      setSandboxRep({ ...res, filename });
      push(`Sandbox (${filename}): ${res.packets} pkts · ${res.alert_count} alerts · ${res.beacon_count} beacons`);
    } catch (err) {
      push(err instanceof Error ? err.message : 'Evidence sandbox failed', 'error');
    }
  }

  async function replayEvidence(filename: string, runIds: boolean) {
    try {
      const res = await api.post<{ packets: number; alerts: number }>('/api/siphon/evidence/replay', {
        filename,
        run_ids: runIds,
      });
      push(`${filename}: ${res.packets} packets${runIds ? `, ${res.alerts} IDS alerts` : ''}`);
      setOpenModal(false);
      setView('packets');
      loadPackets();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Evidence replay failed', 'error');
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

  async function loadStream(req = streamReq, forceRaw = streamRaw) {
    if (!req.ip_a || !req.port_a || !req.ip_b || !req.port_b) return;
    try {
      const params = new URLSearchParams({ ...req, raw: forceRaw ? '1' : '0' });
      const res = await api.get<NonNullable<typeof streamData>>(`/api/siphon/stream?${params.toString()}`);
      setStreamData(res);
    } catch (err) {
      push(err instanceof Error ? err.message : 'Follow stream failed', 'error');
    }
  }

  const pkts = pktResp?.packets || [];
  const baseTs = pkts[0]?.ts || 0;
  const activeLayer = expandedLayer >= 0 ? detail?.layers[expandedLayer] : null;
  const capturing = (pktResp?.capture_mode ?? 0) > 0;
  const recording = Boolean(pktResp?.recording);
  const loadedPcap = pktResp?.loaded_pcap?.active ? pktResp.loaded_pcap : null;

  // Activity 12-slot array: backend returns comma-separated "ip|mac|proto" entries (newest first)
  const rawSlots = (pktResp?.activity_slots || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
    .slice(0, 12);
  const activitySlots = Array.from({ length: 12 }, (_, idx) => {
    const entry = rawSlots[idx];
    if (!entry) return { level: 0, title: 'Idle' };
    if (entry.includes('|')) {
      const [sip, , proto] = entry.split('|');
      const p = (proto || '').toUpperCase();
      const level = p === 'TLS' || p === 'HTTP' || p === 'QUIC' ? 3 : p === 'DNS' || p === 'TCP' ? 2 : 1;
      return { level, title: `${sip || '-'} · ${proto || 'PKT'}` };
    }
    const n = Number(entry) || 0;
    return { level: n <= 0 ? 0 : n > 20 ? 3 : n > 5 ? 2 : 1, title: `${n} pkts` };
  });

  // I/O Graph SVG calculation
  const buckets = ioGraph?.buckets || [];
  const maxY = Math.max(
    1,
    ...buckets.map((b) => (graphUnit === 'kb' ? b.bytes / 1024 : b.pkts)),
  );
  const chartW = 760,
    chartH = 220,
    padL = 48,
    padR = 14,
    padT = 14,
    padB = 26;
  const plotW = chartW - padL - padR,
    plotH = chartH - padT - padB;
  const mkPath = (fn: (b: IoGraphResp['buckets'][number]) => number) =>
    buckets
      .map((b, i) => {
        const x = padL + (buckets.length <= 1 ? 0 : (i / (buckets.length - 1)) * plotW);
        const y = padT + plotH - (fn(b) / maxY) * plotH;
        return `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');

  return (
    <div className="console-split">
      {/* LEFT RAIL: Select Device + Capture/Mirror Health + PCAP Recorder + BPF/TLS + Protocol Mix + Activity */}
      <aside className="console-rail">
        <div className="panel-head-plain">
          <div>
            <div className="panel-title">SIPHON</div>
            <div className="muted siphon-rail-sub">Packet Inspector &amp; Recorder</div>
          </div>
          <span className={`pill ${capturing || loadedPcap ? 'pill-amber' : ''}`}>
            <span className={`dot ${capturing || loadedPcap ? 'dot-amber' : ''}`} />
            {pktResp?.capture_mode === 1
              ? '/proc/net Fallback'
              : capturing
                ? 'Live Capture'
                : loadedPcap
                  ? 'PCAP File'
                  : 'Standby'}
          </span>
        </div>

        {/* Select Device */}
        <div className="siphon-section siphon-dev-section">
          <div className="panel-head-plain">
            <span className="field-label">Select Device</span>
            <span className="mono siphon-sel-label">{selectedDevice || 'All devices'}</span>
          </div>
          <div className="siphon-dev-list">
            <button
              type="button"
              className="rail-row siphon-dev-row"
              data-selected={selectedDevice === ''}
              onClick={() => setSelectedDevice('')}
            >
              <span className="siphon-dev-main">
                <span className="dot dot-amber" /> All LAN devices
              </span>
            </button>
            <LongList items={devices}>
{(d) => (
              <button
                key={d.ip}
                type="button"
                className="rail-row siphon-dev-row"
                data-selected={selectedDevice === d.ip}
                onClick={() => setSelectedDevice(d.ip)}
              >
                <span className="siphon-dev-main">
                  <span className={`dot ${d.arp_blocked || d.risk >= RISK_HIGH ? 'dot-ember' : 'dot-amber'}`} />
                  <span className="mono">{d.ip}</span>
                </span>
                <span className="muted truncate siphon-dev-host">{d.hostname}</span>
              </button>
            )}
</LongList>
          </div>
        </div>

        {/* Capture Controls + Gateway Mirror / ARP Spoof Health */}
        <div className="siphon-section">
          <div className="panel-head-plain">
            <span className="field-label">Capture Controls</span>
            <span className="mono siphon-capture-state" data-paused={paused}>
              {paused ? 'paused' : capturing ? 'capturing' : 'idle'}
            </span>
          </div>
          <div className="siphon-btn-row">
            {isAdmin && (
              <button
                type="button"
                className={`btn btn-sm ${capturing ? 'btn-ember' : 'btn-white'}`}
                onClick={toggleLiveCapture}
              >
                {capturing ? <Square size={10} /> : <Play size={10} />}
                {capturing ? 'Stop' : 'Start'}
              </button>
            )}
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
                      push('Packet buffer cleared');
                      loadPackets();
                    })
                    .catch((err) => push(err.message, 'error'))
                }
              >
                Clear
              </button>
            )}
          </div>

          <div className="kv-row">
            <span className="siphon-switch-label">Hide background ARP noise</span>
            <Switch.Root className="switch-root" checked={hideArp} onCheckedChange={setHideArp}>
              <Switch.Thumb className="switch-thumb" />
            </Switch.Root>
          </div>

          {/* Gateway Mirror / ARP Spoof Health Card */}
          <div className={`callout siphon-health-card ${pktResp?.dai_warning ? 'callout-danger' : ''}`}>
            <div className="kv-row siphon-health-row">
              <span className="siphon-health-title">
                {pktResp?.mirror_suspected
                  ? 'SPAN / Mirror Port'
                  : pktResp?.arp_spoof_running
                    ? 'Active MITM Relay'
                    : capturing
                      ? 'Passive Capture'
                      : loadedPcap
                        ? 'Offline PCAP Loaded'
                        : 'Capture Standby'}
              </span>
              <span
                className="mono siphon-health-meta"
                data-active={Boolean(pktResp?.arp_spoof_running || pktResp?.mirror_suspected || loadedPcap)}
              >
                {pktResp?.arp_spoof_running
                  ? `v4:${pktResp.ipv4_fwd ? 'On' : 'Off'} · ${pktResp.arp_spoof_targets ?? 0} tgt`
                  : pktResp?.mirror_suspected
                    ? 'L2 Mirror'
                    : loadedPcap
                      ? loadedPcap.source === 'evidence'
                        ? 'Evidence'
                        : 'PCAP File'
                      : 'Local NIC'}
              </span>
            </div>
            {pktResp?.capture_mode === 1 && (
              <span className="siphon-dai-warn">
                Running in /proc/net fallback (no raw payloads). Start ashwire with sudo or CAP_NET_RAW for full capture.
              </span>
            )}
            {capturing &&
              selectedIsRemoteLan &&
              !status?.demo_mode &&
              !pktResp?.arp_spoof_running &&
              !pktResp?.mirror_suspected &&
              (status?.capture_policy ?? 'passive') === 'passive' && (
                <div className="siphon-dai-warn" style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <span>
                    Passive mode only sees this host&apos;s traffic. Redirect {selectedDevice} to capture its unicast packets.
                  </span>
                  {isAdmin && (
                    <button type="button" className="btn btn-sm btn-amber" onClick={redirectSelectedDevice}>
                      Redirect {selectedDevice}
                    </button>
                  )}
                </div>
              )}
            {pktResp?.dai_warning && pktResp.dai_text && (
              <span className="siphon-dai-warn">DAI Warning: {pktResp.dai_text}</span>
            )}
          </div>
        </div>

        {/* Save Capture (Live PCAP Disk Recorder) */}
        {isAdmin && (
          <div className="siphon-section">
            <div className="panel-head-plain">
              <span className="field-label">Save Capture (PCAP)</span>
              {recording && (
                <span className="mono siphon-rec-badge">
                  REC · {formatBytes(pktResp?.record_bytes ?? 0)}
                </span>
              )}
            </div>
            <div className="siphon-input-row">
              <input
                className="input mono siphon-compact-input"
                value={recordPath}
                onChange={(e) => setRecordPath(e.target.value)}
                disabled={recording}
                placeholder="ashwire.pcap"
              />
              <button
                type="button"
                className="btn btn-sm siphon-icon-btn"
                disabled={recording}
                onClick={appendTimestampPath}
                title="Generate timestamped filename"
              >
                <Clock size={12} />
              </button>
            </div>
            <button
              type="button"
              className={`btn btn-sm ${recording ? 'btn-ember-solid' : 'btn-amber'}`}
              onClick={toggleRecord}
            >
              <Circle size={10} fill="currentColor" />
              {recording ? 'Stop Recording to Disk' : 'Record to File'}
            </button>
          </div>
        )}

        {/* Advanced Capture (BPF + TLS Keylog) */}
        <div className="panel siphon-adv-panel">
          <button type="button" className="siphon-adv-toggle" onClick={() => setAdvOpen((v) => !v)}>
            <span className="siphon-adv-label">
              {advOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
              Advanced Capture
            </span>
            <span className="mono muted siphon-adv-meta">BPF · TLS Decrypt</span>
          </button>

          {advOpen && (
            <div className="siphon-adv-body">
              <div className="siphon-input-row">
                <input
                  className="input mono siphon-compact-input"
                  value={bpfInput}
                  onChange={(e) => setBpfInput(e.target.value)}
                  placeholder="View/Record BPF (WARDEN IDS unfiltered)"
                  disabled={!isAdmin}
                />
                {isAdmin && (
                  <>
                    <button
                      type="button"
                      className="btn btn-sm btn-amber siphon-icon-btn"
                      onClick={() =>
                        api
                          .post('/api/siphon/bpf', { bpf: bpfInput.trim() })
                          .then(() => push('View/Record BPF updated (IDS unfiltered)'))
                          .catch((err) => push(err.message, 'error'))
                      }
                    >
                      Set
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm siphon-icon-btn"
                      onClick={() => {
                        setBpfInput('');
                        api
                          .post('/api/siphon/bpf', { bpf: '' })
                          .then(() => push('View/Record BPF cleared'))
                          .catch((err) => push(err.message, 'error'));
                      }}
                    >
                      Clear
                    </button>
                  </>
                )}
              </div>
              {isAdmin && (
                <label className="btn btn-sm siphon-upload-btn">
                  <KeyRound size={12} />
                  Upload SSLKEYLOGFILE
                  <input type="file" hidden onChange={handleKeylogUpload} />
                </label>
              )}
            </div>
          )}
        </div>

        {/* Protocol Mix 2x4 Grid */}
        <div className="siphon-section">
          <div className="panel-head-plain">
            <span className="field-label">Protocol Mix</span>
            <span className="mono muted siphon-adv-meta">
              {formatNum(pktResp?.stats.total ?? 0)} total
              {(pktResp?.stats.pcap_recv ?? 0) > 0 && (
                <>
                  {' · '}
                  <span
                    style={
                      (pktResp?.stats.pcap_drop ?? 0) + (pktResp?.stats.pcap_ifdrop ?? 0) > 0
                        ? { color: 'var(--ember)' }
                        : undefined
                    }
                    title={`Kernel recv: ${pktResp?.stats.pcap_recv ?? 0}, kernel drop: ${pktResp?.stats.pcap_drop ?? 0}, NIC drop: ${pktResp?.stats.pcap_ifdrop ?? 0}`}
                  >
                    {formatNum((pktResp?.stats.pcap_drop ?? 0) + (pktResp?.stats.pcap_ifdrop ?? 0))} drops
                  </span>
                </>
              )}
            </span>
          </div>
          <div className="siphon-proto-grid">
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
              <div key={pm.name} className="kv-row siphon-proto-cell">
                <span className="siphon-proto-name">
                  <span className={`dot ${pm.dot}`} />
                  {pm.name}
                </span>
                <span className="mono siphon-proto-count" data-nonzero={pm.val > 0}>
                  {formatNum(pm.val)}
                </span>
              </div>
            ))}
          </div>
        </div>

        {/* Recent Activity 12-Slot Strip + Local MAC Footer */}
        <div className="siphon-section siphon-section-foot">
          <div className="panel-head-plain">
            <span className="field-label">Recent Activity</span>
            <span className="mono muted siphon-adv-meta">{pktResp?.own_mac || 'local NIC'}</span>
          </div>
          <div className="activity-strip" title="Recent captured packet activity (newest left)">
            {activitySlots.map((slot, i) => (
              <div key={i} className="activity-slot" data-level={slot.level} title={slot.title} />
            ))}
          </div>
        </div>
      </aside>

      {/* RIGHT WORKSPACE */}
      <section className="console-work">
        <div className="panel panel-flush panel-grow">
          {/* Top Traffic Bar */}
          <div className="panel-head">
            <div className="siphon-head-group">
              <span className="panel-title mono">TRAFFIC · {selectedDevice || 'ALL'}</span>
              <span className="pill pill-amber mono">{formatNum(pktResp?.matched ?? pkts.length)} pkts</span>
              {loadedPcap && (
                <span
                  className="pill pill-amber mono"
                  title={`Open ${loadedPcap.source === 'evidence' ? 'Evidence' : 'Uploaded'} PCAP: ${loadedPcap.filename}`}
                  style={{ display: 'inline-flex', alignItems: 'center', gap: 5, maxWidth: 260 }}
                >
                  <FileArchive size={11} />
                  <span className="truncate">{loadedPcap.filename}</span>
                </span>
              )}
            </div>

            <div className="siphon-head-tools">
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
              <button type="button" className="btn btn-sm" onClick={openEvidenceDialog}>
                <FolderOpen size={12} />
                Open File
              </button>
              <button
                type="button"
                className={`btn btn-sm ${autoScroll ? 'btn-amber' : ''}`}
                onClick={() => setAutoScroll((v) => !v)}
              >
                Auto-scroll
              </button>
              <div className="seg-group">
                {(['clock', 'rel', 'delta'] as const).map((tf) => (
                  <button
                    key={tf}
                    type="button"
                    className="seg-btn siphon-seg-compact"
                    data-active={timeFmt === tf}
                    onClick={() => setTimeFmt(tf)}
                  >
                    {tf === 'clock' ? 'Clock' : tf === 'rel' ? 'Rel' : 'Delta'}
                  </button>
                ))}
              </div>
            </div>
          </div>

          {/* Active Offline PCAP Source Banner */}
          {loadedPcap && (
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 10,
                padding: '7px 14px',
                borderBottom: '1px solid rgba(240, 180, 76, 0.28)',
                background: 'rgba(240, 180, 76, 0.08)',
                flexWrap: 'wrap',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0, flexWrap: 'wrap' }}>
                <FileArchive size={14} style={{ color: 'var(--amber)', flexShrink: 0 }} />
                <span className="pill pill-amber mono" style={{ fontSize: 12 }}>
                  {loadedPcap.source === 'evidence' ? 'EVIDENCE PCAP' : 'OFFLINE PCAP'}
                </span>
                <span className="mono" style={{ fontWeight: 600, fontSize: 12.5, color: 'var(--text)' }}>
                  {loadedPcap.filename}
                </span>
                <span className="pill mono" style={{ fontSize: 12 }}>
                  {loadedPcap.mode === 'ids_replay'
                    ? `WARDEN IDS Replay · ${loadedPcap.alerts} alert${loadedPcap.alerts === 1 ? '' : 's'}`
                    : 'Inspect Only'}
                </span>
                <span className="mono muted" style={{ fontSize: 12 }}>
                  {formatNum(loadedPcap.packets)} pkts · {formatBytes(loadedPcap.bytes)}
                  {loadedPcap.span_sec > 0 ? ` · ${loadedPcap.span_sec.toFixed(1)}s span` : ''}
                  {loadedPcap.hosts > 0 ? ` · ${loadedPcap.hosts} hosts` : ''}
                </span>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0 }}>
                <button type="button" className="btn btn-sm" onClick={openEvidenceDialog}>
                  <FolderOpen size={11} />
                  Open Another
                </button>
                {isAdmin && (
                  <button
                    type="button"
                    className="btn btn-sm btn-ghost"
                    onClick={() =>
                      api
                        .post('/api/siphon/clear')
                        .then(() => {
                          setDetail(null);
                          push(`Closed ${loadedPcap.filename}`);
                          loadPackets();
                        })
                        .catch((err) => push(err.message, 'error'))
                    }
                  >
                    <X size={11} />
                    Close File
                  </button>
                )}
              </div>
            </div>
          )}

          {/* Display Filter + 14 Quick Protocol Chips */}
          {view === 'packets' && (
            <div className="siphon-filter-bar">
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  setAppliedFilter(filterInput);
                }}
                className="siphon-filter-form"
              >
                <span className="muted siphon-filter-label">Filter:</span>
                <input
                  className="input mono siphon-compact-input siphon-filter-input"
                  data-invalid={Boolean(pktResp && !pktResp.filter_valid)}
                  value={filterInput}
                  onChange={(e) => setFilterInput(e.target.value)}
                  placeholder="e.g. !arp and tcp.port == 443 · or type plain English & click AI FILTER"
                />
                <button type="submit" className="btn btn-sm btn-amber siphon-icon-btn">
                  Apply
                </button>
                <button type="button" className="btn btn-sm siphon-icon-btn" onClick={runAiFilter}>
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

          {/* View 1: Packets Table */}
          {view === 'packets' && (
            <div ref={tableWrapRef} className="table-wrap panel-scroll-body">
              <table className="data-table data-table-sticky mono siphon-table">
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
                        <div className="empty-state">
                          <span className="empty-state-title">No packets matching filter</span>
                          <span>Start live capture or open a saved PCAP / Evidence file to inspect packets.</span>
                        </div>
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
                          className="siphon-clickable-row"
                          data-selected={detail?.num === p.num}
                          onClick={() => inspectPacket(p.num)}
                        >
                          <td className="muted">{p.num}</td>
                          <td className="muted">{timeStr}</td>
                          <td>{p.src_ip}</td>
                          <td>{p.dst_ip}</td>
                          <td className="siphon-proto-badge" data-tone={protoTone(p.protocol)}>
                            {p.protocol}
                          </td>
                          <td className="muted">{p.length}</td>
                          <td className="secondary truncate siphon-info-cell">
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

          {/* View 2: Conversations with Sort & Click-to-Filter */}
          {view === 'conversations' && (
            <div className="siphon-conv-wrap">
              <div className="siphon-conv-bar">
                <span className="muted siphon-conv-hint">
                  Click any conversation to filter its packets in SIPHON
                </span>
                <div className="seg-group">
                  {(
                    [
                      { id: 0, label: 'Sort: Bytes' },
                      { id: 1, label: 'Packets' },
                      { id: 2, label: 'Duration' },
                    ] as const
                  ).map((s) => (
                    <button
                      key={s.id}
                      type="button"
                      className="seg-btn siphon-seg-compact"
                      data-active={convSort === s.id}
                      onClick={() => setConvSort(s.id)}
                    >
                      {s.label}
                    </button>
                  ))}
                </div>
              </div>
              <div className="table-wrap panel-scroll-body">
                <table className="data-table data-table-sticky mono siphon-table">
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
                    {convs.length === 0 ? (
                      <tr>
                        <td colSpan={5}>
                          <div className="empty-state">No conversations captured yet.</div>
                        </td>
                      </tr>
                    ) : (
                      convs.map((c, i) => (
                        <tr
                          key={i}
                          className="siphon-clickable-row"
                          onClick={() => {
                            const f = `ip == ${c.ip_a} && ip == ${c.ip_b}`;
                            setFilterInput(f);
                            setAppliedFilter(f);
                            setView('packets');
                            push(`Filtered packets for ${c.ip_a} ↔ ${c.ip_b}`);
                          }}
                        >
                          <td>
                            {c.ip_a} ↔ {c.ip_b}
                          </td>
                          <td className="siphon-conv-app">
                            {c.proto} · {c.top_app}
                          </td>
                          <td className="muted">{c.top_port || '—'}</td>
                          <td className="cell-right">{formatNum(c.total_pkts)}</td>
                          <td className="cell-right">{formatBytes(c.total_bytes)}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* View 3: Traffic I/O Graph with Packets/KB + Series Toggles */}
          {view === 'graph' && (
            <div className="siphon-graph-wrap">
              <div className="panel-head-plain">
                <span className="panel-title">
                  Traffic I/O Graph ({formatNum(ioGraph?.total_pkts ?? 0)} pkts · {formatBytes(ioGraph?.total_bytes ?? 0)})
                </span>
                <div className="siphon-graph-controls">
                  <div className="seg-group">
                    <button
                      type="button"
                      className="seg-btn siphon-seg-compact"
                      data-active={graphUnit === 'pkts'}
                      onClick={() => setGraphUnit('pkts')}
                    >
                      Packets/s
                    </button>
                    <button
                      type="button"
                      className="seg-btn siphon-seg-compact"
                      data-active={graphUnit === 'kb'}
                      onClick={() => setGraphUnit('kb')}
                    >
                      KB/s
                    </button>
                  </div>
                  {graphUnit === 'pkts' && (
                    <div className="chip-group">
                      {(
                        [
                          { k: 'total', label: 'Total' },
                          { k: 'tcp', label: 'TCP' },
                          { k: 'udp', label: 'UDP' },
                          { k: 'web', label: 'Web' },
                          { k: 'dns', label: 'DNS' },
                        ] as const
                      ).map((s) => (
                        <button
                          key={s.k}
                          type="button"
                          className="chip"
                          data-active={graphSeries[s.k]}
                          onClick={() => setGraphSeries((prev) => ({ ...prev, [s.k]: !prev[s.k] }))}
                        >
                          <span className="dot siphon-series-dot" data-series={s.k} />
                          {s.label}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              </div>
              {buckets.length > 0 ? (
                <div className="siphon-graph-stage">
                  <svg viewBox={`0 0 ${chartW} ${chartH}`} className="siphon-graph-svg">
                    {[0, 0.25, 0.5, 0.75, 1].map((fr) => {
                      const y = padT + plotH * (1 - fr);
                      const val = maxY * fr;
                      return (
                        <g key={fr}>
                          <line x1={padL} x2={chartW - padR} y1={y} y2={y} className="siphon-graph-gridline" />
                          <text x={padL - 6} y={y + 3} textAnchor="end" className="siphon-graph-axis-label">
                            {graphUnit === 'kb' ? `${val.toFixed(1)}K` : Math.round(val)}
                          </text>
                        </g>
                      );
                    })}
                    {graphUnit === 'kb' ? (
                      <path d={mkPath((b) => b.bytes / 1024)} className="siphon-graph-line" data-series="kb" />
                    ) : (
                      <>
                        {graphSeries.total && <path d={mkPath((b) => b.pkts)} className="siphon-graph-line" data-series="total" />}
                        {graphSeries.tcp && <path d={mkPath((b) => b.tcp)} className="siphon-graph-line" data-series="tcp" />}
                        {graphSeries.udp && <path d={mkPath((b) => b.udp)} className="siphon-graph-line" data-series="udp" />}
                        {graphSeries.web && <path d={mkPath((b) => b.web)} className="siphon-graph-line" data-series="web" />}
                        {graphSeries.dns && <path d={mkPath((b) => b.dns)} className="siphon-graph-line" data-series="dns" />}
                      </>
                    )}
                  </svg>
                </div>
              ) : (
                <div className="empty-state">No packets to chart yet.</div>
              )}
            </div>
          )}

          {/* View 4: Carved Files */}
          {view === 'files' && (
            <div className="table-wrap panel-scroll-body">
              <table className="data-table data-table-sticky">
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

          {/* View 5: Follow TCP/TLS Stream with ASCII/Hex & Decrypted/Raw */}
          {view === 'stream' && (
            <div className="siphon-stream-wrap">
              <div className="siphon-stream-bar">
                <input
                  className="input mono siphon-stream-ip"
                  value={streamReq.ip_a}
                  onChange={(e) => setStreamReq({ ...streamReq, ip_a: e.target.value })}
                  placeholder="Client IP"
                />
                <input
                  className="input mono siphon-stream-port"
                  value={streamReq.port_a}
                  onChange={(e) => setStreamReq({ ...streamReq, port_a: e.target.value })}
                  placeholder="Port A"
                />
                <input
                  className="input mono siphon-stream-ip"
                  value={streamReq.ip_b}
                  onChange={(e) => setStreamReq({ ...streamReq, ip_b: e.target.value })}
                  placeholder="Server IP"
                />
                <input
                  className="input mono siphon-stream-port"
                  value={streamReq.port_b}
                  onChange={(e) => setStreamReq({ ...streamReq, port_b: e.target.value })}
                  placeholder="Port B"
                />
                <button type="button" className="btn btn-amber" onClick={() => loadStream(streamReq, streamRaw)}>
                  Follow Stream
                </button>
                <div className="seg-group siphon-stream-fmt">
                  <button
                    type="button"
                    className="seg-btn siphon-seg-mid"
                    data-active={streamFmt === 'ascii'}
                    onClick={() => setStreamFmt('ascii')}
                  >
                    ASCII
                  </button>
                  <button
                    type="button"
                    className="seg-btn siphon-seg-mid"
                    data-active={streamFmt === 'hex'}
                    onClick={() => setStreamFmt('hex')}
                  >
                    Hex
                  </button>
                </div>
                <div className="seg-group">
                  <button
                    type="button"
                    className="seg-btn siphon-seg-mid"
                    data-active={!streamRaw}
                    onClick={() => {
                      setStreamRaw(false);
                      if (streamReq.ip_a) loadStream(streamReq, false);
                    }}
                  >
                    Decrypted
                  </button>
                  <button
                    type="button"
                    className="seg-btn siphon-seg-mid"
                    data-active={streamRaw}
                    onClick={() => {
                      setStreamRaw(true);
                      if (streamReq.ip_a) loadStream(streamReq, true);
                    }}
                  >
                    Raw
                  </button>
                </div>
              </div>
              {streamData && (
                <div className="grid-2">
                  <div>
                    <div className="field-label siphon-stream-head">
                      <span>Client → Server ({formatBytes(streamData.c2s_bytes)})</span>
                      {streamData.decrypted && (
                        <span className="pill pill-signal">TLS Decrypted · WARDEN Inspected</span>
                      )}
                    </div>
                    <pre className="hex-dump siphon-stream-dump">
                      {streamFmt === 'ascii'
                        ? hexToAscii(streamData.c2s_hex) || '(empty)'
                        : renderHighlightedHex(streamData.c2s_hex, -1, 0)}
                    </pre>
                  </div>
                  <div>
                    <div className="field-label siphon-stream-head">
                      <span>Server → Client ({formatBytes(streamData.s2c_bytes)})</span>
                    </div>
                    <pre className="hex-dump siphon-stream-dump">
                      {streamFmt === 'ascii'
                        ? hexToAscii(streamData.s2c_hex) || '(empty)'
                        : renderHighlightedHex(streamData.s2c_hex, -1, 0)}
                    </pre>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Bottom Split Inspector: PDU Layer Tree (left) + Highlighted Hex/ASCII Dump (right) */}
        {view === 'packets' && detail && (
          <div className="panel siphon-inspector">
            <div className="panel-head-plain">
              <div className="siphon-head-group">
                <span className="panel-title mono">Packet #{detail.num}</span>
                <span className="pill pill-amber mono">{detail.protocol}</span>
                <span className="pill mono">{detail.length} B</span>
                {detail.ttl > 0 && <span className="pill mono">TTL {detail.ttl}</span>}
                {detail.src_mac && (
                  <span className="mono muted siphon-mac-meta">
                    {detail.src_mac} → {detail.dst_mac}
                  </span>
                )}
              </div>
              <div className="siphon-btn-row">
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
                        loadStream(req, streamRaw);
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
                  Hex Dump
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

            <div className={showHex ? 'siphon-inspector-split' : undefined}>
              <div className="siphon-layers-list">
                {detail.layers.map((lay, i) => {
                  const open = expandedLayer === i;
                  const layerTone = i === 1 ? 'crimson' : i === 2 ? 'warm' : 'amber';
                  return (
                    <div key={i} className="siphon-layer-card" data-open={open}>
                      <button
                        type="button"
                        className="siphon-layer-toggle"
                        onClick={() => setExpandedLayer(open ? -1 : i)}
                      >
                        <span className="mono siphon-layer-name" data-tone={layerTone}>
                          {open ? '−' : '+'} {lay.name}: {lay.summary}
                        </span>
                        <span className="mono muted siphon-layer-meta">
                          off {lay.offset} · {lay.length}B
                        </span>
                      </button>
                      {open && lay.fields && (
                        <pre className="mono muted siphon-layer-fields">{lay.fields}</pre>
                      )}
                    </div>
                  );
                })}
              </div>

              {showHex && (
                <div className="hex-dump siphon-hex-scroll">
                  {renderHighlightedHex(
                    detail.raw_hex,
                    activeLayer ? activeLayer.offset : -1,
                    activeLayer ? activeLayer.length : 0,
                  )}
                </div>
              )}
            </div>
          </div>
        )}
      </section>

      {/* Open PCAP / Saved Evidence Modal */}
      <Dialog.Root open={openModal} onOpenChange={setOpenModal}>
        <Dialog.Portal>
          <Dialog.Overlay className="dialog-overlay" />
          <Dialog.Content className="dialog-content">
            <div className="panel-head-plain">
              <Dialog.Title className="panel-title">
                <FileArchive size={15} /> Open PCAP or Saved Evidence
              </Dialog.Title>
              <Dialog.Close asChild>
                <button type="button" className="btn btn-ghost btn-icon">
                  <X size={14} />
                </button>
              </Dialog.Close>
            </div>

            {isAdmin && (
              <div className="panel siphon-upload-card">
                <div className="field-label">Upload Local Capture (.pcap / .pcapng / .cap)</div>
                <div className="seg-group">
                  <button
                    type="button"
                    className="seg-btn"
                    data-active={uploadMode === 'sandbox'}
                    onClick={() => setUploadMode('sandbox')}
                  >
                    Isolated Sandbox (Virtual Clock)
                  </button>
                  <button
                    type="button"
                    className="seg-btn"
                    data-active={uploadMode === 'inspect'}
                    onClick={() => setUploadMode('inspect')}
                  >
                    Inspect only
                  </button>
                  <button
                    type="button"
                    className="seg-btn"
                    data-active={uploadMode === 'ids'}
                    onClick={() => setUploadMode('ids')}
                  >
                    Live WARDEN Replay
                  </button>
                </div>
                <label className="btn btn-amber siphon-upload-btn">
                  <Upload size={13} />
                  {uploadMode === 'sandbox' ? 'Analyze PCAP in Isolated Sandbox' : 'Choose PCAP File to Upload'}
                  <input type="file" accept=".pcap,.pcapng,.cap" hidden onChange={handlePcapUpload} />
                </label>
                {sandboxRep && (
                  <div
                    style={{
                      marginTop: 8,
                      padding: '10px 12px',
                      borderRadius: 8,
                      border: '1px solid rgba(255,255,255,0.1)',
                      background: 'rgba(255,255,255,0.025)',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 6,
                    }}
                  >
                    <div className="panel-head-plain">
                      <span className="mono" style={{ fontSize: 12, fontWeight: 600 }}>
                        Sandbox Report{sandboxRep.filename ? ` · ${sandboxRep.filename}` : ''} · {sandboxRep.packets} pkts · {formatBytes(sandboxRep.bytes)} · {Math.round(sandboxRep.span_sec)}s virtual span
                      </span>
                      <button type="button" className="btn btn-sm btn-ghost" onClick={() => setSandboxRep(null)}>
                        Clear
                      </button>
                    </div>
                    <div className="mono muted" style={{ fontSize: 12 }}>
                      Isolated Alerts: {sandboxRep.alert_count} · Virtual-Clock C2 Beacons: {sandboxRep.beacon_count} (0 live alerts modified)
                    </div>
                    {sandboxRep.beacons.map((b, bi) => (
                      <div key={bi} className="mono" style={{ fontSize: 12, color: '#fbbf24' }}>
                        BEACON: {b}
                      </div>
                    ))}
                    {sandboxRep.alerts.slice(0, 8).map((a, ai) => (
                      <div key={ai} className="mono" style={{ fontSize: 12 }}>
                        [{a.severity}] {a.sig_name} ({a.src_ip} → {a.dst_ip}) {a.mitre_id}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            <div className="panel siphon-flight-card">
              <div className="panel-head-plain">
                <span className="field-label">Rolling Flight Recorder Window</span>
                <span className={`pill ${flightRec.active ? 'pill-signal' : ''}`}>
                  {flightRec.active ? 'Active' : 'Standby'} · {flightRec.pending_count} pending
                </span>
              </div>
              <div className="siphon-flight-row">
                <label className="siphon-flight-field">
                  <span className="muted">Pre (s)</span>
                  <input
                    type="number"
                    min={5}
                    max={60}
                    className="input mono siphon-flight-num"
                    value={flightRec.pre_sec}
                    onChange={(e) => setFlightRec({ ...flightRec, pre_sec: Number(e.target.value) })}
                    disabled={!isAdmin}
                  />
                </label>
                <label className="siphon-flight-field">
                  <span className="muted">Post (s)</span>
                  <input
                    type="number"
                    min={5}
                    max={300}
                    className="input mono siphon-flight-num"
                    value={flightRec.post_sec}
                    onChange={(e) => setFlightRec({ ...flightRec, post_sec: Number(e.target.value) })}
                    disabled={!isAdmin}
                  />
                </label>
                {isAdmin && (
                  <div className="siphon-flight-btns">
                    <button
                      type="button"
                      className="btn btn-sm btn-white"
                      onClick={() =>
                        api
                          .put('/api/siphon/flight-recorder', {
                            pre_sec: flightRec.pre_sec,
                            post_sec: flightRec.post_sec,
                          })
                          .then(() => {
                            push(`Flight Recorder window set to ${flightRec.pre_sec}s / ${flightRec.post_sec}s`);
                            loadEvidenceAndFlightRec();
                          })
                          .catch((err) => push(err.message, 'error'))
                      }
                    >
                      Save
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm btn-amber"
                      onClick={() =>
                        api
                          .post<{ flushed: number; message?: string }>('/api/siphon/flight-recorder/flush')
                          .then((r) => {
                            push(r.message || `Flushed ${r.flushed} capture(s)`);
                            loadEvidenceAndFlightRec();
                          })
                          .catch((err) => push(err.message, 'error'))
                      }
                    >
                      Flush Now
                    </button>
                  </div>
                )}
              </div>
            </div>

            <div className="siphon-evidence-section">
              <div className="panel-head-plain">
                <span className="field-label">Saved Flight Recorder Evidence PCAPs</span>
                <span className="mono muted siphon-evidence-count">{evidenceFiles.length} files</span>
              </div>
              {evidenceFiles.length === 0 ? (
                <div className="callout">No alert evidence PCAPs saved yet. Critical WARDEN alerts automatically capture evidence here.</div>
              ) : (
                <div className="siphon-evidence-list">
                  {evidenceFiles.map((fn) => (
                    <div key={fn} className="rail-row siphon-evidence-row">
                      <span className="mono truncate siphon-evidence-name">{fn}</span>
                      <div className="siphon-evidence-actions">
                        {isAdmin && (
                          <>
                            <button type="button" className="btn btn-sm" onClick={() => sandboxEvidence(fn)}>
                              Sandbox
                            </button>
                            <button type="button" className="btn btn-sm" onClick={() => replayEvidence(fn, false)}>
                              Inspect
                            </button>
                            <button type="button" className="btn btn-sm btn-amber" onClick={() => replayEvidence(fn, true)}>
                              Replay IDS
                            </button>
                          </>
                        )}
                        <a className="btn btn-sm" href={`/api/siphon/evidence/${encodeURIComponent(fn)}`}>
                          <Download size={11} />
                        </a>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </div>
  );
}
