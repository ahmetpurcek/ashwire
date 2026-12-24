import React, { useCallback, useEffect, useRef, useState } from 'react';
import { X } from 'lucide-react';
import { api } from '../lib/api';
import { formatBps } from '../lib/format';
import type { NavKey } from '../App';
import type { AtlasGraphResponse, AtlasNode, SystemStatus } from '../lib/types';

interface AtlasPageProps {
  status: SystemStatus | null;
  onNavigate: (page: NavKey, param?: string) => void;
}

export function AtlasPage({ status, onNavigate }: AtlasPageProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [graph, setGraph] = useState<AtlasGraphResponse | null>(null);
  const [viewMode, setViewMode] = useState<'3d' | 'top'>('3d');
  const [layout, setLayout] = useState(0); // 0=Orbit, 1=Layers, 2=Physics
  const [showExternal, setShowExternal] = useState(false);
  const [labelMode, setLabelMode] = useState<'all' | 'threats' | 'off'>('all');
  const [liveTraffic, setLiveTraffic] = useState(true);
  const [autoSpin, setAutoSpin] = useState(false);
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState<AtlasNode | null>(null);
  const [geoInfo, setGeoInfo] = useState<{ country: string; org: string; asn: string } | null>(null);

  const camRef = useRef({ yaw: 0.48, pitch: 0.52, zoom: 1.0, panX: 0, panY: 0 });
  const dragRef = useRef<{ mode: 'none' | 'orbit' | 'pan'; sx: number; sy: number; syaw: number; spitch: number; spx: number; spy: number; moved: boolean }>({
    mode: 'none',
    sx: 0,
    sy: 0,
    syaw: 0,
    spitch: 0,
    spx: 0,
    spy: 0,
    moved: false,
  });
  const hitsRef = useRef<Array<{ node: AtlasNode; sx: number; sy: number; r: number }>>([]);

  const loadGraph = useCallback(() => {
    api
      .get<AtlasGraphResponse>(`/api/atlas/graph?external=${showExternal ? 1 : 0}&layout=${layout}`)
      .then(setGraph)
      .catch(() => {});
  }, [showExternal, layout]);

  useEffect(() => {
    loadGraph();
    const t = window.setInterval(loadGraph, 4000);
    return () => window.clearInterval(t);
  }, [loadGraph]);

  const selectNode = useCallback((node: AtlasNode | null) => {
    setSelected(node);
    setGeoInfo(null);
    if (node?.ip) {
      api
        .post<{ country: string; org: string; asn: string }>(`/api/atlas/geoip/${encodeURIComponent(node.ip)}`)
        .then(setGeoInfo)
        .catch(() => {});
    }
  }, []);

  // 3D Isometric / Perspective Render Loop (matches legacy atlas.png aesthetic)
  useEffect(() => {
    let raf = 0;
    const render = (now: number) => {
      const canvas = canvasRef.current;
      if (!canvas) return;
      const ctx = canvas.getContext('2d');
      if (!ctx) return;

      if (autoSpin && dragRef.current.mode === 'none') {
        camRef.current.yaw += 0.004;
      }

      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const rect = canvas.getBoundingClientRect();
      const w = Math.max(360, Math.floor(rect.width));
      const h = Math.max(320, Math.floor(rect.height));
      if (canvas.width !== w * dpr || canvas.height !== h * dpr) {
        canvas.width = w * dpr;
        canvas.height = h * dpr;
      }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      // Deep obsidian radial floor glow
      const bgGrad = ctx.createRadialGradient(w * 0.5, h * 0.55, 40, w * 0.5, h * 0.55, Math.max(w, h) * 0.65);
      bgGrad.addColorStop(0, '#141318');
      bgGrad.addColorStop(1, '#08080b');
      ctx.fillStyle = bgGrad;
      ctx.fillRect(0, 0, w, h);

      const nodes = graph?.nodes || [];
      const edges = graph?.edges || [];

      const cam = camRef.current;
      const pitch = viewMode === 'top' ? 1.48 : cam.pitch;
      const cosY = Math.cos(cam.yaw);
      const sinY = Math.sin(cam.yaw);
      const cosP = Math.cos(pitch);
      const sinP = Math.sin(pitch);
      const fov = 720 * cam.zoom;
      const camDist = 26;

      const project = (x: number, y: number, z: number) => {
        // Rotate Y then X
        const rx = x * cosY - z * sinY;
        const rz0 = x * sinY + z * cosY;
        const ry = y * cosP - rz0 * sinP;
        const rz = y * sinP + rz0 * cosP + camDist;
        const scale = fov / Math.max(4, rz);
        return {
          sx: w * 0.5 + cam.panX + rx * scale,
          sy: h * 0.56 + cam.panY - ry * scale,
          depth: rz,
          scale,
        };
      };

      // Subtle perspective concentric floor rings
      ctx.strokeStyle = 'rgba(236, 232, 226, 0.045)';
      ctx.lineWidth = 1;
      for (const rad of [4.5, 9, 13.5]) {
        ctx.beginPath();
        for (let i = 0; i <= 48; i++) {
          const a = (i / 48) * Math.PI * 2;
          const p = project(Math.cos(a) * rad, 0, Math.sin(a) * rad);
          if (i === 0) ctx.moveTo(p.sx, p.sy);
          else ctx.lineTo(p.sx, p.sy);
        }
        ctx.stroke();
      }

      if (nodes.length === 0) {
        ctx.fillStyle = '#8A847E';
        ctx.font = '13px Inter, sans-serif';
        ctx.textAlign = 'center';
        ctx.fillText('No topology nodes discovered yet', w / 2, h / 2);
        hitsRef.current = [];
        return;
      }

      // Compute normalized 3D positions
      let maxR = 1;
      for (const n of nodes) {
        const d = Math.hypot(n.x || 0, n.z || 0);
        if (d > maxR) maxR = d;
      }
      const normScale = maxR > 0.5 ? 11.5 / maxR : 1;

      const pts = new Map<
        number,
        { node: AtlasNode; x: number; y: number; z: number; sx: number; sy: number; depth: number; scale: number }
      >();

      nodes.forEach((n, idx) => {
        let x = (n.x || 0) * normScale;
        let z = (n.z || 0) * normScale;
        let y = 0;
        if (n.label.toUpperCase().includes('INTERNET') || n.label.toUpperCase().includes('WAN')) {
          x = 0;
          z = -2.2;
          y = 6.2;
        } else if (n.is_gateway) {
          x = 0;
          z = 0;
          y = 0.2;
        } else if (maxR <= 0.5) {
          const ang = (idx / Math.max(1, nodes.length)) * Math.PI * 2;
          const rad = n.kind === 2 ? 12 : 8.5;
          x = Math.cos(ang) * rad;
          z = Math.sin(ang) * rad;
        }
        if (layout === 1) {
          y = n.kind === 2 ? 4.5 : n.is_gateway ? 1.5 : n.risk_score >= 60 ? 0.8 : -0.5;
        }
        const pr = project(x, y, z);
        pts.set(n.id, { node: n, x, y, z, ...pr });
      });

      // Draw curved 3D edges + animated live traffic pulses
      const tSec = now * 0.001;
      for (let ei = 0; ei < edges.length; ei++) {
        const e = edges[ei];
        const a = pts.get(e.src);
        const b = pts.get(e.dst);
        if (!a || !b) continue;

        const mid = project((a.x + b.x) * 0.5, (a.y + b.y) * 0.5 + (e.is_threat ? 2.4 : 1.1), (a.z + b.z) * 0.5);
        ctx.beginPath();
        ctx.moveTo(a.sx, a.sy);
        ctx.quadraticCurveTo(mid.sx, mid.sy, b.sx, b.sy);

        if (e.is_threat) {
          ctx.strokeStyle = 'rgba(240, 52, 58, 0.55)';
          ctx.lineWidth = 1.6;
        } else if (e.is_blocked) {
          ctx.strokeStyle = 'rgba(250, 176, 36, 0.45)';
          ctx.setLineDash([4, 4]);
          ctx.lineWidth = 1.2;
        } else {
          ctx.strokeStyle = 'rgba(250, 176, 36, 0.22)';
          ctx.lineWidth = 1;
        }
        ctx.stroke();
        ctx.setLineDash([]);

        if (liveTraffic) {
          const speed = e.is_threat ? 0.52 : 0.34;
          const u = (tSec * speed + (ei * 0.19) % 1) % 1;
          const inv = 1 - u;
          const px = inv * inv * a.sx + 2 * inv * u * mid.sx + u * u * b.sx;
          const py = inv * inv * a.sy + 2 * inv * u * mid.sy + u * u * b.sy;
          ctx.beginPath();
          ctx.arc(px, py, e.is_threat ? 4.2 : 3.4, 0, Math.PI * 2);
          ctx.fillStyle = e.is_threat ? '#FF6B70' : '#FFE066';
          ctx.fill();
        }
      }

      // Painter's algorithm: sort far -> near
      const sorted = Array.from(pts.values()).sort((a, b) => b.depth - a.depth);
      const hitList: Array<{ node: AtlasNode; sx: number; sy: number; r: number }> = [];

      for (const item of sorted) {
        const { node, sx, sy, scale } = item;
        const s = Math.max(0.65, Math.min(1.5, scale / 28));
        const isWan = node.label.toUpperCase().includes('INTERNET') || node.label.toUpperCase().includes('WAN');
        const isThreat = node.attack_score > 0 || node.victim_score > 0 || node.risk_score >= 60;
        const isSelected = selected?.id === node.id;

        const ringColor = node.is_local
          ? '#ECE8E2'
          : isThreat || node.is_blocked
            ? '#FF6B78'
            : '#FAB024';

        if (isWan) {
          // Wireframe WAN Globe (matching atlas.png top globe!)
          const gr = 32 * s;
          ctx.beginPath();
          ctx.arc(sx, sy, gr, 0, Math.PI * 2);
          ctx.fillStyle = 'rgba(250, 176, 36, 0.06)';
          ctx.fill();
          ctx.strokeStyle = 'rgba(250, 176, 36, 0.5)';
          ctx.lineWidth = 1.2;
          ctx.stroke();
          ctx.beginPath();
          ctx.ellipse(sx, sy, gr * 1.35, gr * 0.42, 0, 0, Math.PI * 2);
          ctx.strokeStyle = 'rgba(250, 176, 36, 0.32)';
          ctx.stroke();
          ctx.beginPath();
          ctx.ellipse(sx, sy, gr * 0.45, gr, 0, 0, Math.PI * 2);
          ctx.stroke();
        } else {
          // Glowing 3D base halo ring
          const rx = (node.is_gateway ? 32 : 24) * s;
          const ry = rx * (viewMode === 'top' ? 0.92 : 0.44);
          ctx.beginPath();
          ctx.ellipse(sx, sy + 6 * s, rx, ry, 0, 0, Math.PI * 2);
          ctx.strokeStyle = ringColor;
          ctx.lineWidth = (isSelected ? 5 : isThreat || node.is_gateway ? 4 : 2.6) * s;
          ctx.stroke();

          // Draw 3D hardware glyph (Router / Server / Device)
          if (node.is_gateway) {
            // Router chassis + antennas
            ctx.fillStyle = '#24242C';
            ctx.strokeStyle = '#4B4B55';
            ctx.lineWidth = 1.2;
            ctx.fillRect(sx - 18 * s, sy - 8 * s, 36 * s, 14 * s);
            ctx.strokeRect(sx - 18 * s, sy - 8 * s, 36 * s, 14 * s);
            // Antennas
            ctx.strokeStyle = '#8A847E';
            for (const ax of [-12, -4, 4, 12]) {
              ctx.beginPath();
              ctx.moveTo(sx + ax * s, sy - 8 * s);
              ctx.lineTo(sx + (ax + 2) * s, sy - 22 * s);
              ctx.stroke();
            }
            // Amber LEDs
            ctx.fillStyle = '#FAB024';
            for (const lx of [-10, -4, 2, 8]) {
              ctx.fillRect(sx + lx * s, sy - 2 * s, 3 * s, 3 * s);
            }
          } else if (node.label.includes('web') || node.label.includes('nas') || node.label.includes('runner') || node.label.includes('srv') || node.risk_score >= 65) {
            // 3D Server Rack
            ctx.fillStyle = '#1E1E26';
            ctx.strokeStyle = '#494954';
            ctx.lineWidth = 1.2;
            ctx.fillRect(sx - 13 * s, sy - 24 * s, 26 * s, 30 * s);
            ctx.strokeRect(sx - 13 * s, sy - 24 * s, 26 * s, 30 * s);
            for (let b = 0; b < 3; b++) {
              ctx.fillStyle = '#121217';
              ctx.fillRect(sx - 10 * s, sy - (20 - b * 9) * s, 20 * s, 6 * s);
              ctx.fillStyle = isThreat ? '#F0343A' : '#FAB024';
              ctx.fillRect(sx + 5 * s, sy - (18 - b * 9) * s, 3 * s, 2.5 * s);
            }
          } else {
            // Workstation / Endpoint monitor
            ctx.fillStyle = '#24242C';
            ctx.strokeStyle = node.is_local ? '#F0343A' : '#524C48';
            ctx.lineWidth = 1.3;
            ctx.fillRect(sx - 11 * s, sy - 16 * s, 22 * s, 15 * s);
            ctx.strokeRect(sx - 11 * s, sy - 16 * s, 22 * s, 15 * s);
            ctx.fillStyle = '#383842';
            ctx.fillRect(sx - 5 * s, sy - 1 * s, 10 * s, 5 * s);
          }
        }

        hitList.push({ node, sx, sy, r: 24 * s });

        // Floating dark pill label (matching atlas.png)
        const showThisLabel =
          labelMode === 'all' ||
          isSelected ||
          node.is_gateway ||
          node.is_local ||
          (labelMode === 'threats' && (isThreat || node.is_blocked));

        if (showThisLabel) {
          const prefix = isWan
            ? 'INTERNET / WAN'
            : node.is_gateway
              ? `ROUTER · ${node.ip}`
              : node.is_local
                ? `THIS PC · ${node.ip}`
                : node.is_blocked
                  ? `${node.ip} BLOCKED`
                  : `${node.ip}${node.risk_score >= 60 ? ` · Risk ${node.risk_score}` : ''}`;

          ctx.font = '11px JetBrains Mono, ui-monospace, monospace';
          const tw = ctx.measureText(prefix).width + 16;
          const th = 19;
          const lx = sx - tw / 2;
          const ly = sy - (isWan ? 52 : 42) * s;

          ctx.fillStyle = 'rgba(12, 12, 16, 0.90)';
          ctx.strokeStyle = isThreat || node.is_blocked ? 'rgba(240, 52, 58, 0.55)' : 'rgba(250, 176, 36, 0.45)';
          ctx.lineWidth = 1;
          ctx.beginPath();
          ctx.roundRect(lx, ly, tw, th, 4);
          ctx.fill();
          ctx.stroke();

          ctx.fillStyle = isThreat || node.is_blocked ? '#FF878B' : '#ECE8E2';
          ctx.textAlign = 'center';
          ctx.fillText(prefix, sx, ly + 13);
        }
      }

      hitsRef.current = hitList;
      raf = window.requestAnimationFrame(render);
    };

    raf = window.requestAnimationFrame(render);
    return () => window.cancelAnimationFrame(raf);
  }, [graph, viewMode, layout, labelMode, liveTraffic, autoSpin, selected]);

  function onPointerDown(e: React.PointerEvent<HTMLCanvasElement>) {
    e.preventDefault();
    const cam = camRef.current;
    dragRef.current = {
      mode: e.button === 2 || e.shiftKey ? 'pan' : 'orbit',
      sx: e.clientX,
      sy: e.clientY,
      syaw: cam.yaw,
      spitch: cam.pitch,
      spx: cam.panX,
      spy: cam.panY,
      moved: false,
    };
  }

  function onPointerMove(e: React.PointerEvent<HTMLCanvasElement>) {
    const d = dragRef.current;
    if (d.mode === 'none') return;
    const dx = e.clientX - d.sx;
    const dy = e.clientY - d.sy;
    if (Math.abs(dx) > 3 || Math.abs(dy) > 3) d.moved = true;
    if (d.mode === 'orbit') {
      camRef.current.yaw = d.syaw + dx * 0.008;
      camRef.current.pitch = Math.max(0.15, Math.min(1.45, d.spitch + dy * 0.006));
    } else {
      camRef.current.panX = d.spx + dx;
      camRef.current.panY = d.spy + dy;
    }
  }

  function onPointerUp(e: React.PointerEvent<HTMLCanvasElement>) {
    const moved = dragRef.current.moved;
    dragRef.current.mode = 'none';
    if (moved) return;
    const canvas = canvasRef.current;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const my = e.clientY - rect.top;
    const hit = [...hitsRef.current].reverse().find((h) => Math.hypot(h.sx - mx, h.sy - my) <= h.r);
    selectNode(hit ? hit.node : null);
  }

  const mapNodes = (graph?.nodes || []).filter((n) => {
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return n.ip.toLowerCase().includes(q) || n.label.toLowerCase().includes(q) || n.vendor.toLowerCase().includes(q);
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', flex: 1 }}>
      {/* ATLAS Top Control Strip */}
      <div className="subnav-bar" style={{ height: 'auto', padding: '8px 16px', gap: 10 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <div className="seg-group">
            <button type="button" className="seg-btn" data-active={viewMode === '3d'} onClick={() => setViewMode('3d')}>
              3D View
            </button>
            <button type="button" className="seg-btn" data-active={viewMode === 'top'} onClick={() => setViewMode('top')}>
              Top-Down
            </button>
          </div>
          <div className="seg-group">
            {[
              { id: 0, label: 'Orbit' },
              { id: 1, label: 'Layers' },
              { id: 2, label: 'Physics' },
            ].map((m) => (
              <button key={m.id} type="button" className="seg-btn" data-active={layout === m.id} onClick={() => setLayout(m.id)}>
                {m.label}
              </button>
            ))}
          </div>
          <button
            type="button"
            className={`seg-btn`}
            data-active={showExternal}
            onClick={() => setShowExternal((v) => !v)}
          >
            External Sites
          </button>
          <button
            type="button"
            className="seg-btn"
            data-active={labelMode !== 'off'}
            onClick={() => setLabelMode((m) => (m === 'all' ? 'threats' : m === 'threats' ? 'off' : 'all'))}
          >
            Labels: {labelMode === 'all' ? 'All' : labelMode === 'threats' ? 'Threats' : 'Off'}
          </button>
          <button
            type="button"
            className="seg-btn"
            data-active={liveTraffic}
            onClick={() => setLiveTraffic((v) => !v)}
          >
            Live Traffic
          </button>
          <button
            type="button"
            className="seg-btn"
            data-active={autoSpin}
            onClick={() => setAutoSpin((v) => !v)}
          >
            Auto-Spin
          </button>
          <button
            type="button"
            className="seg-btn"
            onClick={() => {
              camRef.current = { yaw: 0.48, pitch: 0.52, zoom: 1.0, panX: 0, panY: 0 };
            }}
          >
            Center
          </button>
          <span className="pill pill-amber">GeoIP: Local DB</span>
        </div>

        <span className="mono muted" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
          {graph?.summary.lan_count ?? 0} hosts · {graph?.summary.ext_count ?? 0} ext ·{' '}
          {formatBps(graph?.summary.total_bps ?? 0)}
        </span>
      </div>

      {/* Main Split: 3D Stage + ATLAS Overview Right Rail */}
      <div className="console-split console-split-atlas">
        <div className="atlas-stage-3d">
          <canvas
            ref={canvasRef}
            className="atlas-canvas"
            onContextMenu={(e) => e.preventDefault()}
            onPointerDown={onPointerDown}
            onPointerMove={onPointerMove}
            onPointerUp={onPointerUp}
            onPointerLeave={() => {
              dragRef.current.mode = 'none';
            }}
            onWheel={(e) => {
              e.preventDefault();
              camRef.current.zoom = Math.max(0.55, Math.min(2.3, camRef.current.zoom * (e.deltaY > 0 ? 0.92 : 1.08)));
            }}
          />

          <div className="atlas-legend-bar">
            <span>
              <span className="dot dot-amber" style={{ marginRight: 5 }} />
              TCP
            </span>
            <span>
              <span className="dot" style={{ background: '#FFE066', marginRight: 5 }} />
              UDP / Watch
            </span>
            <span>
              <span className="dot dot-steel" style={{ marginRight: 5 }} />
              Web / DNS
            </span>
            <span>
              <span className="dot" style={{ background: '#ECE8E2', marginRight: 5 }} />
              ARP
            </span>
            <span>
              <span className="dot dot-ember" style={{ marginRight: 5 }} />
              Threat
            </span>
          </div>

          <div className="atlas-hint-bar">
            Left-Drag: Orbit · Right-Drag: Pan · Scroll: Zoom · Click: Inspect
          </div>

          {selected && (
            <div className="atlas-floating-card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span className="mono" style={{ fontWeight: 600 }}>
                  {selected.ip}
                </span>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  style={{ padding: '0 4px' }}
                  onClick={() => setSelected(null)}
                >
                  <X size={13} strokeWidth={1.6} />
                </button>
              </div>
              {selected.label && <div className="secondary">{selected.label}</div>}
              <div className="kv-row">
                <span className="kv-label">Vendor / Org</span>
                <span className="kv-val truncate" style={{ maxWidth: 145 }}>
                  {geoInfo?.org || selected.org || selected.vendor || '—'}
                </span>
              </div>
              {(geoInfo?.country || selected.country) && (
                <div className="kv-row">
                  <span className="kv-label">Country</span>
                  <span className="kv-val">{geoInfo?.country || selected.country}</span>
                </div>
              )}
              <div className="kv-row">
                <span className="kv-label">Throughput</span>
                <span className="kv-val mono">{formatBps(selected.bps_in + selected.bps_out)}</span>
              </div>
              <div className="kv-row">
                <span className="kv-label">Risk / Attack</span>
                <span className="kv-val mono">
                  {selected.risk_score} / {selected.attack_score}
                </span>
              </div>
              <div style={{ display: 'flex', gap: 6, marginTop: 4 }}>
                <button
                  type="button"
                  className="btn btn-sm btn-amber"
                  style={{ flex: 1 }}
                  onClick={() => onNavigate('siphon', `ip == ${selected.ip}`)}
                >
                  Packets
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  style={{ flex: 1 }}
                  onClick={() => onNavigate('dossier', selected.ip)}
                >
                  Dossier
                </button>
              </div>
            </div>
          )}
        </div>

        {/* Right Panel: ATLAS · Overview */}
        <aside className="console-rail" style={{ top: 'calc(var(--hud-h) + 52px)' }}>
          <div className="panel-head-plain">
            <span className="panel-title">ATLAS · Overview</span>
            <span className="mono" style={{ fontSize: 11.5, color: 'var(--amber)' }}>
              Monitoring
            </span>
          </div>

          <div className="grid-2" style={{ gap: 8 }}>
            <div className="kpi-card" style={{ padding: '9px 11px' }}>
              <span className="kpi-label">Devices</span>
              <span className="kpi-value" style={{ fontSize: 20 }}>
                {graph?.summary.lan_count ?? 0}
              </span>
              <span className="kpi-sub mono">{status?.network_range || 'LAN'}</span>
            </div>
            <div className="kpi-card" style={{ padding: '9px 11px' }}>
              <span className="kpi-label">Threats</span>
              <span className="kpi-value" style={{ fontSize: 20, color: 'var(--ember-bright)' }}>
                {graph?.summary.threat_nodes ?? 0}
              </span>
              <span className="kpi-sub">alerts / CVEs</span>
            </div>
            <div className="kpi-card" style={{ padding: '9px 11px' }}>
              <span className="kpi-label">Blocked</span>
              <span className="kpi-value" style={{ fontSize: 20, color: 'var(--ember-bright)' }}>
                {graph?.summary.blocked_nodes ?? 0}
              </span>
              <span className="kpi-sub">Isolated / rules</span>
            </div>
            <div className="kpi-card" style={{ padding: '9px 11px' }}>
              <span className="kpi-label">Live Traffic</span>
              <span className="kpi-value" style={{ fontSize: 17, color: 'var(--amber)' }}>
                {formatBps(graph?.summary.total_bps ?? 0)}
              </span>
              <span className="kpi-sub">All watched</span>
            </div>
          </div>

          <div className="panel" style={{ padding: 10, gap: 5 }}>
            <div className="panel-head-plain">
              <span className="field-label">Network Details</span>
              <span className="mono muted" style={{ fontSize: 11 }}>
                {status?.local_iface || 'eth0'}
              </span>
            </div>
            <div className="kv-row">
              <span className="kv-label">Router</span>
              <span className="kv-val mono" style={{ color: 'var(--amber)' }}>
                {status?.gateway_ip || '—'}
              </span>
            </div>
            <div className="kv-row">
              <span className="kv-label">This PC</span>
              <span className="kv-val mono" style={{ color: 'var(--amber)' }}>
                {status?.lan_ip || '—'}
              </span>
            </div>
            <div className="kv-row">
              <span className="kv-label">Watching</span>
              <span className="kv-val muted" style={{ fontSize: 11.5 }}>
                {graph?.summary.lan_count ?? 0} devices · {graph?.edges.length ?? 0} links
              </span>
            </div>
          </div>

          {(graph?.attack_paths.length ?? 0) > 0 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <div className="panel-head-plain">
                <span className="field-label">Attack Paths</span>
                <span className="mono" style={{ fontSize: 11, color: 'var(--ember-bright)' }}>
                  {graph!.attack_paths.length} active
                </span>
              </div>
              {graph!.attack_paths.slice(0, 4).map((ap, i) => (
                <div
                  key={i}
                  className="callout callout-danger"
                  style={{ flexDirection: 'column', gap: 2, padding: '7px 10px' }}
                >
                  <span className="mono" style={{ fontSize: 11.5, color: 'var(--ink-primary)' }}>
                    {ap.hops.join(' -> ')}
                  </span>
                  <span className="truncate" style={{ fontSize: 11, maxWidth: '100%' }}>
                    {ap.summary}
                  </span>
                </div>
              ))}
            </div>
          )}

          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            <div className="panel-head-plain">
              <span className="field-label">Map Devices</span>
              <span className="mono muted" style={{ fontSize: 11 }}>
                {mapNodes.length}/{graph?.nodes.length ?? 0} · click to focus
              </span>
            </div>
            <input
              className="input"
              placeholder="Search IP, name, or site..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            <div style={{ display: 'flex', flexDirection: 'column', gap: 4, maxHeight: 220, overflowY: 'auto' }}>
              {mapNodes.map((n) => (
                <button
                  key={n.id}
                  type="button"
                  className="rail-row"
                  data-selected={selected?.id === n.id}
                  style={{ width: '100%', textAlign: 'left', padding: '6px 9px' }}
                  onClick={() => selectNode(n)}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0 }}>
                    <span
                      className={`dot ${
                        n.is_local ? '' : n.risk_score >= 60 || n.attack_score > 0 ? 'dot-ember' : 'dot-amber'
                      }`}
                      style={n.is_local ? { background: '#ECE8E2' } : undefined}
                    />
                    <span className="mono truncate" style={{ fontSize: 12 }}>
                      {n.ip} {n.label && n.label !== n.ip ? `· ${n.label}` : ''}
                    </span>
                  </div>
                  <span
                    className="mono"
                    style={{
                      fontSize: 11.5,
                      color: n.risk_score >= 60 ? 'var(--ember-bright)' : 'var(--ink-muted)',
                      flexShrink: 0,
                    }}
                  >
                    {n.is_local ? 'This PC' : n.risk_score > 0 ? `Risk ${n.risk_score}` : formatBps(n.bps_in + n.bps_out)}
                  </span>
                </button>
              ))}
            </div>
          </div>
        </aside>
      </div>
    </div>
  );
}
