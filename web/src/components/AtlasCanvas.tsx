import React, { useEffect, useRef, useState } from 'react';
import { Globe, Layers, Maximize2, X } from 'lucide-react';
import { api } from '../lib/api';
import { formatBps } from '../lib/format';
import type { AtlasGraphResponse, AtlasNode } from '../lib/types';

interface AtlasCanvasProps {
  graph: AtlasGraphResponse | null;
  layout: number;
  showExternal: boolean;
  onChangeLayout: (mode: number) => void;
  onToggleExternal: () => void;
  onJumpToIp?: (ip: string) => void;
}

export function AtlasCanvas({
  graph,
  layout,
  showExternal,
  onChangeLayout,
  onToggleExternal,
  onJumpToIp,
}: AtlasCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [selected, setSelected] = useState<AtlasNode | null>(null);
  const [geoInfo, setGeoInfo] = useState<{ country: string; org: string; asn: string } | null>(null);
  const [view, setView] = useState({ panX: 0, panY: 0, scale: 1 });
  const dragRef = useRef<{ active: boolean; sx: number; sy: number; px: number; py: number; moved: boolean }>({
    active: false,
    sx: 0,
    sy: 0,
    px: 0,
    py: 0,
    moved: false,
  });
  const nodePositionsRef = useRef<Array<{ node: AtlasNode; sx: number; sy: number; r: number }>>([]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const rect = canvas.getBoundingClientRect();
    const w = Math.max(300, Math.floor(rect.width));
    const h = Math.max(240, Math.floor(rect.height));
    if (canvas.width !== w * dpr || canvas.height !== h * dpr) {
      canvas.width = w * dpr;
      canvas.height = h * dpr;
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    // Matte obsidian backdrop with subtle instrument dot grid
    ctx.fillStyle = '#0B0B0E';
    ctx.fillRect(0, 0, w, h);

    ctx.fillStyle = 'rgba(236, 232, 226, 0.055)';
    const gridStep = 28;
    for (let gx = (view.panX % gridStep + gridStep) % gridStep; gx < w; gx += gridStep) {
      for (let gy = (view.panY % gridStep + gridStep) % gridStep; gy < h; gy += gridStep) {
        ctx.fillRect(gx, gy, 1.2, 1.2);
      }
    }

    const nodes = graph?.nodes || [];
    const edges = graph?.edges || [];
    if (nodes.length === 0) {
      ctx.fillStyle = '#8A847E';
      ctx.font = '13px Inter, system-ui, sans-serif';
      ctx.textAlign = 'center';
      ctx.fillText('Waiting for live network topology nodes...', w / 2, h / 2);
      nodePositionsRef.current = [];
      return;
    }

    // Compute clean bounded layout from C engine coords (x, z) or deterministic fallback orbit
    let minX = Infinity,
      maxX = -Infinity,
      minZ = Infinity,
      maxZ = -Infinity;
    for (const n of nodes) {
      if (Number.isFinite(n.x)) {
        minX = Math.min(minX, n.x);
        maxX = Math.max(maxX, n.x);
      }
      if (Number.isFinite(n.z)) {
        minZ = Math.min(minZ, n.z);
        maxZ = Math.max(maxZ, n.z);
      }
    }
    const spanX = Math.max(1, maxX - minX);
    const spanZ = Math.max(1, maxZ - minZ);
    const useEngineCoords = maxX - minX > 0.25 || maxZ - minZ > 0.25;

    const padX = 76;
    const padY = 68;
    const cx = w / 2 + view.panX;
    const cy = h / 2 + view.panY;

    const projected = new Map<number, { sx: number; sy: number; r: number; node: AtlasNode }>();
    const hitList: Array<{ node: AtlasNode; sx: number; sy: number; r: number }> = [];

    nodes.forEach((n, idx) => {
      let nx: number;
      let ny: number;
      if (useEngineCoords) {
        const u = (n.x - minX) / spanX - 0.5;
        const v = (n.z - minZ) / spanZ - 0.5;
        nx = cx + u * (w - padX * 2) * view.scale;
        ny = cy + v * (h - padY * 2) * view.scale;
      } else {
        if (n.is_gateway) {
          nx = cx;
          ny = cy;
        } else {
          const angle = (idx / Math.max(1, nodes.length)) * Math.PI * 2;
          const ring = n.kind === 2 ? Math.min(w, h) * 0.37 : Math.min(w, h) * 0.23;
          nx = cx + Math.cos(angle) * ring * view.scale;
          ny = cy + Math.sin(angle) * ring * view.scale;
        }
      }
      const r = n.is_gateway ? 11 : n.is_local ? 9.5 : n.attack_score > 0 || n.risk_score >= 60 ? 9 : 7;
      projected.set(n.id, { sx: nx, sy: ny, r, node: n });
      hitList.push({ node: n, sx: nx, sy: ny, r: r + 5 });
    });
    nodePositionsRef.current = hitList;

    // Draw edges first
    for (const e of edges) {
      const a = projected.get(e.src);
      const b = projected.get(e.dst);
      if (!a || !b) continue;
      ctx.beginPath();
      ctx.moveTo(a.sx, a.sy);
      ctx.lineTo(b.sx, b.sy);
      if (e.is_threat) {
        ctx.strokeStyle = 'rgba(240, 52, 58, 0.72)';
        ctx.lineWidth = 1.8;
      } else if (e.is_blocked) {
        ctx.strokeStyle = 'rgba(250, 176, 36, 0.5)';
        ctx.setLineDash([4, 4]);
        ctx.lineWidth = 1.2;
      } else {
        const alpha = Math.min(0.45, 0.14 + Math.log10(Math.max(10, e.bps)) * 0.05);
        ctx.strokeStyle = `rgba(236, 232, 226, ${alpha.toFixed(2)})`;
        ctx.lineWidth = 1;
      }
      ctx.stroke();
      ctx.setLineDash([]);
    }

    // Draw nodes first, then collision-free labels on top
    const labelBoxes: Array<{ x1: number; y1: number; x2: number; y2: number }> = [];
    for (const item of projected.values()) {
      const { sx, sy, r, node } = item;
      const isThreat = node.attack_score > 0 || node.victim_score > 0 || node.risk_score >= 65;
      const isSelected = selected?.id === node.id;

      let fill = '#ECE8E2';
      if (node.is_blocked) fill = '#FAB024';
      else if (isThreat) fill = '#F0343A';
      else if (node.is_gateway || node.is_local) fill = '#26D67E';
      else if (node.kind === 2) fill = '#7BA6D4';

      if (isSelected) {
        ctx.beginPath();
        ctx.arc(sx, sy, r + 5, 0, Math.PI * 2);
        ctx.strokeStyle = '#ECE8E2';
        ctx.lineWidth = 1.5;
        ctx.stroke();
      }

      ctx.beginPath();
      ctx.arc(sx, sy, r, 0, Math.PI * 2);
      ctx.fillStyle = fill;
      ctx.fill();
      ctx.lineWidth = 2;
      ctx.strokeStyle = '#0B0B0E';
      ctx.stroke();
    }

    ctx.font = '11px JetBrains Mono, ui-monospace, monospace';
    ctx.textAlign = 'center';
    for (const item of projected.values()) {
      const { sx, sy, r, node } = item;
      const isSelected = selected?.id === node.id;
      const raw = node.label || node.ip;
      const text = raw.length > 18 ? `${raw.slice(0, 17)}…` : raw;
      const tw = ctx.measureText(text).width + 8;
      const th = 14;
      let ly = sy + r + 14;
      let collides = true;
      for (let attempt = 0; attempt < 4 && collides; attempt++) {
        collides = labelBoxes.some(
          (b) => !(sx + tw / 2 < b.x1 || sx - tw / 2 > b.x2 || ly - 10 > b.y2 || ly + 4 < b.y1),
        );
        if (collides) ly += attempt === 0 ? -(r * 2 + 22) : 15;
      }
      if (collides && !isSelected && !node.is_gateway && !node.is_local && node.attack_score === 0) {
        continue; // hide noisy overlapping secondary label; click node to inspect
      }
      labelBoxes.push({ x1: sx - tw / 2, y1: ly - 10, x2: sx + tw / 2, y2: ly + 4 });
      ctx.fillStyle = 'rgba(11, 11, 14, 0.88)';
      ctx.fillRect(sx - tw / 2, ly - 10, tw, th);
      ctx.fillStyle = isSelected ? '#ECE8E2' : 'rgba(236, 232, 226, 0.78)';
      ctx.fillText(text, sx, ly);
    }
  }, [graph, view, selected]);

  function onPointerDown(e: React.PointerEvent<HTMLCanvasElement>) {
    dragRef.current = {
      active: true,
      sx: e.clientX,
      sy: e.clientY,
      px: view.panX,
      py: view.panY,
      moved: false,
    };
  }

  function onPointerMove(e: React.PointerEvent<HTMLCanvasElement>) {
    if (!dragRef.current.active) return;
    const dx = e.clientX - dragRef.current.sx;
    const dy = e.clientY - dragRef.current.sy;
    if (Math.abs(dx) > 3 || Math.abs(dy) > 3) dragRef.current.moved = true;
    setView((v) => ({ ...v, panX: dragRef.current.px + dx, panY: dragRef.current.py + dy }));
  }

  function onPointerUp(e: React.PointerEvent<HTMLCanvasElement>) {
    const moved = dragRef.current.moved;
    dragRef.current.active = false;
    if (moved) return;

    const canvas = canvasRef.current;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const my = e.clientY - rect.top;
    const hit = nodePositionsRef.current.find((it) => Math.hypot(it.sx - mx, it.sy - my) <= it.r + 3);
    setSelected(hit ? hit.node : null);
    setGeoInfo(null);
    if (hit && hit.node.ip) {
      api
        .post<{ country: string; org: string; asn: string }>(`/api/atlas/geoip/${encodeURIComponent(hit.node.ip)}`)
        .then((res) => setGeoInfo(res))
        .catch(() => {});
    }
  }

  function onWheel(e: React.WheelEvent<HTMLCanvasElement>) {
    e.preventDefault();
    const delta = e.deltaY > 0 ? 0.9 : 1.1;
    setView((v) => ({ ...v, scale: Math.max(0.55, Math.min(2.6, v.scale * delta)) }));
  }

  return (
    <div className="atlas-stage">
      <canvas
        ref={canvasRef}
        className="atlas-canvas"
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerLeave={() => {
          dragRef.current.active = false;
        }}
        onWheel={onWheel}
      />

      <div className="atlas-toolbar">
        <div className="tabs-list" style={{ backgroundColor: 'rgba(14,14,17,0.9)' }}>
          {[
            { id: 0, label: 'Orbit' },
            { id: 1, label: 'Layers' },
            { id: 2, label: 'Force' },
          ].map((m) => (
            <button
              key={m.id}
              type="button"
              className="tabs-trigger"
              data-state={layout === m.id ? 'active' : 'inactive'}
              onClick={() => onChangeLayout(m.id)}
            >
              <Layers size={13} strokeWidth={1.5} />
              {m.label}
            </button>
          ))}
        </div>
        <button
          type="button"
          className="btn btn-sm"
          style={{ backgroundColor: 'rgba(14,14,17,0.9)' }}
          onClick={onToggleExternal}
        >
          <Globe size={13} strokeWidth={1.5} />
          {showExternal ? 'External on' : 'LAN only'}
        </button>
        <button
          type="button"
          className="btn btn-sm"
          style={{ backgroundColor: 'rgba(14,14,17,0.9)' }}
          onClick={() => setView({ panX: 0, panY: 0, scale: 1 })}
          title="Reset pan and zoom"
        >
          <Maximize2 size={13} strokeWidth={1.5} />
          Reset
        </button>
      </div>

      <div className="atlas-legend">
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
          <span className="dot dot-signal" /> Gateway / Host
        </span>
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
          <span className="dot" style={{ backgroundColor: '#ECE8E2' }} /> LAN device
        </span>
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
          <span className="dot dot-steel" /> External
        </span>
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
          <span className="dot dot-ember" /> Threat
        </span>
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
          <span className="dot dot-amber" /> Blocked
        </span>
      </div>

      {selected && (
        <div className="atlas-inspector">
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <span className="mono" style={{ fontWeight: 500, fontSize: 12.5 }}>
              {selected.ip}
            </span>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              style={{ padding: '0 4px' }}
              onClick={() => setSelected(null)}
              aria-label="Close inspector"
            >
              <X size={14} strokeWidth={1.5} />
            </button>
          </div>
          {selected.label && selected.label !== selected.ip && (
            <div className="secondary">{selected.label}</div>
          )}
          <div className="kv-row">
            <span className="kv-label">Vendor / Org</span>
            <span className="kv-val truncate" style={{ maxWidth: 140 }}>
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
          {onJumpToIp && (
            <button
              type="button"
              className="btn btn-sm"
              style={{ marginTop: 4 }}
              onClick={() => onJumpToIp(selected.ip)}
            >
              Inspect in Siphon
            </button>
          )}
        </div>
      )}
    </div>
  );
}
