import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import * as THREE from 'three';
import {
  ArrowLeft,
  Ban,
  Crosshair,
  Database,
  Eye,
  FileBarChart2,
  Globe,
  Radio,
  ShieldAlert,
  Waves,
} from 'lucide-react';
import { api } from '../lib/api';
import { formatBps, formatBytes, formatNum } from '../lib/format';
import type { NavKey } from '../App';
import type { AtlasEdge, AtlasGraphResponse, AtlasNode, SystemStatus } from '../lib/types';
import { useToast } from '../components/ToastContext';

interface AtlasPageProps {
  status: SystemStatus | null;
  isAdmin: boolean;
  onNavigate: (page: NavKey, param?: string) => void;
}

type FilterCat = 'all' | 'threat' | 'mitm' | 'blocked' | 'ext';

interface NodeRuntime {
  node: AtlasNode;
  group: THREE.Group;
  hitMesh: THREE.Mesh;
  ringMesh: THREE.Mesh;
  selectRing: THREE.Mesh;
  pos: THREE.Vector3;
  labelHeight: number;
  spinPart?: THREE.Object3D;
}

interface EdgeRuntime {
  edge: AtlasEdge;
  curve: THREE.QuadraticBezierCurve3;
  pulseMesh: THREE.Mesh;
  speed: number;
  phase: number;
}

function isWanNode(n: AtlasNode): boolean {
  return n.kind === 0 || n.label.toUpperCase().includes('INTERNET') || n.label.toUpperCase().includes('WAN');
}

function isExtNode(n: AtlasNode): boolean {
  return n.kind === 7;
}

function isThreatNode(n: AtlasNode): boolean {
  return (n.attack_score ?? 0) > 0 || (n.victim_score ?? 0) > 0 || (n.alert_count ?? 0) > 0 || n.risk_score >= 60;
}

function kindLabel(n: AtlasNode): string {
  if (isWanNode(n)) return 'WAN Gateway';
  if (n.is_gateway || n.kind === 1) return 'Router / Gateway';
  if (n.is_local || n.kind === 2) return 'Ashwire Sensor (This PC)';
  if (n.kind === 4) return 'Server';
  if (n.kind === 5) return 'Mobile Device';
  if (n.kind === 6) return 'IoT / Embedded';
  if (n.kind === 7) return 'External Host';
  if (n.device_type && n.device_type.toLowerCase() !== 'bilinmeyen') return n.device_type;
  return 'Workstation';
}

function protoHexColor(proto: string, isThreat: boolean, isBlocked: boolean): number {
  if (isThreat) return 0xf0343a;
  if (isBlocked) return 0xfab024;
  const p = (proto || '').toUpperCase();
  if (p === 'UDP') return 0xffe066;
  if (p === 'DNS' || p === 'HTTP' || p === 'HTTPS' || p === 'TLS' || p === 'QUIC') return 0x7ba6d4;
  if (p === 'ARP') return 0xece8e2;
  return 0xfab024;
}

function buildNodeMesh(n: AtlasNode): {
  group: THREE.Group;
  hitMesh: THREE.Mesh;
  ringMesh: THREE.Mesh;
  selectRing: THREE.Mesh;
  labelHeight: number;
  spinPart?: THREE.Object3D;
} {
  const group = new THREE.Group();
  const wan = isWanNode(n);
  const ext = isExtNode(n);
  const threat = isThreatNode(n);

  const accentHex = n.is_local
    ? 0xece8e2
    : threat || n.is_blocked
      ? 0xf0343a
      : ext
        ? 0x7ba6d4
        : 0xfab024;

  const chassisMat = new THREE.MeshStandardMaterial({
    color: 0x22222b,
    metalness: 0.72,
    roughness: 0.32,
  });
  const darkBayMat = new THREE.MeshStandardMaterial({
    color: 0x101016,
    metalness: 0.45,
    roughness: 0.55,
  });
  const metalTrimMat = new THREE.MeshStandardMaterial({
    color: 0x626270,
    metalness: 0.85,
    roughness: 0.25,
  });
  const glowMat = new THREE.MeshStandardMaterial({
    color: accentHex,
    emissive: accentHex,
    emissiveIntensity: 0.9,
    roughness: 0.2,
    metalness: 0.2,
  });

  let labelHeight = 2.0;
  let spinPart: THREE.Object3D | undefined;

  if (wan) {
    // Geodesic WAN Globe + tilted orbital rings
    const globeGroup = new THREE.Group();
    const core = new THREE.Mesh(
      new THREE.IcosahedronGeometry(1.42, 2),
      new THREE.MeshStandardMaterial({
        color: 0x1a1510,
        emissive: 0x5c3a08,
        emissiveIntensity: 0.4,
        roughness: 0.4,
        metalness: 0.5,
        transparent: true,
        opacity: 0.78,
      }),
    );
    const wire = new THREE.Mesh(
      new THREE.IcosahedronGeometry(1.56, 2),
      new THREE.MeshBasicMaterial({
        color: 0xfab024,
        wireframe: true,
        transparent: true,
        opacity: 0.52,
      }),
    );
    const orb1 = new THREE.Mesh(
      new THREE.TorusGeometry(2.15, 0.032, 10, 56),
      new THREE.MeshBasicMaterial({ color: 0xfab024, transparent: true, opacity: 0.46 }),
    );
    orb1.rotation.x = Math.PI * 0.38;
    const orb2 = new THREE.Mesh(
      new THREE.TorusGeometry(2.45, 0.022, 10, 56),
      new THREE.MeshBasicMaterial({ color: 0xf0343a, transparent: true, opacity: 0.34 }),
    );
    orb2.rotation.x = Math.PI * 0.62;
    orb2.rotation.y = Math.PI * 0.24;
    globeGroup.add(core, wire, orb1, orb2);
    group.add(globeGroup);
    spinPart = globeGroup;
    labelHeight = 2.55;
  } else if (n.is_gateway || n.kind === 1) {
    // Multi-part Router Chassis + 4 angled antennas + LED strip
    const body = new THREE.Mesh(new THREE.BoxGeometry(2.2, 0.5, 1.38), chassisMat);
    body.position.y = 0.45;
    const bezel = new THREE.Mesh(new THREE.BoxGeometry(1.9, 0.14, 0.08), darkBayMat);
    bezel.position.set(0, 0.46, 0.68);
    group.add(body, bezel);
    for (const lx of [-0.62, -0.22, 0.18, 0.58]) {
      const led = new THREE.Mesh(new THREE.BoxGeometry(0.16, 0.08, 0.09), glowMat);
      led.position.set(lx, 0.46, 0.69);
      group.add(led);
    }
    const antGeo = new THREE.CylinderGeometry(0.036, 0.052, 1.32, 8);
    for (const [ax, az, rz] of [
      [-0.82, -0.5, 0.18],
      [-0.28, -0.5, 0.06],
      [0.28, -0.5, -0.06],
      [0.82, -0.5, -0.18],
    ]) {
      const ant = new THREE.Mesh(antGeo, metalTrimMat);
      ant.position.set(ax, 1.24, az);
      ant.rotation.z = rz;
      group.add(ant);
    }
    labelHeight = 2.35;
  } else if (n.is_local || n.kind === 2) {
    // Ashwire Command Station (This PC)
    const tower = new THREE.Mesh(new THREE.BoxGeometry(1.15, 1.42, 1.15), chassisMat);
    tower.position.y = 0.85;
    const crown = new THREE.Mesh(
      new THREE.BoxGeometry(1.22, 0.09, 1.22),
      new THREE.MeshStandardMaterial({
        color: 0xf0343a,
        emissive: 0xf0343a,
        emissiveIntensity: 0.75,
        roughness: 0.25,
      }),
    );
    crown.position.y = 1.6;
    const front = new THREE.Mesh(new THREE.BoxGeometry(0.84, 0.9, 0.08), darkBayMat);
    front.position.set(0, 0.9, 0.56);
    const bar = new THREE.Mesh(new THREE.BoxGeometry(0.7, 0.08, 0.09), glowMat);
    bar.position.set(0, 1.22, 0.58);
    group.add(tower, crown, front, bar);
    labelHeight = 2.25;
  } else if (n.kind === 4) {
    // 3-Blade Server Rack
    const rack = new THREE.Mesh(new THREE.BoxGeometry(1.38, 2.05, 1.25), chassisMat);
    rack.position.y = 1.12;
    group.add(rack);
    for (let i = 0; i < 3; i++) {
      const bay = new THREE.Mesh(new THREE.BoxGeometry(1.14, 0.42, 0.08), darkBayMat);
      bay.position.set(0, 0.58 + i * 0.55, 0.61);
      const led = new THREE.Mesh(new THREE.BoxGeometry(0.24, 0.08, 0.09), glowMat);
      led.position.set(0.36, 0.58 + i * 0.55, 0.63);
      group.add(bay, led);
    }
    labelHeight = 2.65;
  } else if (n.kind === 5) {
    // Mobile / Handheld
    const phone = new THREE.Mesh(new THREE.BoxGeometry(0.68, 1.28, 0.16), chassisMat);
    phone.position.y = 0.84;
    const scr = new THREE.Mesh(new THREE.BoxGeometry(0.56, 1.04, 0.18), darkBayMat);
    scr.position.y = 0.84;
    const dot = new THREE.Mesh(new THREE.BoxGeometry(0.18, 0.06, 0.19), glowMat);
    dot.position.set(0, 1.24, 0);
    group.add(phone, scr, dot);
    labelHeight = 1.95;
  } else if (n.kind === 6) {
    // IoT Hex Hub
    const hex = new THREE.Mesh(new THREE.CylinderGeometry(0.74, 0.84, 0.68, 6), chassisMat);
    hex.position.y = 0.52;
    const dome = new THREE.Mesh(new THREE.SphereGeometry(0.36, 14, 10), glowMat);
    dome.position.y = 0.9;
    group.add(hex, dome);
    labelHeight = 1.75;
  } else if (ext) {
    // External Satellite Octahedron + orbital ring
    const satGroup = new THREE.Group();
    const oct = new THREE.Mesh(
      new THREE.OctahedronGeometry(0.68, 0),
      new THREE.MeshStandardMaterial({
        color: threat ? 0x3b1216 : 0x192538,
        emissive: accentHex,
        emissiveIntensity: 0.48,
        metalness: 0.6,
        roughness: 0.3,
      }),
    );
    const orbit = new THREE.Mesh(
      new THREE.TorusGeometry(1.06, 0.025, 8, 36),
      new THREE.MeshBasicMaterial({ color: accentHex, transparent: true, opacity: 0.6 }),
    );
    orbit.rotation.x = Math.PI * 0.42;
    satGroup.add(oct, orbit);
    group.add(satGroup);
    spinPart = satGroup;
    labelHeight = 1.48;
  } else {
    // Workstation Monitor + Base
    const monitor = new THREE.Mesh(new THREE.BoxGeometry(1.42, 0.94, 0.14), chassisMat);
    monitor.position.y = 1.02;
    const screen = new THREE.Mesh(new THREE.BoxGeometry(1.26, 0.78, 0.15), darkBayMat);
    screen.position.y = 1.02;
    const statusBar = new THREE.Mesh(new THREE.BoxGeometry(1.12, 0.06, 0.16), glowMat);
    statusBar.position.y = 1.32;
    const neck = new THREE.Mesh(new THREE.BoxGeometry(0.22, 0.4, 0.18), metalTrimMat);
    neck.position.y = 0.4;
    const foot = new THREE.Mesh(new THREE.BoxGeometry(0.84, 0.08, 0.54), metalTrimMat);
    foot.position.y = 0.18;
    group.add(monitor, screen, statusBar, neck, foot);
    labelHeight = 2.02;
  }

  // Base Halo Ring (not for WAN/Ext satellites)
  const ringRadius = n.is_gateway ? 1.85 : ext ? 0.95 : 1.32;
  const ringMesh = new THREE.Mesh(
    new THREE.TorusGeometry(ringRadius, wan || ext ? 0.02 : 0.068, 12, 48),
    new THREE.MeshBasicMaterial({
      color: accentHex,
      transparent: true,
      opacity: wan || ext ? 0.0 : n.is_gateway || threat || n.is_local ? 0.92 : 0.68,
    }),
  );
  ringMesh.rotation.x = Math.PI / 2;
  ringMesh.position.y = 0.08;
  group.add(ringMesh);

  // Outer Selection Pulse Ring
  const selectRing = new THREE.Mesh(
    new THREE.TorusGeometry(ringRadius + 0.42, 0.055, 10, 48),
    new THREE.MeshBasicMaterial({
      color: 0xffffff,
      transparent: true,
      opacity: 0.0,
    }),
  );
  selectRing.rotation.x = Math.PI / 2;
  selectRing.position.y = wan || ext ? 0 : 0.1;
  group.add(selectRing);

  // Invisible hit-testing sphere for snappy raycasting
  const hitRadius = wan ? 2.2 : n.is_gateway ? 1.9 : ext ? 1.15 : 1.5;
  const hitMesh = new THREE.Mesh(
    new THREE.SphereGeometry(hitRadius, 12, 10),
    new THREE.MeshBasicMaterial({ visible: false }),
  );
  hitMesh.position.y = wan || ext ? 0 : 0.95;
  hitMesh.userData = { nodeId: n.id };
  group.add(hitMesh);

  return { group, hitMesh, ringMesh, selectRing, labelHeight, spinPart };
}

export function AtlasPage({ status, isAdmin, onNavigate }: AtlasPageProps) {
  const { push } = useToast();
  const stageRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const labelsLayerRef = useRef<HTMLDivElement | null>(null);

  const [graph, setGraph] = useState<AtlasGraphResponse | null>(null);
  const [viewMode, setViewMode] = useState<'3d' | 'top'>('3d');
  const [layout, setLayout] = useState(0); // 0=Orbit, 1=Layers, 2=Physics
  const [showExternal, setShowExternal] = useState(true);
  const [labelMode, setLabelMode] = useState<'all' | 'threats' | 'off'>('all');
  const [liveTraffic, setLiveTraffic] = useState(true);
  const [autoSpin, setAutoSpin] = useState(false);

  const [search, setSearch] = useState('');
  const [filterCat, setFilterCat] = useState<FilterCat>('all');
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [hovered, setHovered] = useState<AtlasNode | null>(null);
  const [geoInfo, setGeoInfo] = useState<{ country: string; org: string; asn: string } | null>(null);
  const [busyAction, setBusyAction] = useState(false);

  // Camera state (smoothly damped toward goal)
  const camStateRef = useRef({
    yaw: 0.56,
    pitch: 0.58,
    dist: 29,
    target: new THREE.Vector3(0, 1.2, 0),
    goalYaw: 0.56,
    goalPitch: 0.58,
    goalDist: 29,
    goalTarget: new THREE.Vector3(0, 1.2, 0),
  });

  const dragRef = useRef({
    mode: 'none' as 'none' | 'orbit' | 'pan',
    sx: 0,
    sy: 0,
    syaw: 0,
    spitch: 0,
    starget: new THREE.Vector3(),
    moved: false,
  });

  const sceneRefs = useRef<{
    scene: THREE.Scene;
    camera: THREE.PerspectiveCamera;
    renderer: THREE.WebGLRenderer;
    worldGroup: THREE.Group;
    nodeMap: Map<number, NodeRuntime>;
    edgeList: EdgeRuntime[];
    hitMeshes: THREE.Object3D[];
    raycaster: THREE.Raycaster;
    labelEls: Map<number, HTMLDivElement>;
  } | null>(null);

  // Keep reactive options synced to the 60fps loop without rebuilding WebGL context
  const optsRef = useRef({
    liveTraffic: true,
    autoSpin: false,
    labelMode: 'all' as 'all' | 'threats' | 'off',
    selectedId: null as number | null,
    hoveredId: null as number | null,
  });

  useEffect(() => {
    optsRef.current.liveTraffic = liveTraffic;
    optsRef.current.autoSpin = autoSpin;
    optsRef.current.labelMode = labelMode;
    optsRef.current.selectedId = selectedId;
  }, [liveTraffic, autoSpin, labelMode, selectedId]);

  useEffect(() => {
    optsRef.current.hoveredId = hovered?.id ?? null;
  }, [hovered]);

  const loadGraph = useCallback(() => {
    api
      .get<AtlasGraphResponse>(`/api/atlas/graph?external=${showExternal ? 1 : 0}&layout=${layout}`)
      .then(setGraph)
      .catch(() => {});
  }, [showExternal, layout]);

  useEffect(() => {
    loadGraph();
    const t = window.setInterval(loadGraph, 3500);
    return () => window.clearInterval(t);
  }, [loadGraph]);

  const selected = useMemo(
    () => (selectedId !== null ? graph?.nodes.find((n) => n.id === selectedId) ?? null : null),
    [graph, selectedId],
  );

  const flyToNode = useCallback((node: AtlasNode | null) => {
    setSelectedId(node ? node.id : null);
    setGeoInfo(null);
    if (!node) return;

    const rt = sceneRefs.current?.nodeMap.get(node.id);
    if (rt) {
      camStateRef.current.goalTarget.copy(rt.pos);
      camStateRef.current.goalDist = isWanNode(node) ? 18 : 14;
      if (!isWanNode(node) && !isExtNode(node)) {
        // Angle camera from outside inward so elevated WAN globe stays behind target, never blocking view
        const ang = Math.atan2(rt.pos.x, rt.pos.z);
        if (Number.isFinite(ang) && (Math.abs(rt.pos.x) > 0.2 || Math.abs(rt.pos.z) > 0.2)) {
          camStateRef.current.goalYaw = ang + 0.35;
        }
        camStateRef.current.goalPitch = 0.48;
      }
    }

    if (node.ip && !isWanNode(node)) {
      api
        .post<{ country: string; org: string; asn: string }>(`/api/atlas/geoip/${encodeURIComponent(node.ip)}`)
        .then(setGeoInfo)
        .catch(() => {});
    }
  }, []);

  const resetCamera = useCallback((mode: '3d' | 'top' = viewMode) => {
    camStateRef.current.goalTarget.set(0, 1.2, 0);
    camStateRef.current.goalDist = 29;
    if (mode === 'top') {
      camStateRef.current.goalPitch = 1.46;
    } else {
      camStateRef.current.goalYaw = 0.56;
      camStateRef.current.goalPitch = 0.58;
    }
  }, [viewMode]);

  useEffect(() => {
    camStateRef.current.goalPitch = viewMode === 'top' ? 1.46 : 0.58;
  }, [viewMode]);

  // Initialize Three.js WebGL Engine once
  useEffect(() => {
    const canvas = canvasRef.current;
    const stage = stageRef.current;
    if (!canvas || !stage) return;

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x08080c);
    scene.fog = new THREE.FogExp2(0x08080c, 0.014);

    const camera = new THREE.PerspectiveCamera(44, Math.max(1, stage.clientWidth) / Math.max(1, stage.clientHeight), 0.2, 220);

    const renderer = new THREE.WebGLRenderer({
      canvas,
      antialias: true,
      powerPreference: 'high-performance',
    });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.18;

    // Studio 3-point + obsidian tactical lighting
    scene.add(new THREE.HemisphereLight(0xd8e0ee, 0x16141a, 0.78));
    const keyLight = new THREE.DirectionalLight(0xfff1dc, 1.35);
    keyLight.position.set(16, 28, 18);
    scene.add(keyLight);

    const emberRim = new THREE.PointLight(0xf0343a, 2.2, 54);
    emberRim.position.set(-15, 9, -14);
    scene.add(emberRim);

    const amberRim = new THREE.PointLight(0xfab024, 2.4, 54);
    amberRim.position.set(14, 10, 14);
    scene.add(amberRim);

    // Tactical Floor Deck (radial orbital rings + spokes + dark obsidian pad)
    const floorGroup = new THREE.Group();
    const pad = new THREE.Mesh(
      new THREE.CircleGeometry(24, 64),
      new THREE.MeshStandardMaterial({
        color: 0x0c0c12,
        roughness: 0.92,
        metalness: 0.12,
      }),
    );
    pad.rotation.x = -Math.PI / 2;
    pad.position.y = -0.04;
    floorGroup.add(pad);

    for (const r of [4.8, 9.6, 14.4, 19.2]) {
      const ring = new THREE.Mesh(
        new THREE.RingGeometry(r - 0.035, r + 0.035, 96),
        new THREE.MeshBasicMaterial({
          color: r === 9.6 ? 0xfab024 : 0xece8e2,
          transparent: true,
          opacity: r === 9.6 ? 0.14 : 0.065,
          side: THREE.DoubleSide,
        }),
      );
      ring.rotation.x = -Math.PI / 2;
      ring.position.y = 0.0;
      floorGroup.add(ring);
    }

    const spokePts: THREE.Vector3[] = [];
    for (let i = 0; i < 12; i++) {
      const a = (i / 12) * Math.PI * 2;
      spokePts.push(new THREE.Vector3(Math.cos(a) * 2.2, 0.01, Math.sin(a) * 2.2));
      spokePts.push(new THREE.Vector3(Math.cos(a) * 19.2, 0.01, Math.sin(a) * 19.2));
    }
    const spokesGeo = new THREE.BufferGeometry().setFromPoints(spokePts);
    floorGroup.add(
      new THREE.LineSegments(
        spokesGeo,
        new THREE.LineBasicMaterial({ color: 0xece8e2, transparent: true, opacity: 0.05 }),
      ),
    );
    scene.add(floorGroup);

    const worldGroup = new THREE.Group();
    scene.add(worldGroup);

    const nodeMap = new Map<number, NodeRuntime>();
    const edgeList: EdgeRuntime[] = [];
    const hitMeshes: THREE.Object3D[] = [];
    const raycaster = new THREE.Raycaster();
    const labelEls = new Map<number, HTMLDivElement>();

    sceneRefs.current = {
      scene,
      camera,
      renderer,
      worldGroup,
      nodeMap,
      edgeList,
      hitMeshes,
      raycaster,
      labelEls,
    };

    const resize = () => {
      const w = Math.max(320, stage.clientWidth);
      const h = Math.max(300, stage.clientHeight);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h, false);
    };
    resize();
    let resizeRaf = 0;
    const ro = new ResizeObserver(() => {
      window.cancelAnimationFrame(resizeRaf);
      resizeRaf = window.requestAnimationFrame(resize);
    });
    ro.observe(stage);

    const projVec = new THREE.Vector3();
    let raf = 0;

    const animate = (now: number) => {
      raf = window.requestAnimationFrame(animate);
      const tSec = now * 0.001;
      const cs = camStateRef.current;
      const opts = optsRef.current;

      if (opts.autoSpin && dragRef.current.mode === 'none') {
        cs.goalYaw += 0.0045;
      }

      // Smooth camera damping
      cs.yaw += (cs.goalYaw - cs.yaw) * 0.12;
      cs.pitch += (cs.goalPitch - cs.pitch) * 0.12;
      cs.dist += (cs.goalDist - cs.dist) * 0.12;
      cs.target.lerp(cs.goalTarget, 0.12);

      const cx = cs.target.x + cs.dist * Math.cos(cs.pitch) * Math.sin(cs.yaw);
      const cy = cs.target.y + cs.dist * Math.sin(cs.pitch);
      const cz = cs.target.z + cs.dist * Math.cos(cs.pitch) * Math.cos(cs.yaw);
      camera.position.set(cx, cy, cz);
      camera.lookAt(cs.target);

      // Animate node spin parts + selection/hover rings
      for (const [id, rt] of nodeMap.entries()) {
        if (rt.spinPart) {
          rt.spinPart.rotation.y = tSec * 0.35;
        }
        const isSel = opts.selectedId === id;
        const isHov = opts.hoveredId === id;
        const selMat = rt.selectRing.material as THREE.MeshBasicMaterial;
        if (isSel) {
          selMat.opacity = 0.72 + Math.sin(tSec * 5.0) * 0.22;
          selMat.color.setHex(0xfab024);
          const sc = 1 + Math.sin(tSec * 4.0) * 0.06;
          rt.selectRing.scale.set(sc, sc, 1);
        } else if (isHov) {
          selMat.opacity = 0.55;
          selMat.color.setHex(0xece8e2);
          rt.selectRing.scale.set(1, 1, 1);
        } else {
          selMat.opacity = 0.0;
        }
      }

      // Animate 3D flowing packet pulses along Bezier arcs
      for (const er of edgeList) {
        er.pulseMesh.visible = opts.liveTraffic;
        if (opts.liveTraffic) {
          const u = (tSec * er.speed + er.phase) % 1;
          er.curve.getPoint(u, er.pulseMesh.position);
        }
      }

      renderer.render(scene, camera);

      // Project crisp HTML pill labels directly without React state re-renders
      const w = stage.clientWidth;
      const h = stage.clientHeight;
      for (const [id, rt] of nodeMap.entries()) {
        const el = labelEls.get(id);
        if (!el) continue;
        const n = rt.node;
        const isSel = opts.selectedId === id;
        const isHov = opts.hoveredId === id;
        const show =
          isSel ||
          isHov ||
          opts.labelMode === 'all' ||
          n.is_gateway ||
          n.is_local ||
          isWanNode(n) ||
          (opts.labelMode === 'threats' && (isThreatNode(n) || n.is_blocked));

        if (!show) {
          el.style.display = 'none';
          continue;
        }

        projVec.set(rt.pos.x, rt.pos.y + rt.labelHeight, rt.pos.z);
        projVec.project(camera);
        if (projVec.z > 1 || projVec.z < -1) {
          el.style.display = 'none';
          continue;
        }
        const sx = (projVec.x * 0.5 + 0.5) * w;
        const sy = (-projVec.y * 0.5 + 0.5) * h;
        if (sx < -40 || sx > w + 40 || sy < -20 || sy > h + 20) {
          el.style.display = 'none';
          continue;
        }
        el.style.display = 'block';
        el.style.transform = `translate3d(${sx.toFixed(1)}px, ${sy.toFixed(1)}px, 0) translate(-50%, -100%)`;
        el.setAttribute('data-selected', String(isSel));
      }
    };

    raf = window.requestAnimationFrame(animate);

    return () => {
      window.cancelAnimationFrame(raf);
      window.cancelAnimationFrame(resizeRaf);
      ro.disconnect();
      renderer.dispose();
      sceneRefs.current = null;
    };
  }, []);

  // Rebuild 3D topology meshes & arcs whenever graph/layout changes
  useEffect(() => {
    const sr = sceneRefs.current;
    const labelsLayer = labelsLayerRef.current;
    if (!sr || !labelsLayer) return;

    // Clear previous world children & labels
    while (sr.worldGroup.children.length > 0) {
      const child = sr.worldGroup.children[0];
      sr.worldGroup.remove(child);
    }
    sr.nodeMap.clear();
    sr.edgeList.length = 0;
    sr.hitMeshes.length = 0;
    sr.labelEls.clear();
    labelsLayer.innerHTML = '';

    const nodes = graph?.nodes || [];
    const edges = graph?.edges || [];
    if (nodes.length === 0) return;

    let maxR = 1;
    for (const n of nodes) {
      if (isWanNode(n)) continue;
      const d = Math.hypot(n.x || 0, n.z || 0);
      if (d > maxR) maxR = d;
    }
    const normScale = maxR > 0.5 ? 12.2 / maxR : 1;

    const lanNodes = nodes.filter((n) => !isWanNode(n) && !isExtNode(n) && !n.is_gateway);
    const extNodes = nodes.filter((n) => isExtNode(n));

    nodes.forEach((n) => {
      let x = (n.x || 0) * normScale;
      let z = (n.z || 0) * normScale;
      let y = 0;

      if (isWanNode(n)) {
        x = 0;
        y = 7.4;
        z = -2.2;
      } else if (n.is_gateway || n.kind === 1) {
        x = 0;
        y = 0;
        z = 0;
      } else if (isExtNode(n)) {
        const ei = Math.max(0, extNodes.indexOf(n));
        const ang = (ei / Math.max(1, extNodes.length)) * Math.PI * 2 + 0.35;
        const rad = 14.5;
        x = Math.cos(ang) * rad;
        z = Math.sin(ang) * rad;
        y = 6.2 + (ei % 3) * 0.9;
      } else if (maxR <= 0.5) {
        const li = Math.max(0, lanNodes.indexOf(n));
        const ang = (li / Math.max(1, lanNodes.length)) * Math.PI * 2;
        const rad = 9.6;
        x = Math.cos(ang) * rad;
        z = Math.sin(ang) * rad;
      }

      if (layout === 1 && !isWanNode(n)) {
        y = isExtNode(n) ? 6.8 : n.is_gateway ? 1.8 : isThreatNode(n) ? 1.4 : 0;
      }

      const built = buildNodeMesh(n);
      built.group.position.set(x, y, z);
      sr.worldGroup.add(built.group);

      sr.nodeMap.set(n.id, {
        node: n,
        ...built,
        pos: new THREE.Vector3(x, y, z),
      });
      sr.hitMeshes.push(built.hitMesh);

      // Build crisp HTML pill label
      const div = document.createElement('div');
      div.className = 'atlas-label-pill';
      const tone = isThreatNode(n) || n.is_blocked ? 'threat' : n.is_local ? 'local' : isExtNode(n) ? 'ext' : 'normal';
      div.setAttribute('data-tone', tone);
      div.textContent = isWanNode(n)
        ? 'INTERNET / WAN'
        : n.is_gateway
          ? `ROUTER · ${n.ip}`
          : n.is_local
            ? `THIS PC · ${n.ip}`
            : n.is_blocked
              ? `${n.ip} · BLOCKED`
              : isExtNode(n)
                ? n.domain || n.org || n.ip
                : `${n.ip}${n.risk_score >= 60 ? ` · R${n.risk_score}` : ''}`;
      labelsLayer.appendChild(div);
      sr.labelEls.set(n.id, div);
    });

    // Build 3D curved Bezier arcs + flowing packet pulse orbs
    const pulseGeo = new THREE.SphereGeometry(0.16, 10, 10);
    edges.forEach((e, idx) => {
      const a = sr.nodeMap.get(e.src);
      const b = sr.nodeMap.get(e.dst);
      if (!a || !b) return;

      const pA = a.pos.clone();
      const pB = b.pos.clone();
      if (!isWanNode(a.node) && !isExtNode(a.node)) pA.y += 0.65;
      if (!isWanNode(b.node) && !isExtNode(b.node)) pB.y += 0.65;

      const dist = pA.distanceTo(pB);
      const arcLift = Math.min(4.8, Math.max(1.2, dist * 0.24)) + (e.is_threat ? 1.1 : 0);
      const mid = new THREE.Vector3((pA.x + pB.x) * 0.5, Math.max(pA.y, pB.y) + arcLift, (pA.z + pB.z) * 0.5);
      const curve = new THREE.QuadraticBezierCurve3(pA, mid, pB);

      const hex = protoHexColor(e.proto, e.is_threat, e.is_blocked);
      const tubeRadius = e.is_threat ? 0.048 : e.bps > 50000 ? 0.036 : 0.024;
      const tube = new THREE.Mesh(
        new THREE.TubeGeometry(curve, 28, tubeRadius, 6, false),
        new THREE.MeshBasicMaterial({
          color: hex,
          transparent: true,
          opacity: e.is_threat ? 0.72 : e.is_blocked ? 0.52 : 0.32,
        }),
      );
      sr.worldGroup.add(tube);

      const pulseMesh = new THREE.Mesh(
        pulseGeo,
        new THREE.MeshBasicMaterial({ color: e.is_threat ? 0xff7075 : hex }),
      );
      sr.worldGroup.add(pulseMesh);

      sr.edgeList.push({
        edge: e,
        curve,
        pulseMesh,
        speed: e.is_threat ? 0.48 : 0.24 + Math.min(0.28, (e.bps || 0) / 300000),
        phase: (idx * 0.217) % 1,
      });
    });
  }, [graph, layout]);

  function raycastNode(clientX: number, clientY: number): AtlasNode | null {
    const sr = sceneRefs.current;
    const canvas = canvasRef.current;
    if (!sr || !canvas) return null;
    const rect = canvas.getBoundingClientRect();
    const nx = ((clientX - rect.left) / rect.width) * 2 - 1;
    const ny = -((clientY - rect.top) / rect.height) * 2 + 1;
    sr.raycaster.setFromCamera(new THREE.Vector2(nx, ny), sr.camera);
    const hits = sr.raycaster.intersectObjects(sr.hitMeshes, false);
    if (hits.length === 0) return null;
    const nodeId = hits[0].object.userData?.nodeId;
    return sr.nodeMap.get(nodeId)?.node ?? null;
  }

  function onPointerDown(e: React.PointerEvent<HTMLCanvasElement>) {
    e.preventDefault();
    const cs = camStateRef.current;
    dragRef.current = {
      mode: e.button === 2 || e.shiftKey ? 'pan' : 'orbit',
      sx: e.clientX,
      sy: e.clientY,
      syaw: cs.goalYaw,
      spitch: cs.goalPitch,
      starget: cs.goalTarget.clone(),
      moved: false,
    };
  }

  function onPointerMove(e: React.PointerEvent<HTMLCanvasElement>) {
    const d = dragRef.current;
    if (d.mode === 'none') {
      const hit = raycastNode(e.clientX, e.clientY);
      setHovered((prev) => (prev?.id === hit?.id ? prev : hit));
      return;
    }
    const dx = e.clientX - d.sx;
    const dy = e.clientY - d.sy;
    if (Math.abs(dx) > 3 || Math.abs(dy) > 3) d.moved = true;

    const cs = camStateRef.current;
    if (d.mode === 'orbit') {
      cs.goalYaw = d.syaw - dx * 0.008;
      cs.goalPitch = Math.max(0.12, Math.min(1.48, d.spitch + dy * 0.006));
    } else {
      const panSpeed = cs.dist * 0.0018;
      const right = new THREE.Vector3(Math.cos(cs.yaw), 0, -Math.sin(cs.yaw));
      const fwd = new THREE.Vector3(-Math.sin(cs.yaw), 0, -Math.cos(cs.yaw));
      cs.goalTarget
        .copy(d.starget)
        .addScaledVector(right, -dx * panSpeed)
        .addScaledVector(fwd, dy * panSpeed);
    }
  }

  function onPointerUp(e: React.PointerEvent<HTMLCanvasElement>) {
    const moved = dragRef.current.moved;
    dragRef.current.mode = 'none';
    if (moved) return;
    const hit = raycastNode(e.clientX, e.clientY);
    flyToNode(hit);
  }

  // Node Admin Actions
  async function toggleWatch(n: AtlasNode) {
    setBusyAction(true);
    try {
      if (n.is_monitored) {
        await api.del(`/api/scope/watchlist/${encodeURIComponent(n.ip)}`);
        push(`Removed ${n.ip} from watchlist`);
      } else {
        await api.post('/api/scope/watchlist', { ip: n.ip });
        push(`Added ${n.ip} to watchlist`);
      }
      loadGraph();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Watchlist update failed', 'error');
    } finally {
      setBusyAction(false);
    }
  }

  async function toggleMitm(n: AtlasNode) {
    setBusyAction(true);
    try {
      const enable = !n.is_mitm_target;
      await api.post(`/api/devices/${encodeURIComponent(n.ip)}/mitm`, { enable });
      push(enable ? `Active MITM started for ${n.ip}` : `MITM capture stopped`);
      loadGraph();
    } catch (err) {
      push(err instanceof Error ? err.message : 'MITM toggle failed', 'error');
    } finally {
      setBusyAction(false);
    }
  }

  async function toggleBlock(n: AtlasNode) {
    setBusyAction(true);
    try {
      const block = !n.is_blocked;
      await api.post(`/api/devices/${encodeURIComponent(n.ip)}/arp-block`, { block, mac: n.mac });
      push(block ? `Isolated ${n.ip} via ARP black-hole` : `Unblocked ${n.ip}`);
      loadGraph();
    } catch (err) {
      push(err instanceof Error ? err.message : 'ARP block failed', 'error');
    } finally {
      setBusyAction(false);
    }
  }

  async function blockExternalDomain(n: AtlasNode) {
    const targetDomain = n.domain || n.ptr_host || n.ip;
    setBusyAction(true);
    try {
      await api.post('/api/arbiter/rules', { ip: '*', domain: targetDomain, mode: 3 });
      push(`Blocked ${targetDomain} in ARBITER`);
      loadGraph();
    } catch (err) {
      push(err instanceof Error ? err.message : 'Domain block failed', 'error');
    } finally {
      setBusyAction(false);
    }
  }

  async function downloadGeoDb() {
    try {
      await api.post('/api/atlas/geoip-db/download', {});
      push('GeoIP DB-IP Lite download started in background');
      loadGraph();
    } catch (err) {
      push(err instanceof Error ? err.message : 'GeoIP DB download failed', 'error');
    }
  }

  const allNodes = graph?.nodes || [];
  const mapNodes = allNodes.filter((n) => {
    if (filterCat === 'threat' && !isThreatNode(n)) return false;
    if (filterCat === 'mitm' && !n.is_mitm_target && !n.is_monitored) return false;
    if (filterCat === 'blocked' && !n.is_blocked) return false;
    if (filterCat === 'ext' && !isExtNode(n)) return false;
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      n.ip.toLowerCase().includes(q) ||
      n.label.toLowerCase().includes(q) ||
      (n.hostname || '').toLowerCase().includes(q) ||
      (n.domain || '').toLowerCase().includes(q) ||
      n.vendor.toLowerCase().includes(q)
    );
  });

  const wanTopExternal = useMemo(
    () =>
      allNodes
        .filter((n) => isExtNode(n))
        .sort((a, b) => b.bps_in + b.bps_out - (a.bps_in + a.bps_out))
        .slice(0, 10),
    [allNodes],
  );

  const wanTopLan = useMemo(
    () =>
      allNodes
        .filter((n) => !isWanNode(n) && !isExtNode(n))
        .sort((a, b) => b.bps_out - a.bps_out)
        .slice(0, 8),
    [allNodes],
  );

  return (
    <div style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }}>
      {/* ATLAS Top Control Strip */}
      <div className="subnav-bar" style={{ height: 'auto', padding: '7px 16px', gap: 8 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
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
            className="seg-btn"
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
          <button type="button" className="seg-btn" onClick={() => resetCamera(viewMode)}>
            Center
          </button>
          {isAdmin ? (
            <button
              type="button"
              className={`btn btn-sm ${graph?.summary.mmdb_loaded ? 'btn-amber' : ''}`}
              style={{ height: 28 }}
              disabled={Boolean(graph?.summary.dbip_busy)}
              onClick={downloadGeoDb}
              title={graph?.summary.dbip_msg || 'Click to download or update offline DB-IP Lite GeoIP MMDB'}
            >
              <Database size={12} />
              {graph?.summary.dbip_busy
                ? 'Updating GeoIP...'
                : graph?.summary.mmdb_loaded
                  ? 'GeoIP: Local DB'
                  : 'Download GeoIP DB'}
            </button>
          ) : (
            <span className="pill pill-amber">
              {graph?.summary.mmdb_loaded ? 'GeoIP: Local DB' : 'GeoIP: Offline'}
            </span>
          )}
        </div>

        <span className="mono muted" style={{ fontSize: 11.5, whiteSpace: 'nowrap' }}>
          {graph?.summary.lan_count ?? 0} hosts · {graph?.summary.ext_count ?? 0} ext ·{' '}
          {formatBps(graph?.summary.total_bps ?? 0)}
        </span>
      </div>

      {/* Main Split: Real WebGL 3D Stage + 3-Mode Right Inspector */}
      <div className="console-split console-split-atlas">
        <div ref={stageRef} className="atlas-stage-3d">
          <canvas
            ref={canvasRef}
            className="atlas-canvas"
            onContextMenu={(e) => e.preventDefault()}
            onPointerDown={onPointerDown}
            onPointerMove={onPointerMove}
            onPointerUp={onPointerUp}
            onPointerLeave={() => {
              dragRef.current.mode = 'none';
              setHovered(null);
            }}
            onWheel={(e) => {
              e.preventDefault();
              camStateRef.current.goalDist = Math.max(
                9,
                Math.min(58, camStateRef.current.goalDist * (e.deltaY > 0 ? 1.1 : 0.91)),
              );
            }}
          />

          {/* Projected Crisp HTML Labels Layer */}
          <div ref={labelsLayerRef} className="atlas-labels-layer" />

          {/* Hover HUD Card (instant raycast inspection without clicking) */}
          {hovered && (
            <div className="atlas-floating-card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                <span className="mono" style={{ fontWeight: 600, color: 'var(--ink-primary)' }}>
                  {isWanNode(hovered) ? 'INTERNET / WAN' : hovered.ip}
                </span>
                <span className={`pill ${isThreatNode(hovered) ? 'pill-critical' : 'pill-amber'}`}>
                  {kindLabel(hovered)}
                </span>
              </div>
              {(hovered.hostname || hovered.domain || hovered.org || hovered.vendor) && (
                <div className="muted truncate">{hovered.domain || hovered.hostname || hovered.org || hovered.vendor}</div>
              )}
              <div className="kv-row">
                <span className="kv-label">Traffic</span>
                <span className="kv-val mono">{formatBps(hovered.bps_in + hovered.bps_out)}</span>
              </div>
              <div className="kv-row">
                <span className="kv-label">Risk / Alerts / CVEs</span>
                <span className="kv-val mono">
                  {hovered.risk_score} / {hovered.alert_count ?? 0} / {hovered.vuln_count ?? 0}
                </span>
              </div>
              {hovered.country && (
                <div className="kv-row">
                  <span className="kv-label">GeoIP</span>
                  <span className="kv-val">{hovered.country}{hovered.city ? ` · ${hovered.city}` : ''}</span>
                </div>
              )}
            </div>
          )}

          {graph?.summary.dbip_msg && (
            <div
              style={{
                position: 'absolute',
                top: 12,
                right: 12,
                zIndex: 6,
                padding: '5px 10px',
                borderRadius: 'var(--radius-sm)',
                background: 'rgba(12,12,16,0.9)',
                border: '1px solid var(--amber-border)',
                fontSize: 11,
                color: 'var(--amber)',
              }}
            >
              {graph.summary.dbip_msg}
            </div>
          )}

          <div className="atlas-legend-bar">
            <span>
              <span className="dot dot-amber" style={{ marginRight: 5 }} />
              TCP / Router
            </span>
            <span>
              <span className="dot" style={{ background: '#FFE066', marginRight: 5 }} />
              UDP
            </span>
            <span>
              <span className="dot dot-steel" style={{ marginRight: 5 }} />
              Web / DNS / Ext
            </span>
            <span>
              <span className="dot" style={{ background: '#ECE8E2', marginRight: 5 }} />
              This PC / ARP
            </span>
            <span>
              <span className="dot dot-ember" style={{ marginRight: 5 }} />
              Threat / Blocked
            </span>
          </div>

          <div className="atlas-hint-bar">
            Left-Drag: Orbit · Right-Drag: Pan · Scroll: Zoom · Click: Inspect
          </div>
        </div>

        {/* Right Panel: 3-Mode ATLAS Inspector (Overview / LAN Node / WAN / External Node) */}
        <aside className="console-rail">
          {!selected ? (
            /* MODE 1: OVERVIEW */
            <>
              <div className="panel-head-plain">
                <span className="panel-title">ATLAS · Overview</span>
                <span className="mono" style={{ fontSize: 11.5, color: 'var(--amber)' }}>
                  WebGL 3D
                </span>
              </div>

              <div className="grid-2" style={{ gap: 8 }}>
                <div className="kpi-card" style={{ padding: '8px 10px' }}>
                  <span className="kpi-label">Devices</span>
                  <span className="kpi-value" style={{ fontSize: 20 }}>
                    {graph?.summary.lan_count ?? 0}
                  </span>
                  <span className="kpi-sub mono">{status?.network_range || 'LAN'}</span>
                </div>
                <div className="kpi-card" style={{ padding: '8px 10px' }}>
                  <span className="kpi-label">Threats</span>
                  <span className="kpi-value" style={{ fontSize: 20, color: 'var(--ember-bright)' }}>
                    {graph?.summary.threat_nodes ?? 0}
                  </span>
                  <span className="kpi-sub">alerts / CVEs</span>
                </div>
                <div className="kpi-card" style={{ padding: '8px 10px' }}>
                  <span className="kpi-label">Blocked</span>
                  <span className="kpi-value" style={{ fontSize: 20, color: 'var(--ember-bright)' }}>
                    {graph?.summary.blocked_nodes ?? 0}
                  </span>
                  <span className="kpi-sub">isolated / rules</span>
                </div>
                <div className="kpi-card" style={{ padding: '8px 10px' }}>
                  <span className="kpi-label">Live Traffic</span>
                  <span className="kpi-value" style={{ fontSize: 16, color: 'var(--amber)' }}>
                    {formatBps(graph?.summary.total_bps ?? 0)}
                  </span>
                  <span className="kpi-sub mono">{formatNum(Math.round(graph?.summary.total_pps ?? 0))} pps</span>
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
                  <span className="kv-label">Active Links</span>
                  <span className="kv-val mono muted" style={{ fontSize: 11.5 }}>
                    {graph?.edges.length ?? 0} edges · {graph?.summary.ext_count ?? 0} external
                  </span>
                </div>
              </div>

              {(graph?.attack_paths.length ?? 0) > 0 && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
                  <div className="panel-head-plain">
                    <span className="field-label">Attack Paths</span>
                    <span className="mono" style={{ fontSize: 11, color: 'var(--ember-bright)' }}>
                      {graph!.attack_paths.length} active
                    </span>
                  </div>
                  {graph!.attack_paths.slice(0, 4).map((ap, i) => (
                    <button
                      key={i}
                      type="button"
                      className="callout callout-danger"
                      style={{ flexDirection: 'column', gap: 2, padding: '7px 10px', textAlign: 'left', cursor: 'pointer' }}
                      onClick={() => {
                        const target = allNodes.find((n) => n.ip === ap.hops[0]);
                        if (target) flyToNode(target);
                      }}
                    >
                      <span className="mono" style={{ fontSize: 11.5, color: 'var(--ink-primary)' }}>
                        {ap.hops.join(' → ')}
                      </span>
                      <span className="truncate" style={{ fontSize: 11, maxWidth: '100%' }}>
                        {ap.summary}
                      </span>
                    </button>
                  ))}
                </div>
              )}

              <div style={{ display: 'flex', flexDirection: 'column', gap: 6, flex: 1, minHeight: 0 }}>
                <div className="panel-head-plain">
                  <span className="field-label">Map Devices</span>
                  <span className="mono muted" style={{ fontSize: 11 }}>
                    {mapNodes.length}/{allNodes.length}
                  </span>
                </div>
                <div className="chip-group">
                  {(
                    [
                      { id: 'all', label: 'All' },
                      { id: 'threat', label: 'Threat' },
                      { id: 'mitm', label: 'Watch' },
                      { id: 'blocked', label: 'Blocked' },
                      { id: 'ext', label: 'Ext' },
                    ] as const
                  ).map((f) => (
                    <button
                      key={f.id}
                      type="button"
                      className="chip"
                      data-active={filterCat === f.id}
                      onClick={() => setFilterCat(f.id)}
                    >
                      {f.label}
                    </button>
                  ))}
                </div>
                <input
                  className="input"
                  placeholder="Search IP, hostname, domain..."
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
                <div style={{ display: 'flex', flexDirection: 'column', gap: 4, flex: 1, minHeight: 120, overflowY: 'auto' }}>
                  {mapNodes.map((n) => (
                    <button
                      key={n.id}
                      type="button"
                      className="rail-row"
                      style={{ width: '100%', textAlign: 'left', padding: '6px 9px' }}
                      onClick={() => flyToNode(n)}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0 }}>
                        <span
                          className={`dot ${
                            n.is_local
                              ? ''
                              : isThreatNode(n) || n.is_blocked
                                ? 'dot-ember'
                                : isExtNode(n)
                                  ? 'dot-steel'
                                  : 'dot-amber'
                          }`}
                          style={n.is_local ? { background: '#ECE8E2' } : undefined}
                        />
                        <span className="mono truncate" style={{ fontSize: 11.5 }}>
                          {isWanNode(n) ? 'INTERNET / WAN' : n.ip}
                          {n.domain || n.hostname ? ` · ${n.domain || n.hostname}` : ''}
                        </span>
                      </div>
                      <span
                        className="mono"
                        style={{
                          fontSize: 11,
                          color: isThreatNode(n) ? 'var(--ember-bright)' : 'var(--ink-muted)',
                          flexShrink: 0,
                        }}
                      >
                        {n.is_local
                          ? 'This PC'
                          : n.risk_score > 0
                            ? `R${n.risk_score}`
                            : formatBps(n.bps_in + n.bps_out)}
                      </span>
                    </button>
                  ))}
                </div>
              </div>
            </>
          ) : isWanNode(selected) ? (
            /* MODE 2: WAN GLOBE INSPECTOR */
            <>
              <div className="panel-head-plain">
                <button type="button" className="btn btn-sm btn-ghost" onClick={() => setSelectedId(null)}>
                  <ArrowLeft size={13} /> Overview
                </button>
                <span className="pill pill-amber">
                  <Globe size={11} /> WAN Globe
                </span>
              </div>

              <div className="panel" style={{ padding: 10, gap: 6 }}>
                <div className="panel-title">INTERNET / WAN Gateway</div>
                <div className="kv-row">
                  <span className="kv-label">External Destinations</span>
                  <span className="kv-val mono">{graph?.summary.ext_count ?? 0}</span>
                </div>
                <div className="kv-row">
                  <span className="kv-label">Aggregate Throughput</span>
                  <span className="kv-val mono" style={{ color: 'var(--amber)' }}>
                    {formatBps(graph?.summary.total_bps ?? 0)}
                  </span>
                </div>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
                <span className="field-label">Top External Destinations</span>
                {wanTopExternal.length === 0 ? (
                  <div className="muted" style={{ fontSize: 12 }}>
                    Enable &quot;External Sites&quot; or generate traffic to see external destinations.
                  </div>
                ) : (
                  wanTopExternal.map((ext) => (
                    <button
                      key={ext.id}
                      type="button"
                      className="rail-row"
                      style={{ padding: '6px 9px', textAlign: 'left' }}
                      onClick={() => flyToNode(ext)}
                    >
                      <div style={{ minWidth: 0 }}>
                        <div className="mono truncate" style={{ fontSize: 11.5 }}>
                          {ext.domain || ext.ip}
                        </div>
                        <div className="muted truncate" style={{ fontSize: 10.5 }}>
                          {ext.country || '—'} · {ext.org || ext.ip}
                        </div>
                      </div>
                      <span className="mono" style={{ fontSize: 11, color: 'var(--amber)', flexShrink: 0 }}>
                        {formatBps(ext.bps_in + ext.bps_out)}
                      </span>
                    </button>
                  ))
                )}
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
                <span className="field-label">Top Outbound LAN Hosts</span>
                {wanTopLan.map((h) => (
                  <button
                    key={h.id}
                    type="button"
                    className="rail-row"
                    style={{ padding: '6px 9px', textAlign: 'left' }}
                    onClick={() => flyToNode(h)}
                  >
                    <span className="mono truncate" style={{ fontSize: 11.5 }}>
                      {h.ip} {h.hostname ? `· ${h.hostname}` : ''}
                    </span>
                    <span className="mono muted" style={{ fontSize: 11 }}>
                      {formatBps(h.bps_out)}
                    </span>
                  </button>
                ))}
              </div>
            </>
          ) : isExtNode(selected) ? (
            /* MODE 3: EXTERNAL NODE INSPECTOR */
            <>
              <div className="panel-head-plain">
                <button type="button" className="btn btn-sm btn-ghost" onClick={() => setSelectedId(null)}>
                  <ArrowLeft size={13} /> Overview
                </button>
                <span className="pill pill-steel">External</span>
              </div>

              <div className="panel" style={{ padding: 10, gap: 6 }}>
                <div className="mono" style={{ fontWeight: 700, fontSize: 14 }}>
                  {selected.domain || selected.ip}
                </div>
                <div className="mono muted" style={{ fontSize: 11.5 }}>
                  {selected.ip} {selected.ptr_host ? `· PTR ${selected.ptr_host}` : ''}
                </div>
                <div className="kv-row">
                  <span className="kv-label">Organization</span>
                  <span className="kv-val truncate" style={{ maxWidth: 165 }}>
                    {geoInfo?.org || selected.org || selected.isp || '—'}
                  </span>
                </div>
                <div className="kv-row">
                  <span className="kv-label">Country / City</span>
                  <span className="kv-val">
                    {geoInfo?.country || selected.country || 'Unknown'}
                    {selected.city ? ` · ${selected.city}` : ''}
                  </span>
                </div>
                <div className="kv-row">
                  <span className="kv-label">ASN</span>
                  <span className="kv-val mono">{geoInfo?.asn || selected.asn || '—'}</span>
                </div>
                {selected.service_hint && (
                  <div className="kv-row">
                    <span className="kv-label">Service</span>
                    <span className="kv-val">{selected.service_hint}</span>
                  </div>
                )}
                <div className="kv-row">
                  <span className="kv-label">Live Rate</span>
                  <span className="kv-val mono" style={{ color: 'var(--amber)' }}>
                    {formatBps(selected.bps_in + selected.bps_out)}
                  </span>
                </div>
              </div>

              {(selected.ext_lan_peers?.length ?? 0) > 0 && (
                <div className="panel" style={{ padding: 10, gap: 5 }}>
                  <span className="field-label">Connected LAN Devices</span>
                  {selected.ext_lan_peers!.map((pip) => (
                    <button
                      key={pip}
                      type="button"
                      className="rail-row"
                      style={{ padding: '5px 8px' }}
                      onClick={() => {
                        const target = allNodes.find((n) => n.ip === pip);
                        if (target) flyToNode(target);
                      }}
                    >
                      <span className="mono" style={{ fontSize: 11.5 }}>
                        {pip}
                      </span>
                      <span className="muted" style={{ fontSize: 11 }}>
                        Focus
                      </span>
                    </button>
                  ))}
                </div>
              )}

              <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginTop: 'auto' }}>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() =>
                    api
                      .post<{ country: string; org: string; asn: string }>(`/api/atlas/geoip/${encodeURIComponent(selected.ip)}`)
                      .then((r) => {
                        setGeoInfo(r);
                        push(`GeoIP refreshed for ${selected.ip}`);
                      })
                      .catch((err) => push(err.message, 'error'))
                  }
                >
                  <Globe size={12} /> Lookup GeoIP
                </button>
                {isAdmin && (
                  <button
                    type="button"
                    className="btn btn-sm btn-ember"
                    disabled={busyAction}
                    onClick={() => blockExternalDomain(selected)}
                  >
                    <Ban size={12} /> Block Domain in ARBITER
                  </button>
                )}
                <button
                  type="button"
                  className="btn btn-sm btn-amber"
                  onClick={() => onNavigate('siphon', `ip == ${selected.ip}`)}
                >
                  <Waves size={12} /> Inspect Packets in SIPHON
                </button>
              </div>
            </>
          ) : (
            /* MODE 4: LAN NODE FULL INSPECTOR */
            <>
              <div className="panel-head-plain">
                <button type="button" className="btn btn-sm btn-ghost" onClick={() => setSelectedId(null)}>
                  <ArrowLeft size={13} /> Overview
                </button>
                <span className={`pill ${isThreatNode(selected) || selected.is_blocked ? 'pill-critical' : 'pill-amber'}`}>
                  {kindLabel(selected)}
                </span>
              </div>

              <div className="panel" style={{ padding: 10, gap: 5 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span className="mono" style={{ fontWeight: 700, fontSize: 14.5 }}>
                    {selected.ip}
                  </span>
                  <span className={`pill mono ${selected.risk_score >= 60 ? 'pill-critical' : 'pill-amber'}`}>
                    Risk {selected.risk_score}
                  </span>
                </div>
                <div className="mono muted" style={{ fontSize: 11 }}>
                  {selected.mac || '—'}
                </div>
                <div className="kv-row">
                  <span className="kv-label">Hostname</span>
                  <span className="kv-val truncate" style={{ maxWidth: 165 }}>
                    {selected.hostname || selected.label || '—'}
                  </span>
                </div>
                <div className="kv-row">
                  <span className="kv-label">Vendor</span>
                  <span className="kv-val truncate" style={{ maxWidth: 165 }}>
                    {selected.vendor || '—'}
                  </span>
                </div>
                {selected.os_guess && (
                  <div className="kv-row">
                    <span className="kv-label">OS Guess</span>
                    <span className="kv-val truncate" style={{ maxWidth: 165 }}>
                      {selected.os_guess}
                    </span>
                  </div>
                )}
              </div>

              {/* Traffic & Protocol Summary */}
              <div className="panel" style={{ padding: 10, gap: 5 }}>
                <span className="field-label">Live Telemetry</span>
                <div className="kv-row">
                  <span className="kv-label">In / Out Rate</span>
                  <span className="kv-val mono" style={{ color: 'var(--amber)' }}>
                    {formatBps(selected.bps_in)} / {formatBps(selected.bps_out)}
                  </span>
                </div>
                <div className="kv-row">
                  <span className="kv-label">TX / RX Total</span>
                  <span className="kv-val mono">
                    {formatBytes(selected.tx_bytes ?? 0)} / {formatBytes(selected.rx_bytes ?? 0)}
                  </span>
                </div>
                <div className="kv-row">
                  <span className="kv-label">Proto / Peers</span>
                  <span className="kv-val mono">
                    {selected.dominant_proto || '—'} · {selected.peer_count ?? 0} peers
                  </span>
                </div>
              </div>

              {/* Cross-Module Posture (WARDEN / SONAR / ARBITER / AEGIS) */}
              <div className="panel" style={{ padding: 10, gap: 5 }}>
                <span className="field-label">Security Posture</span>
                <div className="kv-row">
                  <span className="kv-label">WARDEN Alerts</span>
                  <span className="kv-val mono" style={{ color: (selected.alert_count ?? 0) > 0 ? 'var(--ember-bright)' : undefined }}>
                    {selected.alert_count ?? 0} (Atk {selected.attack_score} / Vic {selected.victim_score})
                  </span>
                </div>
                <div className="kv-row">
                  <span className="kv-label">SONAR Ports / CVEs</span>
                  <span className="kv-val mono">
                    {selected.open_ports ?? 0} ports · {selected.vuln_count ?? 0} CVEs
                    {(selected.max_cvss ?? 0) > 0 ? ` (${selected.max_cvss!.toFixed(1)})` : ''}
                  </span>
                </div>
                <div className="kv-row">
                  <span className="kv-label">ARBITER Rules / Cap</span>
                  <span className="kv-val mono">
                    {selected.arb_rule_count ?? 0} rules
                    {selected.is_rate_limited
                      ? ` · ${selected.rl_down_kbps}/${selected.rl_up_kbps} Kbps`
                      : ''}
                  </span>
                </div>
                <div className="kv-row">
                  <span className="kv-label">AEGIS SOAR</span>
                  <span className="kv-val">
                    {selected.aegis_protected
                      ? 'Safe-listed'
                      : `${selected.aegis_active_count ?? 0} active · ${selected.aegis_pending_count ?? 0} pending`}
                  </span>
                </div>
              </div>

              {(selected.top_alerts?.length ?? 0) > 0 && (
                <div className="callout callout-danger" style={{ flexDirection: 'column', gap: 3, padding: '7px 9px' }}>
                  <strong style={{ display: 'inline-flex', alignItems: 'center', gap: 5, fontSize: 11.5 }}>
                    <ShieldAlert size={12} /> Recent Alerts
                  </strong>
                  {selected.top_alerts!.map((al, i) => (
                    <span key={i} className="mono truncate" style={{ fontSize: 11, maxWidth: '100%' }}>
                      • {al}
                    </span>
                  ))}
                </div>
              )}

              {(selected.open_port_list?.length ?? 0) > 0 && (
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                  {selected.open_port_list!.map((p, i) => (
                    <span key={i} className="pill mono">
                      {p}
                    </span>
                  ))}
                </div>
              )}

              {/* Working Cross-Module Action Buttons */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginTop: 'auto', paddingTop: 6 }}>
                {isAdmin && !selected.is_local && (
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 5 }}>
                    <button
                      type="button"
                      className={`btn btn-sm ${selected.is_monitored ? 'btn-amber' : ''}`}
                      disabled={busyAction}
                      onClick={() => toggleWatch(selected)}
                    >
                      <Eye size={12} />
                      {selected.is_monitored ? 'Watched' : 'Watch'}
                    </button>
                    <button
                      type="button"
                      className={`btn btn-sm ${selected.is_mitm_target ? 'btn-amber' : ''}`}
                      disabled={busyAction}
                      onClick={() => toggleMitm(selected)}
                    >
                      <Radio size={12} />
                      MITM
                    </button>
                    <button
                      type="button"
                      className={`btn btn-sm ${selected.is_blocked ? 'btn-ember-solid' : 'btn-ember'}`}
                      disabled={busyAction}
                      onClick={() => toggleBlock(selected)}
                    >
                      <Ban size={12} />
                      {selected.is_blocked ? 'Unblock' : 'Block'}
                    </button>
                  </div>
                )}

                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 5 }}>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => onNavigate('sonar', selected.ip)}
                  >
                    <Crosshair size={12} /> Scan
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-amber"
                    onClick={() => onNavigate('siphon', `ip == ${selected.ip}`)}
                  >
                    <Waves size={12} /> Packets
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => onNavigate('dossier', selected.ip)}
                  >
                    <FileBarChart2 size={12} /> Dossier
                  </button>
                </div>
              </div>
            </>
          )}
        </aside>
      </div>
    </div>
  );
}
