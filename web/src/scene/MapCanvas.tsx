import { useEffect, useImperativeHandle, useRef, type Ref } from 'react';
import * as T from 'three';
import { SUSPICIOUS } from '../lib/device';
import { BuildingView } from './buildingView';
import { CoreView } from './coreView';
import type { MapData, MapView } from './mapView';
import { Stage, calmMotion, type Tag } from './stage';

export type ViewName = 'connections' | 'building';
export type NameMode = 'important' | 'all' | 'off';

export interface MapHandle {
  home: () => void;
  group: (key: string) => void;
}

export interface MapHover {
  key: string;
  x: number;
  y: number;
}

/** What decides where things stand. When it changes, the scene is built again. */
const shapeOf = (view: ViewName, d: MapData) => `${view}#${d.groups.map((g) => `${g.key}:${g.name}:${g.devices.map((x) => x.ip + x.kind).sort().join()}`).join('|')}`;

/** The 3D picture behind the panels of ATLAS. React hands it data, it draws by itself. */
export default function MapCanvas({
  ref,
  view,
  data,
  chosen,
  peers,
  only,
  names,
  traffic,
  sites,
  spin,
  top,
  onPick,
  onHover,
  onGroup,
}: {
  ref: Ref<MapHandle>;
  view: ViewName;
  data: MapData;
  chosen: string;
  /** what the chosen one talks to */
  peers: string[];
  /** the others are dimmed; null: nothing is */
  only: Set<string> | null;
  names: NameMode;
  traffic: boolean;
  sites: boolean;
  spin: boolean;
  top: boolean;
  onPick: (key: string) => void;
  onHover: (h: MapHover | null) => void;
  onGroup: (key: string) => void;
}) {
  const box = useRef<HTMLDivElement>(null), tagBox = useRef<HTMLDivElement>(null);
  const stage = useRef<Stage | null>(null), map = useRef<MapView | null>(null), shape = useRef('');
  const now = useRef({ chosen, onPick, onHover, onGroup, top });
  now.current = { chosen, onPick, onHover, onGroup, top };

  useEffect(() => {
    const el = box.current!, st = new Stage(el, tagBox.current!);
    stage.current = st;
    st.onFrame = (t) => map.current?.frame(t, now.current.chosen);
    /* The panels leave a hole in the layout: that is where the scene belongs. */
    const hole = document.querySelector('.atlas-hole');
    const see = () => {
      if (!hole) return;
      const h = hole.getBoundingClientRect(), b = el.getBoundingClientRect();
      if (h.width > 0) st.setFree(Math.max(0, h.left - b.left), Math.max(0, b.right - h.right), Math.max(0, h.top - b.top), Math.max(0, b.bottom - h.bottom) + (document.querySelector<HTMLElement>('.atlas-tools')?.offsetHeight ?? 0) + 8);
    };
    const ro = new ResizeObserver(see);
    if (hole) ro.observe(hole);
    see();

    const ray = new T.Raycaster(), at = new T.Vector2();
    const under = (e: PointerEvent) => {
      const b = st.renderer.domElement.getBoundingClientRect();
      at.set(((e.clientX - b.left) / b.width) * 2 - 1, 1 - ((e.clientY - b.top) / b.height) * 2);
      ray.setFromCamera(at, st.camera);
      return map.current?.pick(ray) ?? '';
    };
    let down: [number, number] | null = null, last = 0;
    const canvas = st.renderer.domElement;
    const onMove = (e: PointerEvent) => {
      const t = performance.now();
      if (t - last < 50 || e.buttons || e.pointerType === 'touch') return;
      last = t;
      const key = under(e);
      canvas.style.cursor = key ? 'pointer' : 'grab';
      now.current.onHover(key ? { key, x: e.clientX, y: e.clientY } : null);
    };
    const onDown = (e: PointerEvent) => {
      down = [e.clientX, e.clientY];
      now.current.onHover(null);
    };
    const onUp = (e: PointerEvent) => {
      if (down && Math.hypot(e.clientX - down[0], e.clientY - down[1]) < 6) now.current.onPick(under(e));
      down = null;
    };
    const onLeave = () => now.current.onHover(null);
    canvas.addEventListener('pointermove', onMove);
    canvas.addEventListener('pointerdown', onDown);
    canvas.addEventListener('pointerup', onUp);
    canvas.addEventListener('pointerleave', onLeave);
    st.start();
    if (import.meta.env.DEV || new URLSearchParams(window.location.search).has('stats')) Object.assign(window, { ashwireMap: st });
    return () => {
      ro.disconnect();
      map.current?.dispose();
      map.current = null;
      shape.current = '';
      st.dispose();
      stage.current = null;
    };
  }, []);

  function fly(key: string) {
    const st = stage.current, m = map.current;
    if (!st || !m) return;
    const to = key ? m.viewOf(key) : st.homeView(now.current.top);
    if (to) st.fly(to[0], to[1]);
  }

  useEffect(() => {
    const st = stage.current!, key = shapeOf(view, data);
    if (key === shape.current) {
      map.current!.update(data);
      return;
    }
    const first = !map.current, other = shape.current.split('#')[0] !== view;
    shape.current = key;
    map.current?.dispose();
    const m = view === 'building' ? new BuildingView(st, data) : new CoreView(st, data);
    map.current = m;
    st.scene.add(m.root);
    st.setLens(m.lens);
    if (first || other) {
      const home = st.homeView(top);
      if (first && !calmMotion()) {
        st.jump(home[0].clone().multiplyScalar(1.22), home[1]);
        st.fly(home[0], home[1], 1700);
      } else st.jump(home[0], home[1]);
      if (chosen) fly(chosen);
    }
    void st.renderer.compileAsync(st.scene, st.camera);
  }, [view, data]);   // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    map.current?.showTraffic(traffic);
  }, [traffic, view, data]);
  useEffect(() => {
    const m = map.current;
    if (m instanceof CoreView) {
      m.showSites(sites);
      m.update(data);
    }
  }, [sites, view]);   // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => map.current?.devices.show(only), [only, view, data]);
  useEffect(() => {
    const st = stage.current!;
    st.controls.autoRotate = spin && !calmMotion();
    st.controls.autoRotateSpeed = 0.35;
  }, [spin]);

  const started = useRef(false);
  useEffect(() => {
    map.current?.devices.choose(chosen);
    if (started.current || chosen) fly(chosen);
    started.current = true;
  }, [chosen]);   // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => map.current?.devices.choose(chosen), [view, data, chosen]);
  useEffect(() => map.current?.connect(chosen, chosen ? peers : []), [chosen, peers, view, data]);
  const wasTop = useRef(top);
  useEffect(() => {
    if (wasTop.current !== top) fly('');
    wasTop.current = top;
  }, [top]);   // eslint-disable-line react-hooks/exhaustive-deps

  /* names */
  useEffect(() => {
    const m = map.current!, tags: Tag[] = [], linked = new Set(chosen ? peers : []);
    const targets = new Set(data.attacks.map((a) => a.to));
    for (const g of m.groupTags) tags.push({ key: `g-${g.key}`, text: g.name, at: g.at, tone: 'group', weight: 70, onClick: () => now.current.onGroup(g.key) });
    for (const d of data.devices) {
      const mine = d.ip === chosen, hot = d.attack >= 80, warm = d.attack >= SUSPICIOUS;
      const weight = mine ? 100 : hot ? 95 : linked.has(d.ip) ? 80 : warm ? 75 : d.router ? 72 : targets.has(d.ip) ? 60 : d.cut ? 55 : d.important ? 20 + d.risk / 10 : 1 + d.risk / 100;
      const show = mine || (names === 'all' ? true : names === 'important' && (weight >= 55 || Boolean(only && only.size <= 40 && only.has(d.ip))));
      const at = show && m.headOf(d.ip);
      if (at) tags.push({ key: d.ip, text: d.cut ? `${d.name}, cut off` : d.name, at, tone: mine ? 'chosen' : hot ? 'hot' : warm ? 'warm' : undefined, weight, onClick: () => now.current.onPick(d.ip) });
    }
    if (names !== 'off' || chosen)
      for (const s of data.sites) {
        const at = m.headOf(s.key);
        if (at && (names !== 'off' || s.key === chosen)) tags.push({ key: s.key, text: s.blocked ? `${s.name}, blocked` : s.name, at, tone: s.key === chosen ? 'chosen' : 'site', weight: s.key === chosen ? 100 : linked.has(s.key) ? 78 : 40, onClick: () => now.current.onPick(s.key) });
      }
    stage.current!.setTags(tags);
  }, [view, data, chosen, peers, names, only, sites]);

  useImperativeHandle(ref, () => ({
    home: () => fly(''),
    group: (key) => {
      const to = map.current?.viewOfGroup(key);
      if (to) stage.current?.fly(to[0], to[1]);
    },
  }));

  return (
    <div className="atlas-stage" ref={box}>
      <div ref={tagBox} className="map-tags" aria-hidden="true" />
    </div>
  );
}
