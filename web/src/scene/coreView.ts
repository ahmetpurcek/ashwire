/*
 * Connections: the router is a glass core in the middle, every kind of device a
 * ring around it, the places on the internet above. All traffic runs through the
 * core, as it does in the network.
 */
import * as T from 'three';
import { SUSPICIOUS } from '../lib/device';
import { BRAND, emberRock } from './deviceModels';
import { MapView, facing, type MapData, type MapSite } from './mapView';
import { Devices, dark, glass, metal, seats, streamOf, type MapDevice, type Spot, type Stream } from './parts';
import { LIVELY } from './scenePass';
import { glow, v3, type Lens, type Stage } from './stage';
import { wetFloor } from './wetFloor';

const GAP = 0.62;   /* half of the opening towards the viewer, in radians */
const CORE_Y = 4.9;

interface Ring {
  key: string;
  name: string;
  inner: number;
  outer: number;
  y: number;
  /** the middle of its arc when it shares a ring */
  from: number | null;
}

export class CoreView extends MapView {
  readonly lens: Lens;
  devices: Devices;
  groupTags: Array<{ key: string; name: string; at: T.Vector3 }> = [];
  private rings: Ring[] = [];
  private spots = new Map<string, Spot>();
  private router = '';
  private siteAt = new Map<string, T.Vector3>();
  private siteGroup = new T.Group();
  private siteKey = '';
  private sitePicks: Array<{ mesh: T.Mesh; key: string }> = [];
  private corePick: T.Mesh;
  private heart: { mesh: T.Mesh; time: { value: number } } | null = null;
  private heartTone = '';
  private heartLight = new T.PointLight(BRAND.warm, 95, 32, 1.6);
  private edge = 25;

  constructor(stage: Stage, data: MapData) {
    super(stage, data);
    this.router = data.devices.find((d) => d.router)?.ip ?? '';
    const list = data.devices.filter((d) => d.ip !== this.router);
    this.layOut(data, list.length);
    this.devices = new Devices(stage, list, (d) => this.spots.get(d.ip)!, true, 17);
    const far = this.edge, k = far / 25.2;
    this.lens = {
      fov: 31, look: v3(0, 2.4 + far * 0.05, -far * 0.06), fog: 0.0062 / Math.max(0.7, k), exposure: 1.15, light: 0.62, bloom: [0.5, 0.65, 0.85],
      /* A narrow window is filled better from higher up. */
      from: (aspect) => {
        const rise = Math.min(0.63, Math.max(0.45, 0.95 / aspect - 0.36));
        return { way: v3(0, rise, Math.sqrt(1 - rise * rise)), width: far * 2.12, height: far * 2 * rise + far * 0.42 + 3 };
      },
    };
    this.root.add(this.devices.group, this.siteGroup);

    const key = new T.DirectionalLight(BRAND.ash, 2.5);
    key.position.set(-22, 42, 20);
    key.castShadow = true;
    key.shadow.mapSize.setScalar(stage.rich ? 2048 : 1024);
    Object.assign(key.shadow.camera, { left: -far - 6, right: far + 6, top: far + 6, bottom: -far - 6, far: 130 });
    key.shadow.normalBias = 0.05;
    const sky = new T.HemisphereLight(BRAND.ash, '#1b1b1f', stage.rich ? 0.55 : 0.8);
    for (const l of [key, sky, this.heartLight]) l.layers.enable(LIVELY);
    this.root.add(key, sky);
    this.root.add(wetFloor(stage, far * 8, far * 2.1, -0.5));
    this.corePick = this.buildCore();
    this.buildSites();
    this.live();
  }

  /**
   * From the core outwards: servers first. A large group has rings of its own,
   * small ones share a ring, each on its own arc.
   */
  private layOut(data: MapData, total: number) {
    const size = total <= 16 ? 1.7 : total <= 40 ? 1.4 : total <= 100 ? 1.15 : total <= 260 ? 1 : 0.9, pitch = 1.5 * size, row = 1.6 * size, span = Math.PI * 2 - 2 * GAP;
    const holds = (r: number) => Math.floor((span * r) / pitch), scale: Partial<Record<MapDevice['kind'], number>> = { tv: 0.62, server: 0.92, pc: 0.76, camera: 0.85, ap: 0.85 };
    const black = dark(), top = glass(this.stage, 0.2, { color: '#6a6864', envMapIntensity: 2, depthWrite: true });
    const groups = data.groups.map((g) => ({ key: g.key, name: g.name, list: g.devices.filter((d) => d.ip !== this.router) })).filter((g) => g.list.length);

    /* which groups share a ring */
    const start = 6.9, plan: Array<{ parts: typeof groups; want: number }> = [];
    let guess = start;
    for (const g of groups) {
      const want = Math.ceil(g.list.length * 1.1) + 1, last = plan[plan.length - 1];
      if (last && last.want + want <= holds(guess + row / 2) && want < 40) {
        last.parts.push(g);
        last.want += want;
      } else {
        if (last) guess += Math.ceil(last.want / holds(guess + row / 2)) * row + 0.85;
        plan.push({ parts: [g], want });
      }
    }

    let r = start;
    plan.forEach(({ parts, want }, i) => {
      const y = i * 0.95, alone = parts.length === 1, rows: number[] = [];
      let left = want, at = r + row / 2 + 0.3;
      while (left > 0) {
        rows.push(at);
        left -= holds(at);
        at += row;
      }
      const outer = r + rows.length * row + 0.6;
      let from = 0;
      for (const g of parts) {
        const mine = Math.ceil(g.list.length * 1.1) + 1, a0 = Math.PI / 2 + GAP + (from / want) * span, wide = (mine / want) * span;
        const seatOf = seats(g.list, Math.max(g.list.length, alone ? want : mine - 1)), room = rows.map(holds), all = room.reduce((a, b) => a + b, 0);
        const share = room.map((n) => Math.ceil((n / all) * (alone ? want : mine - 1)));
        for (const d of g.list) {
          let k = seatOf.get(d.ip)!, line = 0;
          while (line < share.length - 1 && k >= share[line]) k -= share[line++];
          const a = a0 + ((k + 0.5) / share[line]) * wide, x = Math.cos(a) * rows[line];
          this.spots.set(d.ip, { at: v3(x, y + 0.12, Math.sin(a) * rows[line]), turn: -x * 0.028, size: size * (scale[d.kind] ?? 0.9) });
        }
        /* the name: at the opening for a whole ring, in front of its arc for a part of one */
        const tag = alone ? Math.PI / 2 + GAP - 0.04 : a0 + wide / 2, tr = alone ? (r + outer) / 2 : r + 0.1;
        this.groupTags.push({ key: g.key, name: g.name, at: v3((alone ? -1 : 1) * Math.cos(tag) * tr, y - (alone ? 0 : 0.9), Math.sin(tag) * tr) });
        this.rings.push({ key: g.key, name: g.name, inner: r, outer, y, from: alone ? null : a0 + wide / 2 });
        from += mine;
      }
      this.sector(r, outer, y, 0.26, black);
      this.sector(r + 0.08, outer - 0.08, y + 0.09, 0.06, top);
      const hot = parts.some((g) => g.list.some((d) => d.attack >= 80));
      this.line(outer + 0.02, y - 0.02, hot ? BRAND.crimson : BRAND.warm, hot ? 2.4 : 0.9, 0.035);
      this.line(r - 0.01, y + 0.06, BRAND.ash, 0.35, 0.02);
      r = outer + 0.25;
    });
    this.edge = Math.max(11.5, r);
  }

  private sector(r0: number, r1: number, y: number, height: number, mat: T.Material) {
    const s = new T.Shape(), a0 = Math.PI / 2 + GAP, a1 = Math.PI * 2.5 - GAP;
    s.absarc(0, 0, r1, a0, a1, false);
    s.absarc(0, 0, r0, a1, a0, true);
    const g = new T.ExtrudeGeometry(s, { depth: height, bevelEnabled: true, bevelSize: 0.04, bevelThickness: 0.04, bevelSegments: 2, curveSegments: this.stage.rich ? 110 : 64 });
    g.rotateX(Math.PI / 2);
    const m = new T.Mesh(g, mat);
    m.position.y = y;
    m.castShadow = m.receiveShadow = true;
    this.root.add(m);
  }

  private line(r: number, y: number, color: string, power: number, width: number) {
    const g = new T.TorusGeometry(r, width, 6, 200, Math.PI * 2 - 2 * GAP).rotateX(Math.PI / 2);
    const m = new T.Mesh(g, new T.MeshBasicMaterial({ color: glow(color, power) }));
    m.rotation.y = -(Math.PI / 2 + GAP);
    m.position.y = y;
    this.root.add(m);
  }

  private buildCore(): T.Mesh {
    const steel = metal(), black = dark(), st = this.stage;
    const orb = new T.Mesh(
      new T.SphereGeometry(3.05, 64, 48),
      st.rich
        ? new T.MeshPhysicalMaterial({ color: '#ffffff', transmission: 1, thickness: 1.1, ior: 1.32, roughness: 0.02, envMapIntensity: 1.6, clearcoat: 1, attenuationColor: new T.Color('#ffe9cf'), attenuationDistance: 9 })
        : glass(st, 0.12, { roughness: 0.03, envMapIntensity: 4 }),
    );
    orb.position.y = CORE_Y;
    orb.layers.set(LIVELY);
    this.root.add(orb);
    this.heartLight.position.y = CORE_Y;
    this.root.add(this.heartLight);
    this.beat();

    const gimbals: Array<[T.Group, number]> = [];
    for (const [r, width, speed, tilt, yaw] of [[3.45, 0.11, 0.18, 0.35, 0], [3.8, 0.08, -0.13, 1.2, 0.5], [4.2, 0.13, 0.09, Math.PI / 2, 0]]) {
      const g = new T.Group();
      g.add(new T.Mesh(new T.TorusGeometry(r, width, 14, 140), steel));
      for (let i = 0; i < 4; i++) {
        const a = (i / 4) * Math.PI * 2, b = new T.Mesh(new T.BoxGeometry(0.05, 0.3, width * 2.6), new T.MeshBasicMaterial({ color: glow(BRAND.ash, 1.6) }));
        b.position.set(Math.cos(a) * r, Math.sin(a) * r, 0);
        b.rotation.z = a - Math.PI / 2;
        g.add(b);
      }
      g.rotation.set(tilt, yaw, 0);
      g.position.y = CORE_Y;
      if (st.rich) g.traverse((o) => o.layers.set(LIVELY));
      this.root.add(g);
      gimbals.push([g, speed]);
    }
    /* On a small card they stand still and are drawn as sharp as the rest. */
    if (st.rich) this.clocks.push((t) => gimbals.forEach(([g, s], i) => (i < 2 ? (g.rotation.y = t * s) : (g.rotation.z = t * s))));

    for (const [a, b, h, y] of [[4.6, 5.2, 0.35, 0.1], [3.4, 4.3, 0.5, 0.5], [1.1, 2.6, 0.9, 1.1]]) {
      const m = new T.Mesh(new T.CylinderGeometry(a, b, h, 96), y > 0.4 ? black : steel);
      m.position.y = y;
      m.castShadow = m.receiveShadow = true;
      this.root.add(m);
    }
    for (const [r, y] of [[4.62, 0.3], [3.42, 0.77]]) {
      const m = new T.Mesh(new T.TorusGeometry(r, 0.035, 6, 128).rotateX(Math.PI / 2), new T.MeshBasicMaterial({ color: glow(BRAND.warm, 1.3) }));
      m.position.y = y;
      this.root.add(m);
    }
    const pick = new T.Mesh(new T.SphereGeometry(4.2, 12, 8), new T.MeshBasicMaterial());
    pick.position.y = CORE_Y;
    pick.layers.set(2);
    this.root.add(pick);
    return pick;
  }

  /** The heart of the core has the colour of the worst attacker that is still connected. */
  private beat() {
    const worst = Math.max(0, ...this.data.devices.filter((d) => !d.cut).map((d) => d.attack));
    const tone = worst >= 80 ? 'hot' : worst >= SUSPICIOUS ? 'warm' : 'calm';
    if (tone === this.heartTone) return;
    this.heartTone = tone;
    if (this.heart) {
      this.root.remove(this.heart.mesh);
      this.heart.mesh.geometry.dispose();
      (this.heart.mesh.material as T.Material).dispose();
    } else this.clocks.push((t) => {
      this.heart!.time.value = t;
      this.heart!.mesh.rotation.y = t * 0.15;
    });
    this.heart = emberRock(1.55, 5, tone === 'hot' ? undefined : tone === 'warm' ? ['1.0,.52,.07', '1.1,.75,.28'] : ['.80,.66,.46', '.84,.80,.74'], '#2a2927');
    this.heart.mesh.position.y = CORE_Y;
    this.heart.mesh.layers.set(LIVELY);
    this.stage.changed();
    this.heartLight.color.set(tone === 'hot' ? '#ff4a34' : tone === 'warm' ? BRAND.amber : BRAND.warm);
    this.root.add(this.heart.mesh);
  }

  private buildSites() {
    const key = this.data.sites.map((s) => `${s.key}${s.blocked}`).join();
    if (key === this.siteKey) return;
    this.siteKey = key;
    this.stage.changed();
    this.siteGroup.traverse((o) => {
      if (o instanceof T.Mesh) {
        o.geometry.dispose();
        (o.material as T.Material).dispose();
      }
    });
    this.siteGroup.clear();
    this.siteAt.clear();
    this.sitePicks = [];
    const n = this.data.sites.length, r = this.edge * 1.04, step = Math.min(0.2, 1.75 / Math.max(1, n));
    this.data.sites.forEach((s, i) => {
      /* Behind the rings and above them, busy ones in the middle. */
      const side = (i % 2 ? 1 : -1) * Math.ceil(i / 2), a = -Math.PI / 2 + side * step;
      const at = v3(Math.cos(a) * r, 5 + this.edge * 0.2 + (side & 1) * this.edge * 0.09, Math.sin(a) * r * 0.9);
      this.siteAt.set(s.key, at);
      this.globe(s, at);
    });
  }

  private globe(s: MapSite, at: T.Vector3) {
    const color = glow(BRAND.ash, s.blocked ? 0.3 : 0.95), k = this.edge / 22, R = 0.72 * k, wire = new T.MeshBasicMaterial({ color });
    const ball = new T.Mesh(new T.SphereGeometry(R, 24, 16), glass(this.stage, s.blocked ? 0.1 : 0.2, { envMapIntensity: 4 }));
    ball.position.copy(at);
    this.siteGroup.add(ball);
    /* a globe: meridians and the equator; a blocked place has only the equator */
    for (const [rx, ry] of s.blocked ? [[Math.PI / 2, 0]] : [[Math.PI / 2, 0], [0, 0], [0, Math.PI / 3], [0, -Math.PI / 3]]) {
      const ring = new T.Mesh(new T.TorusGeometry(R, 0.028 * k, 5, 40), wire);
      ring.rotation.set(rx, ry + 0.4, 0);
      ring.position.copy(at);
      this.siteGroup.add(ring);
    }
    const hit = new T.Mesh(new T.SphereGeometry(1.5 * k, 8, 6), new T.MeshBasicMaterial());
    hit.position.copy(at);
    hit.layers.set(2);
    this.siteGroup.add(hit);
    this.sitePicks.push({ mesh: hit, key: s.key });
    /* the line to the core; a blocked place has only its end */
    const from = v3(0, CORE_Y + 2.6, -1.4), curve = new T.QuadraticBezierCurve3(from, from.clone().lerp(at, 0.5).add(v3(0, 5 * k, 0)), at);
    const pts = curve.getPoints(40).slice(s.blocked ? 33 : 0);
    const line = new T.Mesh(new T.TubeGeometry(new T.CatmullRomCurve3(pts), 40, 0.03 * k, 4), new T.MeshBasicMaterial({ color: glow(BRAND.ash, s.blocked ? 0.22 : 0.3) }));
    this.siteGroup.add(line);
  }

  update(data: MapData) {
    super.update(data);
    this.buildSites();
    this.beat();
  }

  showSites(on: boolean) {
    if (this.siteGroup.visible !== on) this.stage.changed();
    this.siteGroup.visible = on;
  }

  headOf(key: string) {
    if (key === this.router) return v3(1.9, CORE_Y + 2.2, 1.4);
    const s = this.spots.get(key);
    if (s) return s.at.clone().add(v3(0, 1.25 * s.size, 0));
    return this.siteGroup.visible ? this.siteAt.get(key)?.clone() ?? null : null;
  }

  viewOf(key: string): [T.Vector3, T.Vector3] | null {
    if (key === this.router) return [v3(0, 9, 17), v3(0, CORE_Y - 0.5, 0)];
    const site = this.siteAt.get(key);
    if (site) return [site.clone().add(v3(0, 3, 15)), site.clone()];
    const s = this.spots.get(key);
    if (!s) return null;
    /* from outside when it stands in front, from the core side when it stands behind */
    const p = s.at.clone().add(v3(0, 0.7 * s.size, 0)), out = facing(p), front = p.z > 3;
    if (!front && this.edge < 17) {
      /* a small network: from the side, or the core would stand in between */
      const side = v3(-out.z, 0, out.x).multiplyScalar(p.x > 0 ? -1 : 1);
      if (side.z < 0) side.negate();
      return [p.clone().add(side.multiplyScalar(6.5 * s.size)).add(out.multiplyScalar(2)).add(v3(0, 4.5 * s.size, 2)), p];
    }
    return [p.clone().add(out.multiplyScalar((front ? 10 : -7.5) * s.size + (front ? 3 : -2))).add(v3(0, 5 * s.size + 1.5, (front ? 2 : 5) * s.size)), p];
  }

  viewOfGroup(key: string): [T.Vector3, T.Vector3] | null {
    const g = this.rings.find((x) => x.key === key);
    if (!g) return null;
    const r = (g.inner + g.outer) / 2;
    if (g.from !== null) {
      const at = v3(Math.cos(g.from) * r, g.y + 0.6, Math.sin(g.from) * r), front = at.z > 0;
      return [at.clone().add(facing(at).multiplyScalar(front ? 9 : -7)).add(v3(0, 7, front ? 3 : 6)), at];
    }
    return [v3(0, g.y + 11 + r * 0.25, r * 0.3 + 15), v3(0, g.y, -r * 0.6)];
  }

  protected bow(from: T.Vector3, to: T.Vector3, i: number) {
    return v3(0, 3 + from.distanceTo(to) * 0.16 + (i % 4) * 0.7, 0);
  }

  protected streamsOf(): Stream[] {
    const out: Stream[] = [], steps = this.rings.filter((x, i) => !i || x.inner !== this.rings[i - 1].inner);
    const busy = this.data.devices.filter((d) => d.ip !== this.router && d.measured && !d.cut && d.traffic > 0).sort((a, b) => b.traffic - a.traffic).slice(0, 320);
    for (const d of busy) {
      const p = this.spots.get(d.ip)?.at;
      if (!p) continue;
      const out1 = facing(p), r = Math.hypot(p.x, p.z), path = [p.clone().add(v3(0, 0.05, 0))];
      /* down the steps of the rings, then into the core */
      for (let i = steps.length - 1; i > 0; i--) {
        const ring = steps[i];
        if (ring.inner < r) path.push(out1.clone().multiplyScalar(ring.inner + 0.05).setY(ring.y + 0.16), out1.clone().multiplyScalar(ring.inner - 0.2).setY(steps[i - 1].y + 0.16));
      }
      path.push(out1.clone().multiplyScalar(5.3).setY(0.2), out1.clone().multiplyScalar(1.2).setY(1.8));
      const s = streamOf(d);
      for (let k = 0; k < s.count; k++) out.push({ path, speed: s.speed, back: k % 2 === 1, color: s.color, power: s.power });
    }
    if (this.siteGroup.visible)
      for (const s of this.data.sites) {
        const at = this.siteAt.get(s.key);
        if (!at || s.blocked || !s.traffic) continue;
        const from = v3(0, CORE_Y + 2.6, -1.4), path = new T.QuadraticBezierCurve3(from, from.clone().lerp(at, 0.5).add(v3(0, (5 * this.edge) / 25, 0)), at).getPoints(24);
        for (let k = 0; k < 4; k++) out.push({ path, speed: 6, back: k % 2 === 1, color: BRAND.ash, power: 1.5 });
      }
    return out;
  }

  protected live() {
    if (this.siteAt) this.buildSites();
    super.live();
  }

  pick(ray: T.Raycaster): string {
    const near = super.pick(ray);
    if (near) return near;
    ray.layers.set(2);
    if (this.siteGroup.visible) {
      const hit = ray.intersectObjects(this.sitePicks.map((p) => p.mesh), false)[0];
      if (hit) return this.sitePicks.find((p) => p.mesh === hit.object)!.key;
    }
    return this.router && ray.intersectObject(this.corePick, false).length ? this.router : '';
  }
}

