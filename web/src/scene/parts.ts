/* What both views of the map are made of: devices, streams of traffic, attack arcs. */
import * as T from 'three';
import type { DeviceKind } from '../lib/device';
import { ATTACKING, SUSPICIOUS } from '../lib/device';
import { BRAND, deviceModels, emberRock } from './deviceModels';
import { LIVELY } from './scenePass';
import { glow, v3, type Stage } from './stage';

/** One device as the map needs it. */
export interface MapDevice {
  ip: string;
  /** decides its place, so that it stands where it stood yesterday */
  id: string;
  name: string;
  kind: DeviceKind;
  /** ring or room */
  group: string;
  attack: number;
  risk: number;
  measured: boolean;
  /** bytes per second, both ways */
  traffic: number;
  cut: boolean;
  router: boolean;
  /** its name is among the first to be written */
  important: boolean;
}

export interface Spot {
  at: T.Vector3;
  turn: number;
  size: number;
}

const LIGHT = {
  metal: () => new T.MeshStandardMaterial({ color: '#4b4b51', metalness: 0.88, roughness: 0.3 }),
  dark: () => new T.MeshStandardMaterial({ color: '#17171a', metalness: 0.55, roughness: 0.42 }),
};
export const metal = LIGHT.metal, dark = LIGHT.dark;

/** Glass with a hard coat on a strong card, a cheaper look-alike elsewhere. */
export function glass(stage: Stage, opacity: number, more: T.MeshPhysicalMaterialParameters = {}): T.Material {
  const p = { color: BRAND.ash, transparent: true, opacity, roughness: 0.12, metalness: 0.05, envMapIntensity: 3, depthWrite: false, ...more };
  if (stage.rich) return new T.MeshPhysicalMaterial({ clearcoat: 1, clearcoatRoughness: 0.05, ...p });
  const { clearcoat: _a, clearcoatRoughness: _b, ...plain } = p;
  return new T.MeshStandardMaterial(plain);
}

/** Traffic in steps, so that a light does not flicker with every packet. */
const busyness = (d: MapDevice) => Math.round(Math.log10(1 + (d.traffic * 8) / 1e4) * 4) / 4;

/** The amount of light is the traffic, its colour the attack. Dark: nothing is known. */
export function lightOf(d: MapDevice): T.Color {
  if (d.attack >= ATTACKING) return glow(BRAND.crimson, 3);
  if (d.attack >= SUSPICIOUS) return glow(BRAND.amber, 1.5 + d.attack / 40);
  if (!d.measured) return new T.Color('#0A0A0C');
  return glow(BRAND.ash, Math.min(1.15, 0.3 + busyness(d) * 0.34));
}

export function instances(geo: T.BufferGeometry, mat: T.Material, spots: Array<{ at: T.Vector3; turn?: number; scale?: T.Vector3 | number }>, shadow = false): T.InstancedMesh {
  const m = new T.InstancedMesh(geo, mat, Math.max(1, spots.length)), o = new T.Object3D();
  spots.forEach((s, i) => {
    o.position.copy(s.at);
    o.rotation.set(0, s.turn ?? 0, 0);
    if (s.scale instanceof T.Vector3) o.scale.copy(s.scale);
    else o.scale.setScalar(s.scale ?? 1);
    o.updateMatrix();
    m.setMatrixAt(i, o.matrix);
  });
  m.count = spots.length;
  m.castShadow = m.receiveShadow = shadow;
  m.computeBoundingSphere();
  return m;
}

interface KindSet {
  list: MapDevice[];
  near: [T.InstancedMesh, T.InstancedMesh];
  far: [T.InstancedMesh, T.InstancedMesh];
  key: string;
}

const CLOSE = 48;   /* detailed models per kind at most; the others are drawn simpler */

/**
 * All devices in a few draw calls. A device close to the camera is a detailed
 * model, further away a simple one. With `halos`, each stands in a ring of light.
 */
export class Devices {
  readonly group = new T.Group();
  readonly spots = new Map<string, Spot>();
  private sets: KindSet[] = [];
  private halos: T.InstancedMesh | null = null;
  private rings: T.InstancedMesh;
  private picks: T.InstancedMesh;
  private order: MapDevice[] = [];
  private rocks = new Map<string, { mesh: T.Mesh; time: { value: number }; light: T.PointLight }>();
  private faded: Set<string> | null = null;
  private chosen: T.Mesh;
  private next = 0;
  private dirty = true;
  private key = '';
  private look = '';

  constructor(private stage: Stage, list: MapDevice[], place: (d: MapDevice) => Spot, halos: boolean, private reach: number) {
    this.order = list;
    for (const d of list) this.spots.set(d.ip, place(d));
    const shell = new T.MeshStandardMaterial({ vertexColors: true, roughness: 0.42, metalness: 0.45 }), lit = new T.MeshBasicMaterial({ vertexColors: true });
    const near = deviceModels('near'), far = deviceModels('far');
    for (const kind of new Set(list.map((d) => d.kind))) {
      const mine = list.filter((d) => d.kind === kind), n = near[kind]!, f = far[kind]!;
      const pair = (body: T.BufferGeometry, light: T.BufferGeometry, max: number): [T.InstancedMesh, T.InstancedMesh] => {
        const a = new T.InstancedMesh(body, shell, max), b = new T.InstancedMesh(light, lit, max);
        a.castShadow = a.receiveShadow = true;
        a.frustumCulled = b.frustumCulled = false;
        a.count = b.count = 0;
        this.group.add(a, b);
        return [a, b];
      };
      this.sets.push({ list: mine, near: pair(n.body, n.light, Math.min(CLOSE, mine.length)), far: pair(f.body, f.light, mine.length), key: '-' });
    }
    if (halos) {
      this.halos = new T.InstancedMesh(new T.TorusGeometry(0.72, 0.032, 5, 28).rotateX(Math.PI / 2).translate(0, 0.05, 0), new T.MeshBasicMaterial(), list.length || 1);
      this.halos.frustumCulled = false;
      this.group.add(this.halos);
    }
    /* Cut off: the ring around the device is broken. */
    const broken = [0, 1, 2].map((i) => new T.TorusGeometry(0.86, 0.045, 5, 14, 1.5).rotateZ((i * Math.PI * 2) / 3).rotateX(Math.PI / 2).translate(0, 0.06, 0));
    const merged = new T.BufferGeometry();
    const pos: number[] = [], idx: number[] = [];
    for (const g of broken) {
      const off = pos.length / 3;
      pos.push(...g.attributes.position.array);
      idx.push(...[...g.index!.array].map((i) => i + off));
      g.dispose();
    }
    merged.setAttribute('position', new T.Float32BufferAttribute(pos, 3)).setIndex(idx);
    this.rings = new T.InstancedMesh(merged, new T.MeshBasicMaterial({ color: glow(BRAND.ash, 0.7) }), list.length || 1);
    this.rings.frustumCulled = false;
    this.group.add(this.rings);

    const hit = new T.IcosahedronGeometry(0.75, 0);
    hit.translate(0, 0.65, 0);
    this.picks = instances(hit, new T.MeshBasicMaterial(), list.map((d) => ({ at: this.spots.get(d.ip)!.at, scale: Math.max(0.8, this.spots.get(d.ip)!.size) })));
    this.picks.layers.set(2);   /* for the pointer only, never drawn */
    this.group.add(this.picks);

    this.chosen = new T.Mesh(new T.TorusGeometry(1, 0.04, 8, 60).rotateX(Math.PI / 2), new T.MeshBasicMaterial({ color: glow(BRAND.ash, 0.9) }));
    this.chosen.visible = false;
    this.group.add(this.chosen);
    this.update(list);
  }

  /** The same devices with new numbers. */
  update(list: MapDevice[]) {
    const by = new Map(list.map((d) => [d.ip, d]));
    this.order = this.order.map((d) => by.get(d.ip) ?? d);
    for (const s of this.sets) s.list = s.list.map((d) => by.get(d.ip) ?? d);
    const attackers = this.order.filter((d) => d.attack >= ATTACKING).slice(0, 12), now = new Set(attackers.map((d) => d.ip));
    for (const [ip, r] of this.rocks)
      if (!now.has(ip)) {
        this.group.remove(r.mesh, r.light);
        r.mesh.geometry.dispose();
        (r.mesh.material as T.Material).dispose();
        r.light.dispose();
        this.rocks.delete(ip);
      }
    for (const d of attackers) {
      if (this.rocks.has(d.ip)) continue;
      const s = this.spots.get(d.ip)!, { mesh, time } = emberRock(0.95 * s.size, 5);
      mesh.position.copy(s.at).y += 1.05 * s.size;
      mesh.layers.set(LIVELY);
      const light = new T.PointLight('#ff3a2a', 24, 14, 1.7);
      light.position.copy(mesh.position).add(v3(0, 0.9, 0.9));
      light.layers.enable(LIVELY);
      this.group.add(mesh, light);
      this.rocks.set(d.ip, { mesh, time, light });
    }
    let n = 0;
    const o = new T.Object3D();
    for (const d of this.order) {
      if (!d.cut) continue;
      const s = this.spots.get(d.ip)!;
      o.position.copy(s.at);
      o.scale.setScalar(s.size * 1.15);
      o.updateMatrix();
      this.rings.setMatrixAt(n++, o.matrix);
    }
    this.rings.count = n;
    this.rings.instanceMatrix.needsUpdate = true;
    /* Only what can be seen makes a new picture necessary. */
    const look = this.order.map((d) => `${lightOf(d).getHex()}${d.cut}${d.measured}`).join();
    if (look !== this.look) this.dirty = true;
    this.look = look;
  }

  /** Only these stay bright; null: all */
  show(only: Set<string> | null) {
    this.faded = only;
    this.dirty = true;
  }

  choose(ip: string) {
    const s = this.spots.get(ip);
    this.chosen.visible = Boolean(s);
    if (s) {
      this.chosen.position.copy(s.at).y += 0.05;
      this.chosen.scale.setScalar(s.size * 1.05);
    }
    this.dirty = true;
  }

  pick(ray: T.Raycaster): string {
    ray.layers.set(2);
    const hit = ray.intersectObject(this.picks, false)[0];
    return hit?.instanceId === undefined ? '' : this.order[hit.instanceId].ip;
  }

  frame(time: number, chosen: string) {
    for (const r of this.rocks.values()) {
      r.time.value = time;
      r.mesh.rotation.y = time * 0.13;
    }
    const now = performance.now();
    if (now < this.next && !this.dirty) return;
    this.next = now + 160;
    const eye = this.stage.camera.position, reach2 = this.reach ** 2;
    const plan = this.sets.map((s) => {
      const close: Array<[number, MapDevice]> = [], rest: MapDevice[] = [];
      for (const d of s.list) {
        if (this.rocks.has(d.ip)) continue;
        const q = this.spots.get(d.ip)!.at.distanceToSquared(eye);
        if (q < reach2 || d.ip === chosen) close.push([q, d]);
        else rest.push(d);
      }
      close.sort((a, b) => a[0] - b[0]);
      rest.push(...close.splice(s.near[0].instanceMatrix.count).map(([, d]) => d));
      const near = close.map(([, d]) => d).sort((a, b) => (a.ip < b.ip ? -1 : 1));
      return { s, near, rest };
    });
    const key = plan.map((p) => p.near.map((d) => d.ip).join()).join('|');
    if (!this.dirty && key === this.key) return;
    this.key = key;
    this.dirty = false;
    this.stage.changed();
    const o = new T.Object3D(), c = new T.Color();
    const write = (m: T.InstancedMesh, list: MapDevice[], color: (d: MapDevice) => T.Color) => {
      list.forEach((d, i) => {
        const s = this.spots.get(d.ip)!;
        o.position.copy(s.at);
        o.rotation.set(0, s.turn, 0);
        o.scale.setScalar(s.size);
        o.updateMatrix();
        m.setMatrixAt(i, o.matrix);
        m.setColorAt(i, c.copy(color(d)).multiplyScalar(this.faded && !this.faded.has(d.ip) ? 0.16 : 1));
      });
      m.count = list.length;
      m.instanceMatrix.needsUpdate = true;
      if (m.instanceColor) m.instanceColor.needsUpdate = true;
    };
    const shell = (d: MapDevice) => c.set(d.cut ? '#5a5a5a' : d.measured ? '#ffffff' : '#4a4a4a');
    for (const { s, near, rest } of plan) {
      write(s.near[0], near, shell);
      write(s.near[1], near, lightOf);
      write(s.far[0], rest, shell);
      write(s.far[1], rest, lightOf);
    }
    if (this.halos)
      write(this.halos, this.order.filter((d) => !d.cut), (d) => (d.attack >= SUSPICIOUS ? lightOf(d) : !d.measured ? new T.Color('#1a1a1d') : glow(BRAND.ash, Math.min(0.82, 0.3 + busyness(d) * 0.22))));
  }
}

/** A bow between two places. Cut: it ends in the middle, and the rest is ash. */
export function attackArc(from: T.Vector3, to: T.Vector3, over: T.Vector3, cut: boolean, width = 0.06) {
  const curve = new T.QuadraticBezierCurve3(from, from.clone().lerp(to, 0.5).add(over), to);
  const uniforms = { uTime: { value: 0 }, uHot: { value: new T.Color(BRAND.crimson) }, uTip: { value: new T.Color(BRAND.amber) }, uAsh: { value: new T.Color('#5a5753') }, uCut: { value: cut ? 0.5 : 0 } };
  const mat = new T.ShaderMaterial({
    uniforms, transparent: true, depthWrite: false,
    vertexShader: 'varying vec2 vAt;varying vec3 vN,vE;void main(){vAt=uv;vec4 p=modelViewMatrix*vec4(position,1.);vN=normalMatrix*normal;vE=-p.xyz;gl_Position=projectionMatrix*p;}',
    fragmentShader: `varying vec2 vAt;varying vec3 vN,vE;uniform float uTime,uCut;uniform vec3 uHot,uTip,uAsh;void main(){float x=vAt.x;
      if(uCut>0.&&x>uCut&&x<uCut+.07)discard;
      bool dead=uCut>0.&&x>=uCut+.07;
      float p=pow(fract(x*3.-uTime*.9),6.);
      vec3 c=dead?uAsh*.55:mix(uHot,uTip,p*.7)*(2.*(.55+p*1.6));
      if(uCut>0.&&!dead)c+=uTip*4.*smoothstep(.05,.0,uCut-x);
      float soft=smoothstep(.0,.55,abs(dot(normalize(vN),normalize(vE))));   /* no hard edge */
      gl_FragColor=vec4(c,(dead?.75:.96)*soft);}`,
  });
  const mesh = new T.Mesh(new T.TubeGeometry(curve, 90, width, 6), mat);
  mesh.renderOrder = 5;
  mesh.layers.set(LIVELY);
  return { mesh, time: uniforms.uTime };
}

export interface Stream {
  path: T.Vector3[];
  /** units per second */
  speed: number;
  back: boolean;
  color: string;
  power: number;
}

/** Sparks that run along paths. Each stands for the traffic of a real device; the busier, the faster. */
export class Streams {
  readonly mesh: T.Points;
  private at: Float32Array;
  private runs: Array<Stream & { lengths: number[]; start: number }>;

  constructor(list: Stream[], size: number) {
    this.runs = list.map((s, i) => {
      const lengths = [0];
      for (let k = 1; k < s.path.length; k++) lengths[k] = lengths[k - 1] + s.path[k].distanceTo(s.path[k - 1]);
      return { ...s, lengths, start: (i * 0.618) % 1 };
    });
    this.at = new Float32Array(list.length * 3);
    const rgb = new Float32Array(list.length * 3);
    list.forEach((s, i) => glow(s.color, s.power).toArray(rgb, i * 3));
    const g = new T.BufferGeometry();
    g.setAttribute('position', new T.BufferAttribute(this.at, 3));
    g.setAttribute('color', new T.BufferAttribute(rgb, 3));
    this.mesh = new T.Points(g, new T.PointsMaterial({ size, vertexColors: true, map: softDot(), transparent: true, depthWrite: false, blending: T.AdditiveBlending }));
    this.mesh.frustumCulled = false;
    this.mesh.layers.set(LIVELY);
    this.frame(0);
  }

  frame(time: number) {
    this.runs.forEach((s, i) => {
      const all = s.lengths[s.lengths.length - 1] || 1;
      let x = ((s.start + (time * s.speed) / all) % 1) * all;
      if (s.back) x = all - x;
      let k = 1;
      while (k < s.lengths.length - 1 && s.lengths[k] < x) k++;
      const u = (x - s.lengths[k - 1]) / (s.lengths[k] - s.lengths[k - 1] || 1), a = s.path[k - 1], b = s.path[k];
      this.at[i * 3] = a.x + (b.x - a.x) * u;
      this.at[i * 3 + 1] = a.y + (b.y - a.y) * u;
      this.at[i * 3 + 2] = a.z + (b.z - a.z) * u;
    });
    this.mesh.geometry.attributes.position.needsUpdate = true;
  }
}

function softDot(): T.Texture {
  const c = document.createElement('canvas');
  c.width = c.height = 32;
  const x = c.getContext('2d')!, g = x.createRadialGradient(16, 16, 0, 16, 16, 16);
  g.addColorStop(0, '#fff');
  g.addColorStop(0.4, '#ffffffcc');
  g.addColorStop(1, '#fff0');
  x.fillStyle = g;
  x.fillRect(0, 0, 32, 32);
  return new T.CanvasTexture(c);
}

/** How many sparks a device sends, and how fast they are. */
export function streamOf(d: MapDevice): { count: number; speed: number; color: string; power: number } {
  const mbit = (d.traffic * 8) / 1e6, warm = d.attack >= SUSPICIOUS;
  return { count: mbit > 20 ? 3 : mbit > 4 ? 2 : 1, speed: 2.2 + Math.min(12, Math.log10(1 + mbit) * 3.2 + Math.log10(1 + d.traffic) * 0.5), color: warm ? BRAND.amber : BRAND.ash, power: warm ? 2.5 : 1.35 };
}

/** The same text gives the same number, so nothing changes its place by chance. */
export function hash(text: string): number {
  let h = 2166136261;
  for (let i = 0; i < text.length; i++) h = Math.imul(h ^ text.charCodeAt(i), 16777619);
  return h >>> 0;
}

/** Gives every device one of `n` places that hardly change when others come and go. */
export function seats(list: MapDevice[], n: number): Map<string, number> {
  const taken = new Set<number>(), out = new Map<string, number>();
  for (const d of [...list].sort((a, b) => (a.id < b.id ? -1 : 1))) {
    let k = hash(d.id) % n;
    while (taken.has(k)) k = (k + 1) % n;
    taken.add(k);
    out.set(d.ip, k);
  }
  return out;
}
