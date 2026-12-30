/*
 * Everything that connects two places on the map is a cable that lies on the
 * ground or stands in the shaft, with round corners. Nothing hangs in the air.
 */
import * as T from 'three';
import { SUSPICIOUS } from '../lib/device';
import { BRAND } from './deviceModels';
import type { MapDevice } from './parts';
import { LIVELY } from './scenePass';
import { PIXEL, glow, v3 } from './stage';

/** The same way with rounded corners, and without points that lie on one another. */
export function rounded(way: T.Vector3[], radius: number): T.Vector3[] {
  const p = way.filter((a, i) => !i || a.distanceTo(way[i - 1]) > 0.02);
  if (p.length < 3) return p;
  const out = [p[0]];
  for (let i = 1; i < p.length - 1; i++) {
    const a = p[i - 1].clone().sub(p[i]), b = p[i + 1].clone().sub(p[i]), la = a.length(), lb = b.length();
    if (a.angleTo(b) > 2.9) {
      out.push(p[i]);
      continue;
    }
    const r = Math.min(radius, la * 0.48, lb * 0.48), from = p[i].clone().addScaledVector(a, r / la), to = p[i].clone().addScaledVector(b, r / lb);
    const bend = new T.QuadraticBezierCurve3(from, p[i], to);
    for (let k = 0; k <= 4; k++) out.push(bend.getPoint(k / 4));
  }
  out.push(p[p.length - 1]);
  return out;
}

/** The same way, moved to the right by `by`: lines that share a way run side by side, like lanes. */
export function beside(way: T.Vector3[], by: number): T.Vector3[] {
  if (!by) return way;
  let right = v3(1, 0, 0);
  const sides = way.map((_, i) => {
    const d = way[Math.min(way.length - 1, i + 1)].clone().sub(way[Math.max(0, i - 1)]).setY(0);
    if (d.length() > 0.05) right = v3(-d.z, 0, d.x).normalize();
    return right.clone();
  });
  return way.map((p, i) => p.clone().addScaledVector(sides[i], by));
}

/** Without the first `a` and the last `b` units: a cable begins at the edge of a device, not in it. */
export function trimmed(way: T.Vector3[], a: number, b: number): T.Vector3[] {
  const all = lengthOf(way);
  if (all < (a + b) * 1.5) return way;
  let run = 0;
  const out = [along(way, a)[0]];
  way.forEach((p, i) => {
    if (i) run += p.distanceTo(way[i - 1]);
    if (run > a && run < all - b) out.push(p);
  });
  return [...out, along(way, all - b)[0]];
}

export function lengthOf(way: T.Vector3[]): number {
  return way.reduce((n, p, i) => (i ? n + p.distanceTo(way[i - 1]) : 0), 0);
}

/** The place `at` units along the way, and the direction there. */
export function along(way: T.Vector3[], at: number): [T.Vector3, T.Vector3] {
  for (let i = 1; i < way.length; i++) {
    const d = way[i].distanceTo(way[i - 1]);
    if (at <= d || i === way.length - 1) return [way[i - 1].clone().lerp(way[i], Math.min(1, at / (d || 1))), way[i].clone().sub(way[i - 1]).normalize()];
    at -= d;
  }
  return [way[0].clone(), v3(0, 0, 1)];
}

/** Collects tubes around ways into one geometry. `aRun` is the distance from the start in units. */
class Tubes {
  private at: number[] = [];
  private normal: number[] = [];
  private run: number[] = [];
  private index: number[] = [];

  add(way: T.Vector3[], radius: number, sides: number): [first: number, count: number] {
    const first = this.run.length, side = v3(), up = v3(), n = v3();
    let run = 0;
    way.forEach((p, i) => {
      const a = way[Math.max(0, i - 1)], b = way[Math.min(way.length - 1, i + 1)], dir = b.clone().sub(a).normalize();
      if (!i) side.crossVectors(Math.abs(dir.y) > 0.9 ? v3(0, 0, 1) : v3(0, 1, 0), dir).normalize();
      side.addScaledVector(dir, -side.dot(dir)).normalize();   /* turned as little as possible */
      up.crossVectors(dir, side);
      if (i) run += p.distanceTo(way[i - 1]);
      for (let k = 0; k <= sides; k++) {
        const t = (k / sides) * Math.PI * 2;
        n.copy(side).multiplyScalar(Math.cos(t)).addScaledVector(up, Math.sin(t));
        this.normal.push(n.x, n.y, n.z);
        this.at.push(p.x + n.x * radius, p.y + n.y * radius, p.z + n.z * radius);
        this.run.push(run);
      }
      if (i)
        for (let k = 0; k < sides; k++) {
          const c = first + i * (sides + 1) + k, d = c - sides - 1;
          this.index.push(d, c, d + 1, c, c + 1, d + 1);
        }
    });
    return [first, this.run.length - first];
  }

  done(): T.BufferGeometry {
    const g = new T.BufferGeometry();
    g.setAttribute('position', new T.Float32BufferAttribute(this.at, 3));
    g.setAttribute('normal', new T.Float32BufferAttribute(this.normal, 3));
    g.setAttribute('aRun', new T.Float32BufferAttribute(this.run, 1));
    g.setIndex(this.index);
    return g;
  }
}

export interface Cable {
  key: string;
  way: T.Vector3[];
}

/** What runs through a cable; rates in bytes per second. */
export interface Load {
  out: number;
  in: number;
  warm: boolean;
  dead: boolean;
}

export const loadOf = (d: MapDevice): Load => ({ out: d.sends, in: d.gets, warm: d.attack >= SUSPICIOUS, dead: d.cut || !d.measured });

/* 0 = nothing, then in steps up to 1, so that packets do not change their pace all the time */
const level = (rate: number) => (rate <= 0 ? 0 : Math.min(1, 0.25 + Math.round(Math.log10(1 + (rate * 8) / 1e3) * 2) / 12));

/**
 * All cables of a view in two draw calls: the cable itself, which stands still, and
 * the packets that run through it. Both ways: what the device sends towards the
 * router, what it receives towards the device. The more traffic, the more packets.
 */
export class Cables {
  readonly group = new T.Group();
  private parts: Array<{ key: string; first: number; count: number }> = [];
  private rate: T.BufferAttribute;
  private tone: T.BufferAttribute;
  private base: T.BufferAttribute;
  private time = { value: 0 };
  private packets: T.Mesh;
  private look = '';

  constructor(list: Cable[], radius: number, private bright = 1.25) {
    const tubes = new Tubes();
    for (const c of list) {
      const [first, count] = tubes.add(rounded(c.way, radius * 14), radius, 5);
      this.parts.push({ key: c.key, first, count });
    }
    const g = tubes.done(), n = g.attributes.position.count;
    g.setAttribute('color', (this.base = new T.BufferAttribute(new Float32Array(n * 3), 3)));
    g.setAttribute('aRate', (this.rate = new T.BufferAttribute(new Float32Array(n * 3), 3)));
    g.setAttribute('aTone', (this.tone = new T.BufferAttribute(new Float32Array(n * 3), 3)));
    const cable = new T.Mesh(g, new T.MeshBasicMaterial({ vertexColors: true }));
    this.packets = new T.Mesh(
      g,
      new T.ShaderMaterial({
        uniforms: { uTime: this.time, uSize: { value: radius }, uPixel: PIXEL }, transparent: true, depthWrite: false, blending: T.AdditiveBlending,
        vertexShader: `attribute float aRun;attribute vec3 aRate,aTone;uniform float uTime,uSize,uPixel;varying float vRun;varying vec3 vRate,vTone,vN,vE;
          void main(){vRun=aRun;vRate=aRate;vTone=aTone;vec4 p=modelViewMatrix*vec4(position,1.);p.xyz+=normalize(normalMatrix*normal)*(max(uSize*1.9,-p.z*uPixel*1.3)-uSize);vN=normalMatrix*normal;vE=-p.xyz;gl_Position=projectionMatrix*p;}`,
        fragmentShader: `uniform float uTime;varying float vRun;varying vec3 vRate,vTone,vN,vE;
          /* a packet: a round head and a short tail behind it */
          float pack(float run,float rate,float seed){if(rate<.01)return 0.;float gap=mix(13.,4.5,rate),f=fract(uTime*mix(2.6,6.,rate)/gap-run/gap+seed)*gap;return smoothstep(0.,.12,f)*exp(-f*1.9);}
          void main(){float a=pack(vRun,vRate.x,vRate.z)+pack(-vRun,vRate.y,vRate.z+.37);if(a<.02)discard;
          float soft=smoothstep(.0,.6,abs(dot(normalize(vN),normalize(vE))));gl_FragColor=vec4(vTone*min(a,1.2),soft);}`,
      }),
    );
    this.packets.layers.set(LIVELY);
    this.packets.renderOrder = 3;
    cable.frustumCulled = this.packets.frustumCulled = false;
    this.group.add(cable, this.packets);
  }

  /** True when the cables themselves look different now. */
  load(of: (key: string) => Load | undefined): boolean {
    const base = new T.Color(), tone = new T.Color();
    let look = '';
    this.parts.forEach((p, i) => {
      const l = of(p.key), warm = l?.warm ?? false, dead = l?.dead ?? true;
      base.set(warm ? BRAND.amber : BRAND.ash).multiplyScalar(dead ? 0.05 : warm ? 0.3 : 0.17);
      tone.copy(glow(warm ? BRAND.amber : BRAND.ash, warm ? 1.7 : this.bright));
      look += warm ? 'w' : dead ? 'd' : '-';
      const out = dead ? 0 : level(l!.out), back = dead ? 0 : level(l!.in), seed = (i * 0.618) % 1;
      for (let k = p.first; k < p.first + p.count; k++) {
        this.base.setXYZ(k, base.r, base.g, base.b);
        this.tone.setXYZ(k, tone.r, tone.g, tone.b);
        this.rate.setXYZ(k, out, back, seed);
      }
    });
    this.tone.needsUpdate = this.rate.needsUpdate = true;
    if (look === this.look) return false;
    this.look = look;
    this.base.needsUpdate = true;
    return true;
  }

  show(packets: boolean) {
    this.packets.visible = packets;
  }

  frame(time: number) {
    this.time.value = time;
  }
}

/**
 * One line from start to end with an arrow at the end. `stop`: how far from the
 * start it was cut. Up to there it is alive; a shutter marks the place; from there on
 * a broken line shows where it wanted to go.
 */
export class Line {
  readonly group = new T.Group();
  readonly time = { value: 0 };

  constructor(way: T.Vector3[], o: { color: string; radius: number; glow?: number; stop?: number; arrow?: boolean; pulse?: string }) {
    const pts = rounded(way, o.radius * 10), all = lengthOf(pts), tubes = new Tubes();
    if (pts.length < 2 || all < 0.2) return;
    tubes.add(pts, o.radius, 7);
    const g = tubes.done(), stop = o.stop === undefined ? 1e6 : Math.min(o.stop, all * 0.7), dull = new T.Color(BRAND.ash).lerp(new T.Color(o.color), 0.5).multiplyScalar(0.6);
    /* The line itself stands still, so it is drawn with the sharp picture. */
    const base = (behind: boolean) =>
      new T.ShaderMaterial({
        uniforms: { uHot: { value: glow(o.color, o.glow ?? 1) }, uDull: { value: dull }, uStop: { value: stop }, uDash: { value: o.radius * 9 }, uVeil: { value: behind ? 0.28 : 1 } },
        transparent: behind, depthWrite: !behind, depthFunc: behind ? T.GreaterDepth : T.LessEqualDepth,
        vertexShader: 'attribute float aRun;varying float vRun;void main(){vRun=aRun;gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.);}',
        fragmentShader: 'uniform float uStop,uDash,uVeil;uniform vec3 uHot,uDull;varying float vRun;void main(){bool gone=vRun>uStop;if(gone&&fract(vRun/uDash)>.58)discard;gl_FragColor=vec4(gone?uDull:uHot,uVeil);}',
      });
    /* Where something stands in front, the line shines through a little, so that it stays one line. */
    const front = new T.Mesh(g, base(false)), behind = new T.Mesh(g, base(true));
    behind.renderOrder = 4;
    this.group.add(front, behind);

    if (o.pulse) {
      const pulse = new T.Mesh(
        g,
        new T.ShaderMaterial({
          uniforms: { uTime: this.time, uTip: { value: glow(o.pulse, 1.9) }, uStop: { value: stop }, uSize: { value: o.radius }, uPixel: PIXEL },
          transparent: true, depthWrite: false, blending: T.AdditiveBlending,
          vertexShader: 'attribute float aRun;uniform float uSize,uPixel;varying float vRun;varying vec3 vN,vE;void main(){vRun=aRun;vec4 p=modelViewMatrix*vec4(position,1.);p.xyz+=normalize(normalMatrix*normal)*(max(uSize*1.35,-p.z*uPixel*1.3)-uSize);vN=normalMatrix*normal;vE=-p.xyz;gl_Position=projectionMatrix*p;}',
          fragmentShader: `uniform float uTime,uStop;uniform vec3 uTip;varying float vRun;varying vec3 vN,vE;
            void main(){if(vRun>uStop)discard;float f=fract(uTime*.75-vRun/6.5)*6.5,p=smoothstep(0.,.18,f)*exp(-f*1.15);if(p<.02)discard;
            gl_FragColor=vec4(uTip*p,smoothstep(.0,.55,abs(dot(normalize(vN),normalize(vE)))));}`,
        }),
      );
      pulse.renderOrder = 5;
      pulse.layers.set(LIVELY);
      this.group.add(pulse);
    }

    if (o.arrow) {
      const size = o.radius * 3.4, [at, dir] = along(pts, all - size), cone = new T.Mesh(new T.ConeGeometry(size, size * 2.4, 14), new T.MeshBasicMaterial({ color: o.stop === undefined ? glow(o.color, 1.3) : dull }));
      cone.position.copy(at);
      cone.quaternion.setFromUnitVectors(v3(0, 1, 0), dir);
      this.group.add(cone);
    }
    if (o.stop !== undefined) {
      /* a shutter across the line */
      const [at, dir] = along(pts, stop), wide = o.radius * 11, gate = new T.Group();
      const plate = new T.Mesh(new T.BoxGeometry(wide, wide * 0.8, o.radius * 0.9), new T.MeshBasicMaterial({ color: glow(BRAND.ash, 0.85) }));
      const slot = new T.Mesh(new T.BoxGeometry(wide * 0.74, wide * 0.17, o.radius * 1.3), new T.MeshBasicMaterial({ color: '#0A0A0C' }));
      gate.add(plate, slot);
      gate.position.copy(at);
      gate.quaternion.setFromUnitVectors(v3(0, 0, 1), dir);
      gate.position.y += dir.y ** 2 < 0.5 ? wide * 0.3 : 0;
      this.group.add(gate);
    }
  }
}
