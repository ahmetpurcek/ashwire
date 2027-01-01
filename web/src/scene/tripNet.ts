/*
 * The trip wires of the sign-in page. Two steel rings, wires laced between them
 * like the zigzag of the mark, an ember in the middle. Whoever touches a wire
 * pulls it like a string; where it was touched a signal runs to the ring, down a
 * spoke and into the ember. It shows what the person here does, and nothing of the
 * network: nobody has signed in yet.
 */
import * as T from 'three';
import { BRAND, emberRock } from './deviceModels';
import { metal } from './parts';
import { PIXEL, calmMotion, glow, v3, type Lens, type Stage } from './stage';
import { wetFloor } from './wetFloor';

/** Where the card is too slow for a mirror: the light of the ember on dark ground, which fades into the night. */
function plainFloor(y: number, heat: { value: number }): T.Mesh {
  const m = new T.Mesh(
    new T.CircleGeometry(60, 48).rotateX(-Math.PI / 2),
    new T.ShaderMaterial({
      uniforms: { uHeat: heat },
      vertexShader: 'varying vec2 vAt;void main(){vAt=position.xz;gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.);}',
      fragmentShader: `varying vec2 vAt;uniform float uHeat;
        float h(vec2 p){return fract(sin(dot(p,vec2(12.9,78.2)))*43758.5);}
        void main(){float d=length(vAt),near=exp(-d*d*.035),far=exp(-d*d*.0045);
          vec3 c=vec3(.0030,.0030,.0037)+vec3(.032,.0105,.0045)*near*(.5+.5*uHeat)+vec3(.0085,.0056,.0046)*far;
          gl_FragColor=vec4(c*(.97+.06*h(floor(vAt*90.))),1.);}`,
    }),
  );
  m.position.y = y;
  return m;
}

const RING = 3.15, HALF = 3.5, TWIST = 2.05;   /* radius and half height of the rings, turn of a wire on its way up */
const GAP = 0.075;     /* one family of wires hangs this far outside the ring line, the other this far inside: taut wires pass each other and never run through one another */
const PAIRS = 32, SPOKES = 7, WIRES = PAIRS * 2, ALL = WIRES + SPOKES * 2;
const ROCK = 0.92, INNER = Math.hypot(RING, HALF) + 0.12, OUTER = INNER + 0.5;
const RUN = 1.5;       /* a signal crosses a whole wire in 1/RUN seconds */
const REACH = 0.62;    /* so far a wire follows the cursor before it slips off */
const SWING = Math.PI * 2 * 5.5;

export type Mood = 'rest' | 'busy' | 'refused' | 'open';

export const netLens: Lens = {
  fov: 27, look: v3(0, -0.75, 0), fog: 0.004, exposure: 1.05, light: 0.62, bloom: [0.34, 0.62, 0.95],
  from: () => ({ way: v3(0, 0.1, 1), width: OUTER * 2 + 1.6, height: OUTER * 2 + 3.1 }),
};

/** Both ends of every wire: first the two crossing families, then the spokes from the rings to the ember. */
export function netWires(): Array<[T.Vector3, T.Vector3]> {
  const on = (a: number, y: number, r = RING) => v3(Math.cos(a) * r, y, Math.sin(a) * r), out: Array<[T.Vector3, T.Vector3]> = [];
  for (const way of [1, -1]) for (let i = 0; i < PAIRS; i++) {
    const a = ((i + (way < 0 ? 0.5 : 0)) / PAIRS) * Math.PI * 2;
    out.push([on(a - (way * TWIST) / 2, -HALF, RING + way * GAP), on(a + (way * TWIST) / 2, HALF, RING + way * GAP)]);
  }
  for (const y of [-HALF, HALF]) for (let i = 0; i < SPOKES; i++) {
    const a = ((i + (y > 0 ? 0.5 : 0)) / SPOKES) * Math.PI * 2, end = on(a, y);
    out.push([end, end.clone().normalize().multiplyScalar(ROCK)]);
  }
  return out;
}

class Wires {
  readonly mesh: T.Mesh;
  readonly ends = netWires();
  readonly time = { value: 0 };
  private pull: T.InstancedBufferAttribute;   /* how far it is pulled aside, and where */
  private sign: T.InstancedBufferAttribute;   /* when its signal started, how bright it is, whether it is held */

  constructor() {
    const LONG = 40, SIDES = 7, at: number[] = [], index: number[] = [];
    for (let i = 0; i <= LONG; i++) for (let k = 0; k <= SIDES; k++) at.push(Math.cos((k / SIDES) * Math.PI * 2), Math.sin((k / SIDES) * Math.PI * 2), i / LONG);
    for (let i = 0; i < LONG; i++) for (let k = 0; k < SIDES; k++) {
      const a = i * (SIDES + 1) + k, b = a + SIDES + 1;
      index.push(a, a + 1, b, a + 1, b + 1, b);
    }
    const g = new T.InstancedBufferGeometry(), per = (n: number, live = false) => {
      const a = new T.InstancedBufferAttribute(new Float32Array(ALL * n), n);
      if (live) a.setUsage(T.DynamicDrawUsage);
      return a;
    };
    g.setIndex(index);
    g.setAttribute('position', new T.Float32BufferAttribute(at, 3));
    g.setAttribute('normal', new T.Float32BufferAttribute(at, 3));
    const a = per(3), b = per(3), thick = per(1);
    this.pull = per(4, true);
    this.sign = per(3, true);
    this.ends.forEach(([p, q], i) => {
      a.setXYZ(i, p.x, p.y, p.z);
      b.setXYZ(i, q.x, q.y, q.z);
      thick.setX(i, i < WIRES ? 0.024 : 0.015);
      this.pull.setW(i, 0.5);
      this.sign.setX(i, -99);
    });
    for (const [name, x] of Object.entries({ aFrom: a, aTo: b, aThick: thick, aPull: this.pull, aSign: this.sign })) g.setAttribute(name, x);
    g.instanceCount = ALL;

    const m = new T.MeshStandardMaterial({ color: '#8f8b85', metalness: 0.9, roughness: 0.3 });
    m.onBeforeCompile = (s) => {
      Object.assign(s.uniforms, { uTime: this.time, uPixel: PIXEL });
      s.vertexShader = s.vertexShader
        .replace('#include <common>', `#include <common>
          attribute vec3 aFrom,aTo,aSign;attribute vec4 aPull;attribute float aThick;uniform float uPixel;varying vec4 vSign;varying float vRun,vDeep;`)
        .replace('#include <beginnormal_vertex>', `
          vec3 along=normalize(aTo-aFrom),one=normalize(cross(along,abs(along.y)>.95?vec3(1.,0.,0.):vec3(0.,1.,0.))),two=cross(along,one);
          vec3 objectNormal=position.x*one+position.y*two;`)
        .replace('#include <begin_vertex>', `
          float t=position.z,s=aPull.w,tent=t<s?t/s:(1.-t)/(1.-s);
          vec3 transformed=mix(aFrom,aTo,t)+aPull.xyz*mix(sin(3.14159*t),tent,aSign.z);
          float thick=max(aThick,uPixel*.75*-(modelViewMatrix*vec4(transformed,1.)).z);
          transformed+=objectNormal*thick;
          vDeep=(modelViewMatrix*vec4(0.,0.,0.,1.)).z-(modelViewMatrix*vec4(transformed,1.)).z;
          vRun=t;vSign=vec4(aSign,s);`);
      s.fragmentShader = s.fragmentShader
        .replace('#include <common>', '#include <common>\nvarying vec4 vSign;varying float vRun,vDeep;uniform float uTime;')
        /* the far side of the net lies in the dark, so that the near side reads as one clean net */
        .replace('#include <color_fragment>', '#include <color_fragment>\ndiffuseColor.rgb*=mix(1.,.1,smoothstep(-.6,.9,vDeep));')
        .replace('#include <emissivemap_fragment>', `
          float away=abs(vRun-vSign.w),front=(uTime-vSign.x)*${RUN.toFixed(2)},gap=front-away;
          float lit=front<0.?0.:exp(-pow(gap*18.,2.))*2.6+step(0.,gap)*exp(-gap*5.)*.4;
          lit*=vSign.y*exp(-max(front,0.)*.55);
          totalEmissiveRadiance+=vec3(1.,.19,.035)*lit+vec3(1.,.25,.05)*vSign.z*exp(-pow(away*13.,2.))*1.6;`);
    };
    this.mesh = new T.Mesh(g, m);
    this.mesh.frustumCulled = false;
  }

  put(i: number, x: T.Vector3, at: number, held: number) {
    this.pull.setXYZW(i, x.x, x.y, x.z, at);
    this.sign.setZ(i, held);
    this.pull.needsUpdate = this.sign.needsUpdate = true;
  }

  signal(i: number, start: number, power: number) {
    this.sign.setX(i, start);
    this.sign.setY(i, power);
    this.sign.needsUpdate = true;
  }
}

interface Str {
  at: number;
  x: T.Vector3;
  v: T.Vector3;
  held: boolean;
  /** 1: the pointed shape of a pulled string, 0: the round one of a swinging string */
  tip: number;
  side: number;
  still: boolean;
}

export class TripNet {
  private yaw = new T.Group();
  private pitch = new T.Group();
  private wires = new Wires();
  private strings: Str[] = Array.from({ length: WIRES }, () => ({ at: 0.5, x: v3(), v: v3(), held: false, tip: 0, side: 0, still: true }));
  private rock = emberRock(ROCK, 5, ['1.0,.15,.03', '1.1,.44,.05'], '#1d1b1a');
  private light = new T.PointLight(BRAND.kor, 20, 26, 1.7);
  private due: Array<{ at: number; run: () => void }> = [];
  private now = 0;
  private heat = 0.2;
  private flare = 0;
  private nextBusy = 0;
  private count = 0;
  private mood: Mood = 'rest';
  private leftAt = 0;
  /* the pointer: where, whether it is over the scene, whether it turns it */
  private at = new T.Vector2(9, 9);
  private over = false;
  private dragging = false;
  private touch = false;
  private lean = new T.Vector2();
  private leanTo = new T.Vector2();
  private turn = 0.5;
  private tilt = 0.2;
  private speed = new T.Vector2();
  private zoom = 1;
  private zoomTo = 1;
  private ray = new T.Raycaster();
  private stop: () => void;

  /** `base`: how warm the ember is while nothing happens, 0 to 1. */
  constructor(private stage: Stage, private base: number) {
    const steel = metal(), st = stage, s = st.scene;
    st.setLens(netLens);
    st.controls.enabled = false;
    s.add(this.yaw);
    this.yaw.add(this.pitch);
    this.pitch.add(this.wires.mesh, this.rock.mesh);

    const ring = (r: number, w: number, into: T.Object3D, flat: boolean, y = 0) => {
      const g = new T.Mesh(new T.TorusGeometry(r, w, 16, 160), steel);
      if (flat) g.rotation.x = Math.PI / 2;
      g.position.y = y;
      into.add(g);
      return g;
    };
    /* the net hangs in two rings that turn in one another: up and down in the inner, left and right in the outer */
    ring(INNER, 0.07, this.pitch, false);
    ring(OUTER, 0.115, this.yaw, false);
    const pegs: T.Matrix4[] = [], o = new T.Object3D();
    for (const y of [-HALF, HALF]) {
      ring(RING, 0.1, this.pitch, true, y);
      const lamp = new T.Mesh(new T.TorusGeometry(RING - 0.13, 0.014, 6, 160).rotateX(Math.PI / 2), new T.MeshBasicMaterial({ color: glow(BRAND.warm, 1.1) }));
      lamp.position.y = y;
      this.pitch.add(lamp);
    }
    for (const [p, q] of this.wires.ends.slice(0, WIRES)) for (const [end, other] of [[p, q], [q, p]]) {
      o.position.copy(end);
      o.quaternion.setFromUnitVectors(v3(0, 1, 0), other.clone().sub(end).normalize());
      o.updateMatrix();
      pegs.push(o.matrix.clone());
    }
    const peg = new T.InstancedMesh(new T.CylinderGeometry(0.038, 0.052, 0.34, 10), steel, pegs.length);
    pegs.forEach((m, i) => peg.setMatrixAt(i, m));
    this.pitch.add(peg);
    for (const x of [-1, 1]) {
      const pin = new T.Mesh(new T.CylinderGeometry(0.1, 0.1, OUTER - INNER + 0.3, 20).rotateZ(Math.PI / 2), steel);
      pin.position.x = x * (INNER + OUTER) / 2;
      this.yaw.add(pin);
    }
    /* the foot */
    const foot = new T.Group();
    for (const [a, b, h, y] of [[0.24, 0.34, 0.7, -OUTER - 0.3], [1.1, 1.5, 0.26, -OUTER - 0.72], [2.1, 2.3, 0.2, -OUTER - 0.95]]) {
      const m = new T.Mesh(new T.CylinderGeometry(a, b, h, 80), steel);
      m.position.y = y;
      foot.add(m);
    }
    const line = new T.Mesh(new T.TorusGeometry(2.12, 0.02, 6, 120).rotateX(Math.PI / 2), new T.MeshBasicMaterial({ color: glow(BRAND.warm, 1.2) }));
    line.position.y = -OUTER - 0.84;
    foot.add(line);
    s.add(foot, st.rich ? wetFloor(st, 90, 17, -OUTER - 1.05) : plainFloor(-OUTER - 1.05, this.rock.heat));

    const key = new T.DirectionalLight(BRAND.ash, 2.1);
    key.position.set(-7, 9, 8);
    this.pitch.add(this.light);
    s.add(key, new T.HemisphereLight(BRAND.ash, '#1b1b1f', 0.45));

    this.stop = this.listen();
    st.onFrame = (_, dt) => this.frame(dt);
    const [p, l] = st.homeView(false);
    st.jump(p, l);
  }

  /** The pointer is followed on the whole page, so that the net also looks at somebody who types. */
  private listen() {
    const el = this.stage.renderer.domElement;
    let last = new T.Vector2(), id = -1;
    const move = (e: PointerEvent) => {
      const b = el.getBoundingClientRect(), x = ((e.clientX - b.left) / b.width) * 2 - 1, y = 1 - ((e.clientY - b.top) / b.height) * 2;
      this.at.set(x, y);
      this.leanTo.set(x, y);
      this.over = e.target === el;
      if (e.pointerId !== id) return;
      this.speed.set(e.clientX - last.x, e.clientY - last.y).multiplyScalar(0.0052);
      this.turn += this.speed.x;
      this.tilt = T.MathUtils.clamp(this.tilt + this.speed.y, -1.35, 1.35);
      last.set(e.clientX, e.clientY);
    };
    const down = (e: PointerEvent) => {
      if (id >= 0) return;
      id = e.pointerId;
      this.dragging = true;
      this.touch = e.pointerType === 'touch';
      last.set(e.clientX, e.clientY);
      this.speed.set(0, 0);
      el.setPointerCapture(id);
      el.dataset.dragging = 'true';
    };
    const up = (e: PointerEvent) => {
      if (e.pointerId !== id) return;
      id = -1;
      this.dragging = false;
      if (e.pointerType === 'touch') this.over = false;
      delete el.dataset.dragging;
    };
    const wheel = (e: WheelEvent) => {
      e.preventDefault();
      this.zoomTo = T.MathUtils.clamp(this.zoomTo * Math.exp(e.deltaY * 0.0009), 0.55, 1.3);
    };
    const gone = () => {
      this.over = false;
      this.leanTo.set(0, 0);
    };
    window.addEventListener('pointermove', move);
    document.documentElement.addEventListener('pointerleave', gone);
    el.addEventListener('pointerdown', down);
    window.addEventListener('pointerup', up);
    window.addEventListener('pointercancel', up);
    el.addEventListener('wheel', wheel, { passive: false });
    return () => {
      window.removeEventListener('pointermove', move);
      document.documentElement.removeEventListener('pointerleave', gone);
      window.removeEventListener('pointerup', up);
      window.removeEventListener('pointercancel', up);
    };
  }

  setBase(warmth: number) {
    this.base = warmth;
  }

  setMood(m: Mood) {
    if (m === this.mood) return;
    this.mood = m;
    if (m === 'open') this.leftAt = this.now;
    if (m === 'refused' && !calmMotion()) {
      /* the wires go slack and swing back */
      this.heat = this.flare = 0;
      this.due = [];
      this.strings.forEach((s, i) => {
        s.still = false;
        s.held = false;
        s.at = 0.5;
        s.v.set(Math.sin(i * 2.4), -1.3, Math.cos(i * 2.4)).multiplyScalar(6);
      });
    }
  }

  /** A key was pressed: a signal from the next wire, all around the ring. */
  knock() {
    if (calmMotion()) return;
    const i = (this.count++ * 17) % WIRES;
    this.touchAt(i, i % 2 ? 0.02 : 0.98, 0.85);
  }

  /** A signal from `at` on wire `i` both ways to the rings, and from there to the ember. */
  private touchAt(i: number, at: number, power: number) {
    this.strings[i].at = at;
    this.wires.signal(i, this.now, power);
    for (const top of [0, 1]) {
      const end = this.wires.ends[i][top], arrive = this.now + (top ? 1 - at : at) / RUN;
      let near = WIRES + top * SPOKES;
      for (let k = near; k < WIRES + (top + 1) * SPOKES; k++) if (this.wires.ends[k][0].distanceTo(end) < this.wires.ends[near][0].distanceTo(end)) near = k;
      const from = this.wires.ends[near];
      this.due.push({ at: arrive, run: () => {
        this.wires.put(near, v3(), 0.001, 0);
        this.wires.signal(near, this.now, power);
      } }, { at: arrive + from[0].distanceTo(from[1]) / (4 * RUN), run: () => (this.flare = Math.min(2.2, this.flare + 0.42 * power)) });
    }
  }

  /** The wires the cursor crosses stick to it, are pulled aside, and slip off. */
  private feel() {
    const feeling = this.over && (!this.dragging || this.touch) && this.mood !== 'open' && !calmMotion();
    this.ray.setFromCamera(this.at, this.stage.camera);
    const back = this.pitch.matrixWorld.clone().invert(), o = this.ray.ray.origin.clone().applyMatrix4(back), d = this.ray.ray.direction.clone().transformDirection(back);
    const n = v3(), rest = v3(), to = v3(), w = v3();
    let held = this.strings.filter((s) => s.held).length;
    this.strings.forEach((s, i) => {
      const [p, q] = this.wires.ends[i];
      n.subVectors(q, p);
      const long = n.length();
      n.divideScalar(long);
      /* nearest places of the wire and of the line under the cursor */
      w.subVectors(p, o);
      const b = n.dot(d), wn = w.dot(n), wd = w.dot(d), k = 1 - b * b, along = k > 1e-4 ? (b * wd - wn) / k / long : 0.5;
      rest.copy(p).addScaledVector(n, along * long);
      to.copy(o).addScaledVector(d, rest.clone().sub(o).dot(d)).sub(rest);
      const side = Math.sign(to.dot(w.crossVectors(n, d))), on = along > 0.05 && along < 0.95;
      if (s.held) {
        if (!feeling || !on || to.length() > REACH) {
          s.held = false;
          if (feeling) this.touchAt(i, T.MathUtils.clamp(s.at, 0.05, 0.95), 1);
        } else {
          s.at += (along - s.at) * 0.3;
          s.x.lerp(to, 0.55);
          s.v.set(0, 0, 0);
          s.tip = 1;
        }
      } else if (feeling && on && s.side && side !== s.side && to.length() < 1.4 && held < 7) {
        held++;
        s.held = true;
        s.still = false;
        s.at = along;
      }
      s.side = feeling && on ? side : 0;
    });
  }

  private swing(dt: number) {
    const steps = Math.max(1, Math.ceil(dt * 240)), h = dt / steps;
    this.strings.forEach((s, i) => {
      if (s.still) return;
      if (!s.held) {
        for (let k = 0; k < steps; k++) {
          s.v.addScaledVector(s.x, -SWING * SWING * h).multiplyScalar(Math.exp(-2.4 * h));
          s.x.addScaledVector(s.v, h);
        }
        s.tip *= Math.exp(-dt * 9);
        if (s.x.lengthSq() < 1e-6 && s.v.lengthSq() < 1e-3) {
          s.still = true;
          s.x.set(0, 0, 0);
          s.tip = 0;
        }
      }
      this.wires.put(i, s.x, s.at, s.tip);
    });
  }

  private frame(dt: number) {
    const calm = calmMotion(), leaving = this.mood === 'open' ? Math.min(1, (this.now - this.leftAt) / 0.62) : 0, near = 1 - Math.exp(-dt * 5);
    this.now += dt;
    this.due = this.due.filter((e) => {
      if (e.at > this.now) return true;
      e.run();
      return false;
    });
    if (this.mood === 'busy' && this.now > this.nextBusy) {
      this.nextBusy = this.now + 0.07;
      this.knock();
    }
    if (!this.dragging) {
      if (!calm) this.turn += dt * 0.07;
      this.turn += this.speed.x * dt * 60;
      this.tilt = T.MathUtils.clamp(this.tilt + this.speed.y * dt * 60, -1.35, 1.35);
      this.speed.multiplyScalar(Math.exp(-dt * 3.6));
    }
    this.lean.lerp(calm ? this.lean : this.leanTo, near * 0.7);
    this.yaw.rotation.y = this.turn + this.lean.x * 0.42;
    this.pitch.rotation.x = this.tilt - this.lean.y * 0.3;
    this.yaw.updateMatrixWorld();
    this.zoom += (this.zoomTo - this.zoom) * near;

    const [p, l] = this.stage.homeView(false), way = p.sub(l).multiplyScalar(this.zoom * (1 - 0.8 * leaving ** 3));
    this.stage.camera.position.copy(l).add(way);
    this.stage.camera.lookAt(l);
    this.stage.camera.updateMatrixWorld();
    this.feel();
    this.swing(Math.min(dt, 0.05));

    this.flare *= Math.exp(-dt * 1.9);
    const want = (this.mood === 'open' ? 5 : this.mood === 'refused' ? 0.05 : this.base * 0.62) + this.flare * 0.8;
    this.heat += (want - this.heat) * (1 - Math.exp(-dt * (this.mood === 'open' ? 7 : 4)));
    this.wires.time.value = this.now;
    this.rock.time.value = calm ? 0 : this.now;
    this.rock.heat.value = this.heat;
    this.rock.mesh.scale.setScalar(1 + this.flare * 0.03);
    if (!calm) this.rock.mesh.rotation.y = -this.now * 0.12;
    this.light.intensity = 5 + 19 * this.heat;
  }

  dispose() {
    this.stop();
  }
}
