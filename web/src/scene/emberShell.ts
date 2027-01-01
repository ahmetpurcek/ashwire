/*
 * The sign-in page. An ember burns inside a shell of cut black plates: the network,
 * and what is put around it. The plates open and close by themselves in slow waves,
 * the light of the ember falls out between them, a little ash drifts around. The
 * pointer steers it: it turns towards the pointer and can be taken and turned. Each
 * key sends a ring of light over the plates, a wrong password shuts them. It shows
 * nothing of the network: nobody has signed in yet.
 */
import * as T from 'three';
import { BRAND, emberRock } from './deviceModels';
import { metal } from './parts';
import { PIXEL, calmMotion, glow, v3, type Lens, type Stage } from './stage';
import { wetFloor } from './wetFloor';

/** Only does something where the scene goes straight to the window. */
const TO_SCREEN = '\n#include <tonemapping_fragment>\n#include <colorspace_fragment>\n';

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
          gl_FragColor=vec4(c*(.97+.06*h(floor(vAt*90.))),1.);${TO_SCREEN}}`,
    }),
  );
  m.position.y = y;
  return m;
}

const ROCK = 1.02, INNER = 4.83, OUTER = INNER + 0.5, FLOOR = -OUTER - 1.05;
const WAVES = 6;               /* rings of light that run over the plates at the same time */

export type Mood = 'rest' | 'busy' | 'refused' | 'open';

export const netLens: Lens = {
  fov: 27, look: v3(0, -0.75, 0), fog: 0.004, exposure: 1.05, light: 0.62, bloom: [0.34, 0.62, 0.95],
  from: () => ({ way: v3(0, 0.1, 1), width: OUTER * 2 + 1.6, height: OUTER * 2 + 3.1 }),
};

/** Smooth noise in space, 0 to 1. It decides where the cloud is thick and where it has holes. */
function noise(x: number, y: number, z: number): number {
  const h = (i: number, j: number, k: number) => {
    const s = Math.sin(i * 127.1 + j * 311.7 + k * 74.7) * 43758.5453;
    return s - Math.floor(s);
  };
  const i = Math.floor(x), j = Math.floor(y), k = Math.floor(z), u = T.MathUtils.smootherstep(x - i, 0, 1), v = T.MathUtils.smootherstep(y - j, 0, 1), w = T.MathUtils.smootherstep(z - k, 0, 1);
  const side = (c: number) => T.MathUtils.lerp(T.MathUtils.lerp(h(i, j, c), h(i + 1, j, c), u), T.MathUtils.lerp(h(i, j + 1, c), h(i + 1, j + 1, c), u), v);
  return T.MathUtils.lerp(side(k), side(k + 1), w);
}

/** The same numbers each time, so that the cloud always looks as it was made. */
function dice(seed: number) {
  let a = seed;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** What plates and ash share. Nothing is moved on the processor: the card works it out from these. */
const shellUniforms = () => ({
  uTime: { value: 0 }, uSpin: { value: 0 }, uHeat: { value: 0.3 }, uShut: { value: 0 }, uBurst: { value: 0 }, uPixel: PIXEL,
  uWave: { value: Array.from({ length: WAVES }, () => new T.Vector4(0, 1, 0, 99)) },   /* the plate it starts from, its age */
  uPower: { value: new Array<number>(WAVES).fill(0) },
});
type Shared = ReturnType<typeof shellUniforms>;

/**
 * A ball cut into plates: each takes the ground that is nearer to its middle than to
 * any other. A share of `holes` is left out, so that one can look inside.
 */
function plates(count: number, radius: number, thick: number, holes: number, seed: number, shared: Shared): T.Mesh {
  const roll = dice(seed), sites = Array.from({ length: count }, (_, i) => {
    const y = 1 - (2 * (i + 0.5)) / count, a = i * 2.39996 + (roll() - 0.5) * 0.5, f = Math.sqrt(1 - y * y), off = 0.5 / Math.sqrt(count);
    return v3(Math.cos(a) * f + (roll() - 0.5) * off, y + (roll() - 0.5) * off, Math.sin(a) * f + (roll() - 0.5) * off).normalize();
  });
  const at: number[] = [], normal: number[] = [], axis: number[] = [], kind: number[] = [], e1 = v3(), e2 = v3(), n = v3();
  for (const site of sites) {
    const chance = roll(), lift = (roll() - 0.5) * 0.16, tone = roll();
    if (chance < holes) continue;
    const u = v3(0, 1, 0).cross(site);
    if (u.lengthSq() < 1e-4) u.set(1, 0, 0);
    u.normalize();
    const v = site.clone().cross(u);
    /* a square on the ground of this plate, cut by the middle line to each neighbour */
    let poly = [[-1, -1], [1, -1], [1, 1], [-1, 1]].map(([x, y]) => site.clone().addScaledVector(u, x).addScaledVector(v, y));
    for (const other of sites) {
      if (other === site || other.dot(site) < 0) continue;
      const cut = site.clone().sub(other), next: T.Vector3[] = [];
      poly.forEach((a, i) => {
        const b = poly[(i + 1) % poly.length], da = a.dot(cut), db = b.dot(cut);
        if (da >= 0) next.push(a);
        if (da * db < 0) next.push(a.clone().lerp(b, da / (da - db)));
      });
      poly = next;
    }
    poly = poly.filter((a, i) => a.distanceTo(poly[(i + 1) % poly.length]) > 0.012);
    const mid = poly.reduce((a, b) => a.add(b), v3()).divideScalar(poly.length);
    const ring = (grow: number, r: number) => poly.map((a) => mid.clone().lerp(a, grow).multiplyScalar(r));
    const top = radius + lift, face = ring(0.84, top), edge = ring(0.94, top - 0.085), low = ring(0.9, radius - thick);
    /* `deep`: 0 outside, 1 at the side of the ember; `line`: 0 in the middle of the face, 1 at its rim */
    const tri = (a: T.Vector3, b: T.Vector3, c: T.Vector3, deep: number[], line: number[]) => {
      n.copy(e1.subVectors(b, a)).cross(e2.subVectors(c, a)).normalize();
      [a, b, c].forEach((q, i) => {
        at.push(q.x, q.y, q.z);
        normal.push(n.x, n.y, n.z);
        axis.push(site.x, site.y, site.z);
        kind.push(chance, tone, deep[i], line[i]);
      });
    };
    const c0 = mid.clone().multiplyScalar(top), c1 = mid.clone().multiplyScalar(radius - thick);
    for (let i = 0; i < poly.length; i++) {
      const j = (i + 1) % poly.length;
      tri(c0, face[i], face[j], [0, 0, 0], [0, 1, 1]);
      tri(face[i], edge[i], edge[j], [0, 0, 0], [1, 1.5, 1.5]);
      tri(face[i], edge[j], face[j], [0, 0, 0], [1, 1.5, 1]);
      tri(edge[i], low[i], low[j], [0, 1, 1], [2, 2, 2]);
      tri(edge[i], low[j], edge[j], [0, 1, 0], [2, 2, 2]);
      tri(c1, low[j], low[i], [1, 1, 1], [2, 2, 2]);
    }
  }
  const g = new T.BufferGeometry();
  for (const [name, list, size] of [['position', at, 3], ['normal', normal, 3], ['aAxis', axis, 3], ['aKind', kind, 4]] as const) g.setAttribute(name, new T.Float32BufferAttribute(list, size));
  const m = new T.MeshStandardMaterial({ color: '#3a3a40', metalness: 0.9, roughness: 0.27, envMapIntensity: 2.6 });
  m.onBeforeCompile = (s) => {
    Object.assign(s.uniforms, shared);
    s.vertexShader = s.vertexShader
      .replace('#include <common>', `#include <common>
        attribute vec3 aAxis;attribute vec4 aKind;varying vec4 vKind;varying float vLit;
        uniform float uTime,uShut,uBurst;uniform vec4 uWave[${WAVES}];uniform float uPower[${WAVES}];
        vec3 turned(vec3 p,vec3 k,float a){return p*cos(a)+cross(k,p)*sin(a)+k*dot(k,p)*(1.-cos(a));}`)
      .replace('#include <beginnormal_vertex>', `
        /* two slow swells run around the ball; where they meet, the plates stand open */
        float swell=sin(dot(aAxis,vec3(1.9,1.2,-.8))*1.7+uTime*.52)+sin(dot(aAxis,vec3(-.9,1.6,1.5))*1.4-uTime*.37);
        float open=(.06+.8*smoothstep(.05,1.6,swell))*(1.-uShut)-.05*uShut;
        vLit=0.;
        for(int i=0;i<${WAVES};i++){float d=(acos(clamp(dot(aAxis,uWave[i].xyz),-1.,1.))-uWave[i].w*2.5)*3.4;vLit+=uPower[i]*exp(-d*d)*exp(-uWave[i].w*.55);}
        open+=vLit*.14+uBurst*(3.+7.*aKind.x);
        vec3 hinge=normalize(cross(aAxis,vec3(aKind.x-.5,.37,aKind.y-.5)));float lean=(open-.05)*(aKind.y-.5)*.9;
        vec3 objectNormal=turned(normal,hinge,lean);vKind=aKind;`)
      .replace('#include <begin_vertex>', `vec3 foot=aAxis*${radius.toFixed(2)};vec3 transformed=foot+turned(position-foot,hinge,lean)+aAxis*open;`);
    s.fragmentShader = s.fragmentShader
      .replace('#include <common>', '#include <common>\nvarying vec4 vKind;varying float vLit;uniform float uHeat,uTime;')
      .replace('#include <color_fragment>', '#include <color_fragment>\ndiffuseColor.rgb*=.55+.9*vKind.y;')
      .replace('#include <roughnessmap_fragment>', '#include <roughnessmap_fragment>\nroughnessFactor*=.7+.9*vKind.x;')
      .replace('#include <emissivemap_fragment>', `
        /* a fine inlay follows the rim of each plate; the light runs along it */
        float w=fwidth(vKind.w),inlay=vKind.w<1.01?1.-smoothstep(w*.6,w*1.7,abs(vKind.w-.8)):0.,rim=smoothstep(1.,1.5,vKind.w)*(1.-step(1.6,vKind.w));
        float hum=.5+.5*sin(uTime*.9+vKind.x*40.);
        totalEmissiveRadiance+=vec3(1.,.21,.045)*(inlay*(step(.52,vKind.x)*(.03+.2*hum*uHeat)+vLit*2.6)+rim*vLit*.55+vLit*.035);
        totalEmissiveRadiance+=vec3(1.,.17,.03)*step(1.6,vKind.w)*pow(vKind.z,3.)*(.02+.2*uHeat);`);
  };
  const o = new T.Mesh(g, m);
  o.frustumCulled = false;
  return o;
}

/** A little ash around the shell, and sparks that leave the ember through the gaps. */
function ash(count: number, shared: Shared): T.Points {
  const at = new Float32Array(count * 3), kind = new Float32Array(count * 4), roll = dice(3), p = v3();
  for (let i = 0; i < count; i++) {
    const spark = i < count * 0.02;
    for (let tries = 0; tries < 40; tries++) {
      const y = roll() * 2 - 1, a = roll() * Math.PI * 2, flat = Math.sqrt(1 - y * y), r = 3.7 + 1.2 * roll();
      p.set(Math.cos(a) * flat, y * 0.26, Math.sin(a) * flat).multiplyScalar(r);
      const b = a + r * 1.1;
      if (spark || roll() < T.MathUtils.smoothstep(noise(Math.cos(b) * r * 0.9 + 9, p.y * 1.6 + 4, Math.sin(b) * r * 0.9 + 2), 0.42, 0.72)) break;
    }
    at.set([p.x, p.y, p.z], i * 3);
    kind.set([spark ? 0.026 + roll() * 0.022 : 0.008 + roll() * 0.009 + roll() ** 14 * 0.03, 0.45 + roll() * 0.75, roll(), spark ? 1 : 0], i * 4);
  }
  const g = new T.BufferGeometry();
  g.setAttribute('position', new T.BufferAttribute(at, 3));
  g.setAttribute('aKind', new T.BufferAttribute(kind, 4));
  const m = new T.ShaderMaterial({
    uniforms: shared,
    vertexShader: `
      attribute vec4 aKind;   /* size, brightness, chance, 1 for a spark */
      uniform float uTime,uSpin,uBurst,uHeat,uPixel,uShut;varying vec4 vInk;
      void main(){
        vec3 p=position;float show=1.,a;
        if(aKind.w>.5){   /* a spark leaves the ember, climbs in a screw and goes out */
          float life=fract(uTime*(.07+.10*aKind.z)+aKind.z*17.);
          p=normalize(p)*(${ROCK.toFixed(2)}+life*(2.4+2.*aKind.z));p.y+=life*life*2.2;a=life*2.6+uSpin*.6;
          show=smoothstep(0.,.06,life)*pow(1.-life,1.3)*(1.-uShut);
        }else a=uSpin*1.4+.4*sin(uTime*.07+length(p)*1.3);
        p.xz=mat2(cos(a),-sin(a),sin(a),cos(a))*p.xz;
        float f=1.05,g=.24;
        for(int i=0;i<3;i++){p+=g*(sin(p.yzx*f+vec3(0.,2.1,4.2)+uTime*.16*f)+cos(p.zxy*f*1.13+vec3(1.3,3.7,.4)-uTime*.11*f));f*=1.92;g*=.5;}
        p*=1.+uBurst*(.6+2.6*aKind.z);
        vec3 c=vec3(.84,.80,.765)*(.05+.24*pow(clamp(.5+.5*dot(normalize(p),normalize(vec3(-7.,9.,8.))),0.,1.),1.6))+vec3(1.,.24,.06)*.07*(.3+uHeat);
        c=aKind.w>.5?vec3(1.,.34,.07)*(2.2+2.2*uHeat):c*aKind.y;
        vec4 mv=modelViewMatrix*vec4(p,1.);vec3 off=mv.xyz-modelViewMatrix[3].xyz;
        if(aKind.w<.5&&off.z>0.)show*=smoothstep(3.1,3.9,length(off.xy));   /* no specks in front of the plates */
        float px=aKind.x/(uPixel*-mv.z);
        gl_Position=projectionMatrix*mv;gl_PointSize=max(1.3,px);vInk=vec4(c,show*min(1.,px/1.3)*(1.-.75*uBurst));
      }`,
    fragmentShader: `varying vec4 vInk;
      void main(){vec2 q=gl_PointCoord*2.-1.;float a=smoothstep(1.,.35,dot(q,q))*vInk.a*.92;if(a<.01)discard;gl_FragColor=vec4(vInk.rgb,a);${TO_SCREEN}gl_FragColor.rgb*=a;}`,
    transparent: true, depthWrite: false, blending: T.CustomBlending, blendSrc: T.OneFactor, blendDst: T.OneMinusSrcAlphaFactor,
  });
  const o = new T.Points(g, m);
  o.frustumCulled = false;
  o.renderOrder = 2;
  return o;
}

/** The light around the ember, where no bloom makes it. */
function halo(heat: { value: number }): T.Mesh {
  const o = new T.Mesh(new T.CircleGeometry(3.4, 40), new T.ShaderMaterial({
    uniforms: { uHeat: heat },
    vertexShader: 'varying float vFar;void main(){vFar=length(position.xy)/3.4;gl_Position=projectionMatrix*(modelViewMatrix*vec4(0.,0.,0.,1.)+vec4(position.xy,0.,0.));}',
    fragmentShader: 'varying float vFar;uniform float uHeat;void main(){gl_FragColor=vec4(vec3(1.,.25,.06)*(.04+.11*uHeat)*pow(max(0.,1.-vFar),2.4),1.);}',
    blending: T.AdditiveBlending, depthWrite: false, depthTest: false, transparent: true,
  }));
  o.frustumCulled = false;
  o.renderOrder = 3;
  return o;
}

export class EmberShell {
  private yaw = new T.Group();
  private pitch = new T.Group();
  private ball = new T.Group();
  private shared = shellUniforms();
  private outer = plates(92, 3.02, 0.42, 0.08, 11, this.shared);
  private inner = plates(40, 1.95, 0.16, 0.34, 5, this.shared);
  private rock = emberRock(ROCK, 5, ['1.0,.15,.03', '1.1,.44,.05'], '#1d1b1a');
  private light = new T.PointLight(BRAND.kor, 20, 26, 1.7);
  private now = 0;
  private heat = 0.2;
  private flare = 0;
  private nextBusy = 0;
  private nextBeat = 2.5;
  private wave = 0;
  private spin = 0;
  private shut = 0;
  private shutUntil = -1;
  private mood: Mood = 'rest';
  private leftAt = 0;
  /* the pointer: where it looks from, and how it turns the ball when it has taken it */
  private lean = new T.Vector2();
  private leanTo = new T.Vector2();
  private held = false;
  private turned = new T.Quaternion();
  private speed = new T.Vector2();
  private stop: () => void;

  /** `base`: how warm the ember is while nothing happens, 0 to 1. */
  constructor(private stage: Stage, private base: number) {
    const steel = metal(), st = stage, s = st.scene;
    st.setLens(netLens);
    st.controls.enabled = false;
    s.add(this.yaw);
    this.yaw.add(this.pitch);
    const grains = ash(st.rich ? 14000 : 7000, this.shared);
    this.ball.add(this.outer, this.inner, this.rock.mesh);
    s.add(this.ball, grains);
    st.onShare = (x) => grains.geometry.setDrawRange(0, Math.round(grains.geometry.attributes.position.count * x));
    if (st.plain) {
      s.add(halo(this.shared.uHeat));
      s.background = new T.Color('#010102');   /* as dark as the film curve makes the ground elsewhere */
    }

    const ring = (r: number, w: number, into: T.Object3D) => {
      const g = new T.Mesh(new T.TorusGeometry(r, w, 16, 160), steel);
      into.add(g);
    };
    /* two rings that turn in one another: the inner over and over, the outer around the foot */
    ring(INNER, 0.07, this.pitch);
    ring(OUTER, 0.115, this.yaw);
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
    s.add(foot, st.rich ? wetFloor(st, 90, 17, FLOOR) : plainFloor(FLOOR, this.rock.heat));

    const key = new T.DirectionalLight(BRAND.ash, 2.1);
    key.position.set(-7, 9, 8);
    s.add(this.light);
    s.add(key, new T.HemisphereLight(BRAND.ash, '#1b1b1f', 0.45));

    this.stop = this.listen();
    st.onFrame = (_, dt) => this.frame(dt);
    const [p, l] = st.homeView(false);
    st.jump(p, l);
  }

  /** The pointer is followed on the whole page; on the scene itself it can take the ball and turn it. */
  private listen() {
    const el = this.stage.renderer.domElement, last = new T.Vector2();
    let id = -1;
    const move = (e: PointerEvent) => {
      this.leanTo.set((e.clientX / window.innerWidth) * 2 - 1, 1 - (e.clientY / window.innerHeight) * 2);
      if (e.pointerId !== id) return;
      this.speed.set(e.clientX - last.x, e.clientY - last.y).multiplyScalar(0.0065);
      this.turnBy(this.speed.x, this.speed.y);
      last.set(e.clientX, e.clientY);
    };
    const down = (e: PointerEvent) => {
      if (id >= 0) return;
      id = e.pointerId;
      this.held = true;
      last.set(e.clientX, e.clientY);
      this.speed.set(0, 0);
      el.setPointerCapture(id);
      el.dataset.dragging = 'true';
    };
    const up = (e: PointerEvent) => {
      if (e.pointerId !== id) return;
      id = -1;
      this.held = false;
      delete el.dataset.dragging;
    };
    const gone = () => this.leanTo.set(0, 0);
    window.addEventListener('pointermove', move);
    document.documentElement.addEventListener('pointerleave', gone);
    el.addEventListener('pointerdown', down);
    window.addEventListener('pointerup', up);
    window.addEventListener('pointercancel', up);
    return () => {
      window.removeEventListener('pointermove', move);
      document.documentElement.removeEventListener('pointerleave', gone);
      window.removeEventListener('pointerup', up);
      window.removeEventListener('pointercancel', up);
    };
  }

  /** Turns the ball the way the hand goes, however it stands. */
  private turnBy(x: number, y: number) {
    this.turned.premultiply(new T.Quaternion().setFromEuler(new T.Euler(y, x, 0)));
  }

  setBase(warmth: number) {
    this.base = warmth;
  }

  setMood(m: Mood) {
    if (m === this.mood) return;
    this.mood = m;
    if (m === 'open') this.leftAt = this.now;
    if (m === 'refused' && !calmMotion()) {
      this.heat = this.flare = 0;
      this.shutUntil = this.now + 1.1;
    }
  }

  /** A key was pressed: a ring of light runs over the plates, from another one each time. */
  knock(power = 0.85) {
    if (calmMotion()) return;
    const i = this.wave++ % WAVES, a = this.wave * 2.4, y = Math.sin(this.wave * 1.7) * 0.8, f = Math.sqrt(1 - y * y);
    this.shared.uWave.value[i].set(Math.cos(a) * f, y, Math.sin(a) * f, 0);
    this.shared.uPower.value[i] = power;
    this.flare = Math.min(1.6, this.flare + 0.3 * power);
  }

  private frame(dt: number) {
    const calm = calmMotion(), leaving = this.mood === 'open' ? Math.min(1, (this.now - this.leftAt) / 0.62) : 0, near = 1 - Math.exp(-dt * 5);
    this.now += dt;
    if (this.mood === 'busy' && this.now > this.nextBusy) {
      this.nextBusy = this.now + 0.22;
      this.knock(0.6);
    }
    /* without a key pressed, the ember beats by itself */
    if (this.mood === 'rest' && this.now > this.nextBeat) {
      this.nextBeat = this.now + 5.5;
      this.knock(0.55);
    }
    this.shared.uWave.value.forEach((w) => (w.w += dt));

    /* all of it moves by itself; the ball looks towards the pointer, and keeps the turn a hand gave it */
    const t = calm ? 0 : this.now, { lean } = this;
    lean.lerp(calm ? lean : this.leanTo, near * 0.5);
    if (!this.held) {
      this.turnBy(this.speed.x * dt * 60, this.speed.y * dt * 60);
      this.speed.multiplyScalar(Math.exp(-dt * 2.6));
    }
    this.yaw.rotation.y = 0.5 + t * 0.16 + lean.x * 0.3;
    this.pitch.rotation.x = 0.2 - t * 0.27 - lean.y * 0.25;
    this.ball.quaternion.setFromEuler(new T.Euler(-lean.y * 0.5, lean.x * 0.75, 0)).multiply(this.turned);
    this.outer.rotation.set(0.25 * Math.sin(t * 0.17), this.spin, 0);
    this.inner.rotation.set(-this.spin * 0.7, -this.spin * 1.5, 0.4);

    const [p, l] = this.stage.homeView(false), way = p.sub(l).multiplyScalar(1 - 0.8 * leaving ** 3);
    this.stage.camera.position.copy(l).add(way);
    this.stage.camera.lookAt(l);
    this.stage.camera.updateMatrixWorld();

    this.flare *= Math.exp(-dt * 1.9);
    const want = (this.mood === 'open' ? 5 : this.mood === 'refused' ? 0.05 : this.base * 0.62) + this.flare * 0.8;
    this.heat += (want - this.heat) * (1 - Math.exp(-dt * (this.mood === 'open' ? 7 : 4)));
    /* while the password is checked the plates draw close and turn faster; a wrong one shuts them for a moment */
    const close = this.mood === 'busy' ? 0.85 : this.now < this.shutUntil ? 1 : 0;
    this.shut += (close - this.shut) * (1 - Math.exp(-dt * (close === 1 ? 16 : 2.6)));
    if (!calm) this.spin += dt * (0.13 + (this.mood === 'busy' ? 1.3 : 0));
    const u = this.shared;
    u.uTime.value = calm ? 40 : 40 + this.now;
    u.uSpin.value = this.spin;
    u.uShut.value = this.shut;
    u.uHeat.value = this.heat;
    u.uBurst.value = leaving ** 2;
    this.rock.time.value = calm ? 0 : this.now;
    this.rock.heat.value = this.heat;
    this.rock.mesh.scale.setScalar(1 + this.flare * 0.03);
    if (!calm) this.rock.mesh.rotation.y = -this.now * 0.12;
    this.light.intensity = 10 + 46 * this.heat;
  }

  dispose() {
    this.stop();
  }
}
