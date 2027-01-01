/*
 * The ash of the sign-in page. An ember burns in two steel rings, and a cloud of ash
 * turns around it: orange where the ember shines on it, grey further out. The cursor
 * blows the ash aside and it closes again, each key sends a wave of light out through
 * it. It shows what the person here does, and nothing of the network: nobody has
 * signed in yet.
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

const ROCK = 0.92, CLOUD = 3.9, INNER = 4.83, OUTER = INNER + 0.5, FLOOR = -OUTER - 1.05;
const WAVES = 6, WAKES = 10;   /* waves of light, and places the cursor just passed, that the ash still shows */
const FALL = 2.6;              /* seconds from the ash that drops to the ash that is back */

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

/** What all ash shares. Nothing is moved on the processor: the card works out each grain from these. */
const ashUniforms = () => ({
  uTime: { value: 0 }, uSpin: { value: 0 }, uHeat: { value: 0.3 }, uFall: { value: 9 }, uBurst: { value: 0 }, uDraw: { value: 0 }, uPixel: PIXEL,
  uWave: { value: Array.from({ length: WAVES }, () => new T.Vector2(99, 0)) },                /* age, power */
  uWake: { value: Array.from({ length: WAKES }, () => new T.Vector4(0, 0, 0, 0)) },            /* where, strength */
  uGust: { value: Array.from({ length: WAKES }, () => v3()) },                                 /* which way it was blown */
});

const ASH_VERTEX = `
  attribute vec4 aKind;   /* size, brightness, chance, 1 for a spark */
  uniform float uTime,uSpin,uFall,uBurst,uDraw,uHeat,uPixel;
  uniform vec2 uWave[${WAVES}];uniform vec4 uWake[${WAKES}];uniform vec3 uGust[${WAKES}];
  varying vec4 vInk;varying float vSoft,vTurn;
  void main(){
    vec3 p=position;float r0=length(p),dust=1.;
    if(aKind.w>.5){   /* a spark leaves the ember, climbs in a screw and goes out */
      float life=fract(uTime*(.10+.13*aKind.z)+aKind.z*17.);
      p=normalize(p)*(${ROCK.toFixed(2)}+life*(1.3+2.1*aKind.z));p.y+=life*life*2.6;
      float a=life*3.2+uSpin*.6;p.xz=mat2(cos(a),-sin(a),sin(a),cos(a))*p.xz;
      dust=smoothstep(0.,.06,life)*pow(1.-life,1.6);
    }else{
      /* the whole cloud turns, its inside a little ahead; the bands breathe and never wind up */
      float a=uSpin+.55*sin(uTime*.07+r0*1.3);
      p*=1.-.22*uDraw;
      p.xz=mat2(cos(a),-sin(a),sin(a),cos(a))*p.xz;
    }
    /* a flow without sources: ash is drawn out into veils and never piles up */
    float f=1.05,g=.30;
    for(int i=0;i<4;i++){
      p+=g*(sin(p.yzx*f+vec3(0.,2.1,4.2)+uTime*.16*f)+cos(p.zxy*f*1.13+vec3(1.3,3.7,.4)-uTime*.11*f));
      f*=1.92;g*=.5;
    }
    float r=max(length(p),.05);
    dust*=smoothstep(${(ROCK + 0.02).toFixed(2)},${(ROCK + 0.75).toFixed(2)},r+aKind.w);   /* what drifts into the heat burns up */
    float lit=0.;
    for(int i=0;i<${WAVES};i++){
      float d=(r-.9-uWave[i].x*4.6)*2.1,w=uWave[i].y*exp(-d*d)*exp(-uWave[i].x*1.5);
      lit+=w;p+=p/r*w*.20;
    }
    p*=1.+uBurst*(.6+2.6*aKind.z);
    vec4 at=modelMatrix*vec4(p,1.);
    vec3 eye=normalize(at.xyz-cameraPosition);
    for(int i=0;i<${WAKES};i++){
      vec3 off=at.xyz-uWake[i].xyz;off-=eye*dot(off,eye);
      float d=dot(off,off),w=uWake[i].w*exp(-d*1.5);
      at.xyz+=(off/(sqrt(d)+.25)*.95+uGust[i]*.8)*w;lit+=w*.16;
    }
    /* a wrong password: the ash drops to the floor and is drawn up again, each grain in its own time */
    float fell=uFall-aKind.z*.35,down=smoothstep(0.,.62,fell)*(1.-smoothstep(1.05,${(FALL - 0.4).toFixed(2)},fell));
    at.y=mix(at.y,${(FLOOR + 0.03).toFixed(2)}+.10*aKind.y*aKind.z,down*down);at.xz*=1.+.25*down;

    vec3 n=p/r,key=normalize(vec3(-7.,9.,8.));
    float near=1./(.25+r*r*.62);
    /* ash on the far side of the ember is seen against its light, ash in front shows its dark back */
    float back=.5+.5*dot(eye,normalize(at.xyz+vec3(0.,0.,.001)));
    near*=exp(-(r-1.2)*.33)*(1.-.85*down);
    vec3 ember=mix(vec3(1.,.15,.035),vec3(1.,.42,.12),clamp(near*1.5-.25,0.,1.))*near*(.35+1.25*uHeat)*(.38+.95*back);
    vec3 grey=vec3(.84,.80,.765)*(.05+.27*pow(clamp(.5+.5*dot(n,key),0.,1.),1.6));
    vec3 c=(ember*1.15+grey)*aKind.y+vec3(1.,.27,.06)*lit*(.35+.8*near)*aKind.y;
    if(aKind.w>.5)c=vec3(1.,.34,.07)*(2.2+2.2*uHeat);
    vec4 mv=viewMatrix*at;
    float px=aKind.x/(uPixel*-mv.z),thin=min(1.,px/1.3);
    gl_Position=projectionMatrix*mv;
    gl_PointSize=max(1.3,px);
    vInk=vec4(c,dust*thin*(1.-.75*uBurst));vSoft=aKind.z;vTurn=aKind.z*6.283+uTime*.05;
  }`;

/** A ball of ash. `grains` are specks with an edge, otherwise soft puffs that give the cloud its body. */
function ash(count: number, puffs: boolean, uniforms: ReturnType<typeof ashUniforms>): T.Points {
  const at = new Float32Array(count * 3), kind = new Float32Array(count * 4), roll = dice(puffs ? 7 : 3), p = v3();
  for (let i = 0; i < count; i++) {
    const spark = !puffs && i < count * 0.006;
    for (let tries = 0; tries < 40; tries++) {
      const y = roll() * 2 - 1, a = roll() * Math.PI * 2, flat = Math.sqrt(1 - y * y), r = 1.15 + (CLOUD - 1.15) * roll() ** 0.85;
      p.set(Math.cos(a) * flat, y * 0.82, Math.sin(a) * flat).multiplyScalar(r);
      /* looked up along a spiral, so that the thick places become veils that wind around the ember */
      const b = a + r * 1.25, x = Math.cos(b) * flat * r, z = Math.sin(b) * flat * r;
      const thick = noise(x * 0.75 + 9, p.y * 1.5 + 4, z * 0.75 + 2) * 0.5 + noise(x * 1.9, p.y * 3.4, z * 1.9) * 0.3 + (0.5 + 0.5 * Math.cos(2 * b + p.y * 1.4)) * 0.2;
      if (spark || roll() < T.MathUtils.smoothstep(thick, 0.44, 0.64) * (1 - 0.6 * (r / CLOUD) ** 3)) break;
    }
    at.set([p.x, p.y, p.z], i * 3);
    const big = roll() ** 14;
    kind.set(puffs ? [1.1 + roll() * 1.5, 0.5 + roll() * 0.5, roll(), 0] : [spark ? 0.028 + roll() * 0.022 : 0.0075 + roll() * 0.0085 + big * 0.03, 0.45 + roll() * 0.75, roll(), spark ? 1 : 0], i * 4);
  }
  const g = new T.BufferGeometry();
  g.setAttribute('position', new T.BufferAttribute(at, 3));
  g.setAttribute('aKind', new T.BufferAttribute(kind, 4));
  const m = new T.ShaderMaterial({
    uniforms,
    vertexShader: ASH_VERTEX,
    fragmentShader: puffs
      ? `varying vec4 vInk;varying float vSoft,vTurn;
        void main(){vec2 q=gl_PointCoord*2.-1.;float d=dot(q,q);if(d>1.)discard;
          q=mat2(cos(vTurn),-sin(vTurn),sin(vTurn),cos(vTurn))*q;
          float t=.62+.38*sin(q.x*4.1+vSoft*30.+1.7*sin(q.y*3.3+vSoft*11.));
          float a=(1.-d)*(1.-d)*t*.085*vInk.a;gl_FragColor=vec4(vInk.rgb*.8*a,a);}`
      : `varying vec4 vInk;
        void main(){vec2 q=gl_PointCoord*2.-1.;float a=smoothstep(1.,.35,dot(q,q))*vInk.a*.92;if(a<.01)discard;gl_FragColor=vec4(vInk.rgb*a,a);}`,
    transparent: true, depthWrite: false, blending: T.CustomBlending, blendSrc: T.OneFactor, blendDst: T.OneMinusSrcAlphaFactor,
  });
  const o = new T.Points(g, m);
  o.frustumCulled = false;
  o.renderOrder = puffs ? 1 : 2;
  return o;
}

export class AshCloud {
  private yaw = new T.Group();
  private pitch = new T.Group();
  private ash = ashUniforms();
  private rock = emberRock(ROCK, 5, ['1.0,.15,.03', '1.1,.44,.05'], '#1d1b1a');
  private light = new T.PointLight(BRAND.kor, 20, 26, 1.7);
  private now = 0;
  private heat = 0.2;
  private flare = 0;
  private nextBusy = 0;
  private wave = 0;
  private wake = 0;
  private lastWake = v3(99, 99, 99);
  private spin = 0;
  private hurry = 0;
  private fellAt = -99;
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
    this.pitch.add(ash(st.rich ? 170000 : 85000, false, this.ash), ash(st.rich ? 520 : 300, true, this.ash), this.rock.mesh);

    const ring = (r: number, w: number, into: T.Object3D) => {
      const g = new T.Mesh(new T.TorusGeometry(r, w, 16, 160), steel);
      into.add(g);
    };
    /* the ember hangs in two rings that turn in one another: up and down in the inner, left and right in the outer */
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
    this.pitch.add(this.light);
    s.add(key, new T.HemisphereLight(BRAND.ash, '#1b1b1f', 0.45));

    this.stop = this.listen();
    st.onFrame = (_, dt) => this.frame(dt);
    const [p, l] = st.homeView(false);
    st.jump(p, l);
  }

  /** The pointer is followed on the whole page, so that the cloud also leans to somebody who types. */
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
      this.heat = this.flare = 0;
      this.fellAt = this.now;
    }
  }

  /** A key was pressed: a wave of light runs from the ember out through the ash. */
  knock(power = 0.85) {
    if (calmMotion()) return;
    this.ash.uWave.value[this.wave++ % WAVES].set(0, power);
    this.flare = Math.min(1.6, this.flare + 0.3 * power);
  }

  /** The cursor blows the ash aside. Where it passed, the cloud closes again slowly. */
  private feel(dt: number) {
    const { uWake, uGust, uWave } = this.ash;
    uWave.value.forEach((w) => (w.x += dt));
    uWake.value.forEach((w) => (w.w *= Math.exp(-dt * 1.35)));
    if (!this.over || (this.dragging && !this.touch) || this.mood === 'open' || calmMotion()) {
      this.lastWake.set(99, 99, 99);
      return;
    }
    this.ray.setFromCamera(this.at, this.stage.camera);
    const { origin: o, direction: d } = this.ray.ray, at = o.clone().addScaledVector(d, -o.dot(d)), way = at.clone().sub(this.lastWake), far = way.length();
    if (far > 20) this.lastWake.copy(at);
    if (far < 0.3 || far > 20 || at.length() > CLOUD + 1.5) return;
    const i = this.wake++ % WAKES;
    uWake.value[i].set(at.x, at.y, at.z, 0.75);
    uGust.value[i].copy(way).multiplyScalar(Math.min(1, 0.6 / far));
    this.lastWake.copy(at);
  }

  private frame(dt: number) {
    const calm = calmMotion(), leaving = this.mood === 'open' ? Math.min(1, (this.now - this.leftAt) / 0.62) : 0, near = 1 - Math.exp(-dt * 5);
    this.now += dt;
    if (this.mood === 'busy' && this.now > this.nextBusy) {
      this.nextBusy = this.now + 0.22;
      this.knock(0.6);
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
    this.feel(dt);

    this.flare *= Math.exp(-dt * 1.9);
    const want = (this.mood === 'open' ? 5 : this.mood === 'refused' ? 0.05 : this.base * 0.62) + this.flare * 0.8;
    this.heat += (want - this.heat) * (1 - Math.exp(-dt * (this.mood === 'open' ? 7 : 4)));
    /* while the password is checked, the ash is drawn in and turns faster */
    this.hurry += ((this.mood === 'busy' || this.mood === 'open' ? 1 : 0) - this.hurry) * (1 - Math.exp(-dt * 3));
    if (!calm) this.spin += dt * (0.1 + 1.5 * this.hurry);
    this.ash.uTime.value = calm ? 40 : 40 + this.now;
    this.ash.uSpin.value = this.spin;
    this.ash.uDraw.value = this.hurry;
    this.ash.uHeat.value = this.heat;
    this.ash.uFall.value = this.now - this.fellAt;
    this.ash.uBurst.value = leaving ** 2;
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
