/*
 * The stage of the 3D map: renderer, light that blooms, camera, name tags. What
 * stands on it comes from the two views. It keeps its frame rate by itself: when
 * frames take too long it draws fewer pixels, and more again when there is room.
 */
import * as T from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';
import { EffectComposer } from 'three/examples/jsm/postprocessing/EffectComposer.js';
import { OutputPass } from 'three/examples/jsm/postprocessing/OutputPass.js';
import { RenderPass } from 'three/examples/jsm/postprocessing/RenderPass.js';
import { UnrealBloomPass } from 'three/examples/jsm/postprocessing/UnrealBloomPass.js';
import { studioEnvironment } from './deviceModels';

export const v3 = (x = 0, y = 0, z = 0) => new T.Vector3(x, y, z);
export const glow = (color: string, power: number) => new T.Color(color).multiplyScalar(power);
export const calmMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;

export interface Tag {
  key: string;
  text: string;
  at: T.Vector3;
  tone?: 'hot' | 'warm' | 'group' | 'site' | 'chosen';
  /** what gives way when two tags meet: the lower one */
  weight: number;
  onClick?: () => void;
}

export interface Lens {
  fov: number;
  /** the middle of the scene */
  look: T.Vector3;
  /** Where to look from and how wide and high the scene then is, for a free part this many times as wide as high. */
  from: (aspect: number) => { way: T.Vector3; width: number; height: number };
  fog: number;
  exposure: number;
  light: number;
  bloom: [number, number, number];
}

/** A dedicated graphics card gets real refraction, reflections and smooth edges. */
function strongGpu(gl: WebGLRenderingContext | WebGL2RenderingContext): boolean {
  const info = gl.getExtension('WEBGL_debug_renderer_info');
  const name = String(info ? gl.getParameter(info.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER));
  return /nvidia|geforce|rtx|radeon rx|radeon pro|apple m\d/i.test(name) && !/swiftshader|llvmpipe/i.test(name);
}

export class Stage {
  readonly renderer: T.WebGLRenderer;
  readonly scene = new T.Scene();
  readonly camera = new T.PerspectiveCamera(30, 1, 0.3, 700);
  readonly controls: OrbitControls;
  readonly rich: boolean;
  /** seconds since the start; stands still for people who asked for less motion */
  time = 0;
  onFrame: (time: number, dt: number) => void = () => {};

  private composer: EffectComposer;
  private bloom: UnrealBloomPass;
  private ratio: number;
  private flight: { t0: number; ms: number; p: [T.Vector3, T.Vector3]; l: [T.Vector3, T.Vector3] } | null = null;
  private lens: Lens | null = null;
  private free = { left: 0, right: 0, top: 0, bottom: 0 };
  private tags: Array<{ tag: Tag; el: HTMLElement; w: number; shown: boolean }> = [];
  private observer: ResizeObserver;
  private last = performance.now();
  private slow: number[] = [];
  private good = 0;
  private patience = 3;
  private born = performance.now();
  private nextTags = 0;
  private dead = false;

  constructor(private box: HTMLElement, private tagBox: HTMLElement) {
    this.renderer = new T.WebGLRenderer({ antialias: false, powerPreference: 'high-performance' });
    const r = this.renderer;
    this.rich = strongGpu(r.getContext());
    this.ratio = Math.min(window.devicePixelRatio, this.rich ? 1.5 : 1) * (this.rich ? 1 : 0.85);
    r.shadowMap.enabled = true;
    r.shadowMap.autoUpdate = false;   /* nothing that throws one moves by itself */
    r.toneMapping = T.ACESFilmicToneMapping;
    r.info.autoReset = false;
    box.prepend(r.domElement);
    this.scene.background = new T.Color('#0A0A0C');
    this.scene.environment = studioEnvironment(r);
    this.camera.layers.enable(1);

    this.controls = new OrbitControls(this.camera, r.domElement);
    Object.assign(this.controls, { enableDamping: true, dampingFactor: 0.07, maxPolarAngle: 1.5, minDistance: 4, maxDistance: 190, zoomToCursor: true });
    this.controls.addEventListener('start', () => (this.flight = null));

    const target = new T.WebGLRenderTarget(4, 4, { type: T.HalfFloatType, samples: this.rich ? 4 : 0 });
    this.composer = new EffectComposer(r, target);
    this.bloom = new UnrealBloomPass(new T.Vector2(4, 4), 0.5, 0.6, 0.85);
    this.composer.addPass(new RenderPass(this.scene, this.camera));
    this.composer.addPass(this.bloom);
    this.composer.addPass(new OutputPass());

    this.observer = new ResizeObserver(() => this.resize());
    this.observer.observe(box);
    this.resize();
  }

  /** Something stands elsewhere: draw the shadows once more. */
  shadows() {
    this.renderer.shadowMap.needsUpdate = true;
  }

  setLens(l: Lens) {
    this.born = performance.now();
    this.camera.fov = l.fov;
    this.scene.fog = new T.FogExp2('#0A0A0C', l.fog);
    this.renderer.toneMappingExposure = l.exposure;
    this.scene.environmentIntensity = l.light;
    [this.bloom.strength, this.bloom.radius, this.bloom.threshold] = l.bloom;
    this.lens = l;
    this.resize();
  }

  /** The part of the picture that no panel covers. The middle of the scene goes there. */
  setFree(left: number, right: number, top: number, bottom: number) {
    this.free = { left, right, top, bottom };
    this.resize();
  }

  private resize() {
    const w = Math.max(1, this.box.clientWidth), h = Math.max(1, this.box.clientHeight), f = this.free;
    this.renderer.setPixelRatio(this.ratio);
    this.renderer.setSize(w, h);
    this.composer.setPixelRatio(this.ratio);
    this.composer.setSize(w, h);
    if (!this.rich) this.bloom.setSize((w * this.ratio) / 2, (h * this.ratio) / 2);
    this.camera.aspect = w / h;
    this.camera.setViewOffset(w, h, (f.right - f.left) / 2, (f.bottom - f.top) / 2, w, h);
    this.camera.updateProjectionMatrix();
  }

  fly(position: T.Vector3, look: T.Vector3, ms = 1300) {
    const now = calmMotion();
    this.flight = { t0: performance.now(), ms: now ? 1 : ms, p: [this.camera.position.clone(), position.clone()], l: [this.controls.target.clone(), look.clone()] };
  }

  jump(position: T.Vector3, look: T.Vector3) {
    this.flight = null;
    this.camera.position.copy(position);
    this.controls.target.copy(look);
    this.controls.update();
  }

  /** Camera and target from which the whole scene fits the free part of the picture. */
  homeView(top: boolean): [T.Vector3, T.Vector3] {
    const w = this.box.clientWidth, h = Math.max(1, this.box.clientHeight), f = this.free, l = this.lens!;
    const fw = Math.max(120, w - f.left - f.right), fh = Math.max(120, h - f.top - f.bottom), t = Math.tan((l.fov * Math.PI) / 360) / h;
    const see = l.from(top ? 1 : fw / fh);
    const away = Math.max(see.width / 2 / (t * fw), (top ? see.width : see.height) / 2 / (t * fh));
    return [l.look.clone().add((top ? v3(0, 1, 0.001) : see.way.clone()).normalize().multiplyScalar(away)), l.look.clone()];
  }

  start() {
    void this.renderer.compileAsync(this.scene, this.camera).then(() => {
      if (!this.dead) this.renderer.setAnimationLoop(this.frame);
    });
  }

  private frame = () => {
    const now = performance.now(), ms = now - this.last, dt = Math.min(0.05, ms / 1000), f = this.flight;
    this.last = now;
    if (!calmMotion()) this.time += dt;
    if (f) {
      let k = Math.min(1, (now - f.t0) / f.ms);
      k = k < 0.5 ? 4 * k ** 3 : 1 - (-2 * k + 2) ** 3 / 2;
      this.camera.position.lerpVectors(f.p[0], f.p[1], k);
      this.controls.target.lerpVectors(f.l[0], f.l[1], k);
      if (k >= 1) this.flight = null;
    }
    this.controls.update();
    this.onFrame(this.time, dt);
    this.renderer.info.reset();
    this.composer.render();
    this.placeTags(now);

    /* A tab that was in the background has one long frame: that says nothing. */
    if (ms > 400) return;
    this.slow.push(ms);
    if (this.slow.length < 50) return;
    /* The middle one: a single long frame, when new data arrives, is no reason. */
    const each = this.slow.sort((a, b) => a - b)[25];
    this.slow = [];
    /* While shaders are being built the frames are slow whatever the size. */
    if (now - this.born < 2500) return;
    const most = Math.min(window.devicePixelRatio, 1.5) * (this.rich ? 1 : 0.85), old = this.ratio;
    if (each > 18.4) {
      if (this.good < 0) this.patience = Math.min(40, this.patience * 2);   /* the last step up was one too many */
      this.good = 0;
      this.ratio = Math.max(0.6, this.ratio * (each > 26 ? 0.84 : 0.93));
    } else if (++this.good > this.patience && this.ratio < most) {
      this.good = -1;
      this.ratio = Math.min(most, this.ratio * 1.07);
    }
    if (old !== this.ratio) this.resize();
  };

  setTags(tags: Tag[]) {
    const old = new Map(this.tags.map((t) => [t.tag.key, t]));
    this.tags = [...tags].sort((a, b) => b.weight - a.weight).map((tag) => {
      const was = old.get(tag.key);
      old.delete(tag.key);
      if (was && was.tag.text === tag.text && Boolean(was.tag.onClick) === Boolean(tag.onClick)) {
        was.el.dataset.tone = tag.tone ?? '';
        if (tag.onClick) was.el.onclick = tag.onClick;
        return { ...was, tag };
      }
      was?.el.remove();
      /* Names of devices are for the eye: the same devices can be reached by keyboard in the list. */
      const el = document.createElement('button');
      el.type = 'button';
      el.tabIndex = -1;
      el.className = 'map-tag';
      el.dataset.tone = tag.tone ?? '';
      el.append(Object.assign(document.createElement('span'), { textContent: tag.text }));
      if (tag.onClick) el.onclick = tag.onClick;
      el.style.visibility = 'hidden';
      this.tagBox.append(el);
      return { tag, el, w: 0, shown: false };
    });
    for (const t of old.values()) t.el.remove();
    this.nextTags = 0;
  }

  private placeTags(now: number) {
    const w = this.box.clientWidth, h = this.box.clientHeight, p = v3(), f = this.free, again = now > this.nextTags;
    if (again) this.nextTags = now + 160;
    const taken: Array<[number, number, number, number]> = [];
    for (const t of this.tags) {
      p.copy(t.tag.at).project(this.camera);
      const x = ((p.x + 1) / 2) * w, y = ((1 - p.y) / 2) * h;
      if (again) {
        t.w ||= t.el.offsetWidth;
        const half = t.w / 2 + 3, box: [number, number, number, number] = [x - half, y - 42, x + half, y - 12];
        const inside = p.z < 1 && box[0] > f.left && box[2] < w - f.right && box[1] > f.top && y < h - f.bottom;
        const show = inside && !taken.some((b) => b[0] < box[2] && b[2] > box[0] && b[1] < box[3] && b[3] > box[1]);
        if (show) taken.push(box);
        if (show !== t.shown || t.el.style.visibility === '') t.el.style.visibility = show ? 'visible' : 'hidden';
        t.shown = show;
      }
      if (t.shown) t.el.style.transform = `translate(${x.toFixed(1)}px,${y.toFixed(1)}px)`;
    }
  }

  stats() {
    const i = this.renderer.info.render;
    return { calls: i.calls, triangles: i.triangles, ratio: +this.ratio.toFixed(2), rich: this.rich };
  }

  dispose() {
    this.dead = true;
    this.renderer.setAnimationLoop(null);
    this.observer.disconnect();
    this.controls.dispose();
    this.tags.forEach((t) => t.el.remove());
    disposeTree(this.scene);
    this.scene.environment?.dispose();
    this.bloom.dispose();
    this.composer.dispose();
    this.renderer.dispose();
    this.renderer.forceContextLoss();
    this.renderer.domElement.remove();
  }
}

export function disposeTree(root: T.Object3D) {
  root.traverse((o) => {
    if (o instanceof T.InstancedMesh) o.dispose();
    if (o instanceof T.Mesh || o instanceof T.Points || o instanceof T.LineSegments) {
      o.geometry.dispose();
      for (const m of [o.material].flat() as T.Material[]) {
        if ('map' in m) (m.map as T.Texture | null)?.dispose();
        m.dispose();
      }
    }
    if (o instanceof T.Light) o.dispose();
    if ('getRenderTarget' in o) (o as unknown as { dispose(): void }).dispose();
  });
}
