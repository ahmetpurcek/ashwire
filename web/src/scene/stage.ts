/*
 * The stage of the 3D map: renderer, light that blooms, camera, name tags. What
 * stands on it comes from the two views. A picture that stands still is always as
 * sharp as the screen. Only while the camera moves, and only when the card is too
 * slow for all pixels, it draws fewer.
 */
import * as T from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';
import { EffectComposer } from 'three/examples/jsm/postprocessing/EffectComposer.js';
import { OutputPass } from 'three/examples/jsm/postprocessing/OutputPass.js';
import { UnrealBloomPass } from 'three/examples/jsm/postprocessing/UnrealBloomPass.js';
import { studioEnvironment } from './deviceModels';
import { LIVELY, ScenePass } from './scenePass';
import { SceneGlass } from './sceneGlass';

export const v3 = (x = 0, y = 0, z = 0) => new T.Vector3(x, y, z);
export const glow = (color: string, power: number) => new T.Color(color).multiplyScalar(power);
export const calmMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;

/** The size of one pixel of the screen, at a distance of 1. Lines are never thinner than that. */
export const PIXEL = { value: 0.001 };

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

/** So many pixels of a scene that is never at rest a small card draws at most. */
const LIVELY_PIXELS = 1.5e6;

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
  /**
   * 1 down to 0.2: how much of a lively scene this card draws in time. Such a scene is
   * never at rest, so a card that falls behind would slow the whole desktop down.
   */
  share = 1;
  onShare: (share: number) => void = () => {};
  /** A lively scene on a small card goes straight to the window: no light that blooms, no passes in between. */
  readonly plain: boolean;

  private composer: EffectComposer;
  private bloom: UnrealBloomPass;
  private scenePass: ScenePass;
  /** the blurred glass of the panels over the map */
  private glass: SceneGlass | null = null;
  /** pixels drawn per CSS pixel: now, and while the camera moves */
  private ratio: number;
  private quick: number;
  private moving = false;
  private movedAt = 0;
  private lastAt = v3();
  private lastTurn = new T.Quaternion();
  private flight: { t0: number; ms: number; p: [T.Vector3, T.Vector3]; l: [T.Vector3, T.Vector3] } | null = null;
  private lens: Lens | null = null;
  private free = { left: 0, right: 0, top: 0, bottom: 0 };
  private tags: Array<{ tag: Tag; el: HTMLElement; w: number; shown: boolean }> = [];
  private observer: ResizeObserver;
  private last = performance.now();
  private slow: number[] = [];
  private born = performance.now();
  private most = 1;
  private calmAt = 0;
  private nextTags = 0;
  private dead = false;

  /** `lively`: nothing in this scene stands still, so it is drawn whole each time. */
  constructor(private box: HTMLElement, private tagBox: HTMLElement, private lively = false) {
    this.renderer = new T.WebGLRenderer({ antialias: lively, powerPreference: 'high-performance' });
    const r = this.renderer;
    this.rich = strongGpu(r.getContext());
    this.plain = lively && !this.rich;
    this.ratio = this.sharp();
    this.quick = this.rich ? this.ratio : Math.min(lively ? Math.sqrt(LIVELY_PIXELS / Math.max(1, box.clientWidth * box.clientHeight)) : 1, this.ratio);
    r.shadowMap.enabled = true;
    r.shadowMap.autoUpdate = false;   /* nothing that throws one moves by itself */
    r.toneMapping = T.ACESFilmicToneMapping;
    r.info.autoReset = false;
    box.prepend(r.domElement);
    this.scene.background = new T.Color('#0A0A0C');
    this.scene.environment = studioEnvironment(r);
    this.camera.layers.enable(1);
    this.camera.layers.enable(LIVELY);

    this.controls = new OrbitControls(this.camera, r.domElement);
    Object.assign(this.controls, { enableDamping: true, dampingFactor: 0.12, maxPolarAngle: 1.5, minDistance: 4, maxDistance: 190, zoomToCursor: true });
    this.controls.addEventListener('start', () => (this.flight = null));

    const target = new T.WebGLRenderTarget(4, 4, { type: T.HalfFloatType, samples: this.rich ? 4 : 0 });
    this.composer = new EffectComposer(r, target);
    this.bloom = new UnrealBloomPass(new T.Vector2(4, 4), 0.5, 0.6, 0.85);
    this.scenePass = new ScenePass(this.scene, this.camera, this.rich);
    this.composer.addPass(this.scenePass);
    this.composer.addPass(this.bloom);
    if (!lively) this.composer.addPass((this.glass = new SceneGlass(r.domElement)));
    this.composer.addPass(new OutputPass());

    this.observer = new ResizeObserver(() => this.resize());
    this.observer.observe(box);
    this.resize();
  }

  /** What the screen has. Beyond twice the CSS pixels nobody sees a difference. */
  private sharp() {
    return Math.min(window.devicePixelRatio, 2);
  }

  /** Something that does not move by itself looks different now: draw it and its shadow once more. */
  changed() {
    this.renderer.shadowMap.needsUpdate = true;
    this.scenePass.stale = true;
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
    this.ratio = this.moving ? Math.min(this.quick, this.sharp()) : this.sharp();
    if (this.plain) this.ratio = Math.max(0.5, Math.min(this.quick, this.sharp()) * Math.min(1, 0.5 + this.share * 0.6));
    this.renderer.setPixelRatio(this.ratio);
    this.renderer.setSize(w, h);
    if (!this.plain) {
      this.composer.setPixelRatio(this.ratio);
      this.composer.setSize(w, h);
    }
    if (!this.plain) this.bloom.setSize(w * (this.rich ? this.ratio : 0.5), h * (this.rich ? this.ratio : 0.5));   /* a glow has no edges to lose */
    this.camera.aspect = w / h;
    this.camera.setViewOffset(w, h, (f.right - f.left) / 2, (f.bottom - f.top) / 2, w, h);
    this.camera.updateProjectionMatrix();
    PIXEL.value = (2 * Math.tan((this.camera.fov * Math.PI) / 360)) / (h * this.ratio);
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
    const now = performance.now();
    /* a screen with 120 or 180 pictures a second does not need as many of these */
    if ((this.lively || !this.rich) && now - this.last < 13) return;
    const ms = now - this.last, dt = Math.min(0.05, ms / 1000), f = this.flight;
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
    this.camera.updateMatrixWorld();
    /* The camera glides to a stop for a long time. Less than half a pixel is standing still. */
    const c = this.camera, pixel = (c.fov * Math.PI) / 180 / this.box.clientHeight / 2;
    if (c.position.distanceTo(this.lastAt) > c.position.distanceTo(this.controls.target) * pixel || c.quaternion.angleTo(this.lastTurn) > pixel) {
      this.lastAt.copy(c.position);
      this.lastTurn.copy(c.quaternion);
      this.movedAt = now;
      this.scenePass.stale = true;
    }
    const moving = this.lively || now - this.movedAt < 100;
    if (moving !== this.moving) {
      this.moving = moving;
      this.slow = [];
      if (this.quick !== this.sharp()) this.resize();
    }
    /* A strong card draws everything anew each time: its glass bends what moves behind it. */
    this.scenePass.still = !moving && !this.rich;
    this.renderer.info.reset();
    if (this.plain) this.renderer.render(this.scene, this.camera);
    else this.composer.render();
    this.glass?.place(this.renderer);
    this.placeTags(now);

    if (this.plain) return this.keepUp(now, ms);

    /* A tab that was in the background has one long frame: that says nothing. */
    if (!moving || ms > 400 || now - this.born < 2500) return;
    this.slow.push(ms);
    if (this.slow.length < 24) return;
    const each = this.slow.sort((a, b) => a - b)[12], old = this.quick;
    this.slow = [];
    if (each > 22) this.quick = Math.max(1, this.quick * 0.88);
    else if (each < 14) this.quick = Math.min(this.sharp(), this.quick * 1.1);
    if (Math.abs(old - this.quick) > 0.01) this.resize();
  };

  /** Less ash and fewer pixels until the card is in time again. What was too much once is not tried again. */
  private keepUp(now: number, ms: number) {
    if (ms > 1000 || now - this.born < 700) return;
    this.slow.push(ms);
    if (this.slow.length < (ms > 60 ? 5 : 20)) return;
    const each = this.slow.sort((a, b) => a - b)[this.slow.length >> 1], old = this.share;
    this.slow = [];
    if (each > 21) {
      this.most = Math.max(0.2, old * 0.9);
      this.share = Math.max(0.2, old * (each > 45 ? 0.45 : 0.75));
      this.calmAt = now;
    } else if (each < 18.5 && now - this.calmAt > 2500) {
      this.share = Math.min(this.most, old * 1.15);
      this.calmAt = now;
    }
    if (Math.abs(this.share - old) < 0.01) return;
    this.onShare(this.share);
    this.resize();   /* the pixels shrink with the share; a new size empties the window, so it is drawn again at once */
    this.renderer.render(this.scene, this.camera);
  }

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
      if (t.shown) t.el.style.transform = `translate(${Math.round(x)}px,${Math.round(y)}px)`;
    }
  }

  stats() {
    const i = this.renderer.info.render;
    return { calls: i.calls, triangles: i.triangles, ratio: +this.ratio.toFixed(2), quick: +this.quick.toFixed(2), still: this.scenePass.still, rich: this.rich };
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
    this.scenePass.dispose();
    this.glass?.dispose();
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
