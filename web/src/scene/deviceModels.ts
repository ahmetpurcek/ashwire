/*
 * The devices as 3D models, made of boxes and cylinders in code: no files, no
 * licences. Each kind has two meshes: the body, and what gives light (screens,
 * lamps), whose brightness and colour carry data.
 */
import * as T from 'three';
import { mergeGeometries } from 'three/examples/jsm/utils/BufferGeometryUtils.js';
import { RoundedBoxGeometry } from 'three/examples/jsm/geometries/RoundedBoxGeometry.js';
import type { DeviceKind } from '../lib/device';

export const BRAND = { ash: '#ECE8E2', crimson: '#F0343A', amber: '#FAB024', green: '#26D67E', warm: '#EDD8CD', kor: '#F46631' };   /* kor: from the gradient of the logo, a little behind the crimson */

/* near = close to the camera, far = without the parts nobody can see there */
export type Detail = 'hero' | 'near' | 'far';
export interface DeviceModel {
  body: T.BufferGeometry;
  light: T.BufferGeometry;
}

const METAL = '#8d8b88', DARK = '#1b1b1f', MID = '#3a3a40', PALE = '#c9c5be', BLACK = '#0b0b0d';
type Part = [g: T.BufferGeometry, color: string, x?: number, y?: number, z?: number, rx?: number, ry?: number, rz?: number];

class Kit {
  private body: T.BufferGeometry[] = [];
  private light: T.BufferGeometry[] = [];
  constructor(private detail: Detail) {}

  private put(to: T.BufferGeometry[], [geo, color, x = 0, y = 0, z = 0, rx = 0, ry = 0, rz = 0]: Part) {
    if (this.detail === 'far') {
      geo.computeBoundingBox();
      const s = geo.boundingBox!.getSize(new T.Vector3());
      const [a, b] = [s.x, s.y, s.z].sort((p, q) => q - p);
      if (to === this.body ? a < 0.2 || (b < 0.05 && a < 0.6) : a < 0.026) return;
    }
    const g = geo.index ? geo.toNonIndexed() : geo;
    for (const k of Object.keys(g.attributes)) if (k !== 'position' && k !== 'normal') g.deleteAttribute(k);
    if (rx) g.rotateX(rx);
    if (ry) g.rotateY(ry);
    if (rz) g.rotateZ(rz);
    g.translate(x, y, z);
    const n = g.attributes.position.count, c = new T.Color(color), rgb = new Float32Array(n * 3);
    for (let i = 0; i < n; i++) rgb.set([c.r, c.g, c.b], i * 3);
    g.setAttribute('color', new T.BufferAttribute(rgb, 3));
    to.push(g);
  }

  b = (...p: Part) => this.put(this.body, p);
  l = (...p: Part) => this.put(this.light, p);
  done = (): DeviceModel => ({ body: mergeGeometries(this.body), light: mergeGeometries(this.light) });
}

export function deviceModels(detail: Detail, only?: DeviceKind): Partial<Record<DeviceKind, DeviceModel>> {
  const far = detail === 'far', seg = detail === 'hero' ? 4 : 1;
  const X = (w: number, h: number, d: number) => new T.BoxGeometry(w, h, d);
  const R = (w: number, h: number, d: number, r = 0.03, s = 2) => (far ? X(w, h, d) : new RoundedBoxGeometry(w, h, d, s, r));
  const Cy = (a: number, b: number, h: number, n = 14) => new T.CylinderGeometry(a, b, h, far ? Math.min(n, 10) : n);
  const To = (r: number, t: number, n = 24) => new T.TorusGeometry(r, t, far ? 3 : 8, far ? 16 : n);
  const G = BRAND.green;

  const make: Record<DeviceKind, (k: Kit) => void> = {
    server(k) {
      k.b(R(0.98, 2.1, 1.05, 0.04, seg), DARK, 0, 1.09);
      k.b(X(0.86, 1.92, 0.02), BLACK, 0, 1.09, 0.525);
      for (const x of [-0.46, 0.46]) k.b(X(0.035, 1.98, 0.05), METAL, x, 1.09, 0.53);
      for (let i = 0; i < 11; i++) {
        const y = 0.25 + i * 0.168, vent = i % 4 === 3;
        k.b(R(0.82, 0.14, 0.05, 0.012, 1), vent ? '#26262b' : MID, 0, y, 0.545);
        for (const x of [-0.385, 0.385]) k.b(X(0.012, 0.1, 0.03), METAL, x, y, 0.58);
        if (vent) for (let j = 0; j < 8; j++) k.b(X(0.035, 0.07, 0.01), BLACK, -0.26 + j * 0.055, y, 0.573);
        else for (let j = 0; j < 3; j++) k.b(X(0.16, 0.095, 0.012), DARK, -0.24 + j * 0.18, y, 0.572);
        k.l(X(0.05, 0.022, 0.012), PALE, 0.29, y + 0.02, 0.578);
        if (i % 2) k.l(X(0.022, 0.022, 0.012), G, 0.34, y - 0.025, 0.578);
      }
      for (let i = 0; i < 4; i++) k.b(Cy(0.13, 0.13, 0.03, 18), MID, -0.22 + (i % 2) * 0.44, 2.155, -0.22 + (i >> 1) * 0.44);
      for (const x of [-0.4, 0.4]) for (const z of [-0.42, 0.42]) k.b(Cy(0.04, 0.05, 0.06, 8), METAL, x, 0.03, z);
      k.l(X(0.86, 0.012, 0.012), PALE, 0, 2.075, 0.54);
    },
    switch(k) {
      k.b(R(0.98, 1.05, 0.8, 0.03, seg), DARK, 0, 0.55);
      for (let u = 0; u < 4; u++) {
        const y = 0.25 + u * 0.22;
        k.b(R(0.86, 0.17, 0.05, 0.01, 1), MID, 0, y, 0.405);
        for (let j = 0; j < 12; j++) {
          for (const dy of [0.025, -0.035]) k.b(X(0.045, 0.05, 0.012), BLACK, -0.36 + j * 0.058, y + dy, 0.432);
          if ((j * 7 + u * 3) % 5) k.l(X(0.03, 0.01, 0.01), (j + u) % 3 ? G : PALE, -0.36 + j * 0.058, y + 0.058, 0.434);
        }
        for (let j = 0; j < 3; j++) {
          const v = (x: number, h: number, z: number) => new T.Vector3(x, h, z);
          const cable = new T.QuadraticBezierCurve3(v(-0.3 + j * 0.2, y - 0.03, 0.44), v(-0.2 + j * 0.2, y - 0.16, 0.6), v(0.02 + j * 0.13, Math.max(0.1, y - 0.24), 0.45));
          k.b(new T.TubeGeometry(cable, 8, 0.013, 5), j % 2 ? PALE : METAL);
        }
      }
    },
    router(k) {
      k.b(R(1.5, 0.28, 0.95, 0.07, seg), MID, 0, 0.2);
      k.b(R(1.3, 0.03, 0.75, 0.012, 1), DARK, 0, 0.35);
      for (let i = 0; i < 9; i++) k.b(X(1, 0.012, 0.025), BLACK, 0, 0.368, -0.28 + i * 0.07);
      for (const x of [-0.62, -0.2, 0.2, 0.62]) {
        k.b(Cy(0.05, 0.05, 0.08, 12), METAL, x, 0.36, -0.44);
        k.b(Cy(0.022, 0.035, 0.95, 10), DARK, x, 0.86, -0.47, -0.12);
      }
      for (let i = 0; i < 6; i++) {
        k.b(X(0.14, 0.11, 0.02), BLACK, -0.52 + i * 0.17, 0.19, 0.476);
        k.l(X(0.05, 0.016, 0.01), PALE, -0.52 + i * 0.17, 0.275, 0.478);
      }
      k.l(X(1.32, 0.014, 0.012), PALE, 0, 0.1, 0.47);
    },
    nas(k) {
      k.b(R(1.15, 0.92, 0.95, 0.05, seg), DARK, 0, 0.5);
      for (let i = 0; i < 5; i++) {
        const x = -0.4 + i * 0.2;
        k.b(R(0.17, 0.7, 0.04, 0.015, 1), MID, x, 0.5, 0.475);
        k.b(X(0.1, 0.02, 0.03), METAL, x, 0.75, 0.5);
        k.b(X(0.11, 0.3, 0.01), BLACK, x, 0.45, 0.497);
        k.l(X(0.022, 0.05, 0.01), i === 1 ? G : PALE, x, 0.23, 0.499);
      }
    },
    pc(k) {
      k.b(R(1.18, 0.7, 0.05, 0.02, seg), DARK, -0.12, 0.72, -0.12);
      k.l(X(1.1, 0.62, 0.01), PALE, -0.12, 0.725, -0.09);
      k.b(X(0.09, 0.34, 0.05), METAL, -0.12, 0.24, -0.17);
      k.b(R(0.42, 0.03, 0.28, 0.012, 1), METAL, -0.12, 0.02, -0.13);
      for (let i = 0; i < 4; i++) k.b(X(0.3 - 0.05 * (i % 2), 0.028, 0.004), '#1a1a1d', -0.45 + 0.02 * i, 0.94 - i * 0.075, -0.083);
      k.b(X(0.5, 0.36, 0.004), '#33333a', 0.1, 0.7, -0.083);
      k.b(R(0.72, 0.03, 0.24, 0.01, 1), MID, -0.14, 0.02, 0.3);
      for (let i = 0; i < 4; i++) for (let j = 0; j < 11; j++) k.b(X(0.045, 0.012, 0.036), PALE, -0.445 + j * 0.061, 0.04, 0.22 + i * 0.052);
      k.b(R(0.09, 0.035, 0.14, 0.015, 1), PALE, 0.36, 0.02, 0.3);
      k.b(R(0.26, 0.62, 0.6, 0.02, seg), DARK, 0.72, 0.32, -0.05);
      k.l(X(0.012, 0.5, 0.012), PALE, 0.6, 0.32, 0.255);
      for (let i = 0; i < 2; i++) k.b(To(0.075, 0.012, 18), METAL, 0.73, 0.2 + i * 0.2, 0.255);
    },
    laptop(k) {
      k.b(R(1, 0.045, 0.68, 0.018, seg), METAL, 0, 0.03);
      k.b(X(0.86, 0.006, 0.3), DARK, 0, 0.055, -0.08);
      for (let i = 0; i < 4; i++) for (let j = 0; j < 12; j++) k.b(X(0.055, 0.012, 0.052), '#2b2b30', -0.385 + j * 0.07, 0.06, -0.19 + i * 0.07);
      k.b(X(0.28, 0.004, 0.16), '#77756f', 0, 0.055, 0.2);
      k.b(R(1, 0.66, 0.03, 0.014, seg), METAL, 0, 0.37, -0.43, -0.26);
      k.l(X(0.92, 0.57, 0.006), PALE, 0, 0.374, -0.41, -0.26);
      k.b(X(0.46, 0.3, 0.004), '#33333a', 0.14, 0.36, -0.4, -0.26);
      for (let i = 0; i < 4; i++) k.b(X(0.2, 0.024, 0.004), '#1a1a1d', -0.29, 0.5 - i * 0.07, -0.436 + i * 0.018, -0.26);
    },
    phone(k) {
      k.b(R(0.44, 0.9, 0.05, 0.045, seg), DARK, 0, 0.52, 0, -0.28);
      k.l(R(0.39, 0.82, 0.012, 0.02, 1), PALE, 0, 0.527, 0.024, -0.28);
      for (let i = 0; i < 3; i++) for (let j = 0; j < 3; j++) k.b(X(0.075, 0.075, 0.004), ['#44444c', '#2b2b30', '#66645f'][(i + j) % 3], -0.11 + j * 0.11, 0.5 + i * 0.12, 0.038 - i * 0.034, -0.28);
      k.b(R(0.4, 0.03, 0.3, 0.012, 1), METAL, 0, 0.02, -0.04);
      k.b(X(0.16, 0.34, 0.02), METAL, 0, 0.18, -0.12, 0.2);
    },
    camera(k) {
      k.b(Cy(0.2, 0.24, 0.05, 20), MID, 0, 0.025);
      k.b(Cy(0.045, 0.055, 1.5, 12), METAL, 0, 0.78);
      k.b(R(0.12, 0.1, 0.5, 0.03, seg), METAL, 0, 1.52, 0.18);
      k.b(Cy(0.27, 0.27, 0.14, 28), PALE, 0, 1.5, 0.42);
      k.b(new T.SphereGeometry(0.235, 24, 14, 0, 6.3, 1.57, 1.57), BLACK, 0, 1.43, 0.42);
      k.b(Cy(0.07, 0.08, 0.07, 16), MID, 0, 1.27, 0.55, 1);
      k.l(To(0.25, 0.012, 32), PALE, 0, 1.43, 0.42, 1.571);
      k.l(new T.SphereGeometry(0.035, 10, 8), PALE, 0, 1.24, 0.585);
    },
    tv(k) {
      k.b(R(1.9, 1.1, 0.07, 0.025, seg), DARK, 0, 1, 0);
      k.l(X(1.8, 1, 0.01), PALE, 0, 1.005, 0.036);
      k.b(X(0.9, 0.62, 0.004), '#33333a', -0.3, 1.05, 0.043);
      for (let i = 0; i < 4; i++) k.b(X(0.5, 0.05, 0.004), '#1a1a1d', 0.52, 1.32 - i * 0.13, 0.043);
      k.b(X(0.12, 0.42, 0.06), METAL, 0, 0.26);
      k.b(R(0.8, 0.04, 0.42, 0.015, 1), METAL, 0, 0.02);
    },
    printer(k) {
      k.b(R(1, 0.5, 0.8, 0.05, seg), PALE, 0, 0.55);
      k.b(R(1, 0.26, 0.8, 0.03, seg), METAL, 0, 0.16);
      k.b(R(0.95, 0.12, 0.6, 0.03, seg), MID, 0, 0.86, -0.05);
      k.b(X(0.7, 0.05, 0.3), BLACK, 0, 0.62, 0.32);
      k.b(X(0.55, 0.012, 0.34), BRAND.ash, 0, 0.61, 0.5, 0.12);
      k.b(X(0.6, 0.03, 0.02), DARK, 0, 0.2, 0.41);
      k.l(X(0.24, 0.13, 0.012), PALE, 0.3, 0.78, 0.33, -0.5);
    },
    ap(k) {
      k.b(Cy(0.42, 0.46, 0.09, 36), PALE, 0, 1.62);
      k.b(Cy(0.03, 0.03, 1.55, 10), METAL, 0, 0.8);
      k.b(Cy(0.18, 0.22, 0.04, 18), MID, 0, 0.02);
      k.l(To(0.3, 0.018, 40), PALE, 0, 1.675, 0, 1.571);
    },
    iot(k) {
      k.b(Cy(0.36, 0.4, 0.95, 40), MID, 0, 0.5);
      k.b(Cy(0.37, 0.37, 0.05, 40), DARK, 0, 0.995);
      for (let i = 0; i < 9; i++) k.b(To(0.385, 0.008, 40), DARK, 0, 0.14 + i * 0.085, 0, 1.571);
      k.l(To(0.27, 0.016, 40), PALE, 0, 1.022, 0, 1.571);
      k.l(X(0.05, 0.05, 0.02), G, 0, 0.86, 0.375);
    },
    unknown(k) {
      k.b(R(0.8, 0.8, 0.8, 0.06, seg), DARK, 0, 0.45, 0, 0, 0.5);
      k.l(X(0.3, 0.03, 0.012), PALE, 0.1, 0.5, 0.42, 0, 0.2);
    },
  };

  const out: Partial<Record<DeviceKind, DeviceModel>> = {};
  for (const kind of only ? [only] : (Object.keys(make) as DeviceKind[])) {
    const k = new Kit(detail);
    make[kind](k);
    out[kind] = k.done();
  }
  return out;
}

const CRACKS = `
vec3 h3(vec3 p){p=vec3(dot(p,vec3(127.1,311.7,74.7)),dot(p,vec3(269.5,183.3,246.1)),dot(p,vec3(113.5,271.9,124.6)));return fract(sin(p)*43758.5453);}
float crack(vec3 x){vec3 n=floor(x),f=fract(x);float a=8.,b=8.;for(int i=-1;i<=1;i++)for(int j=-1;j<=1;j++)for(int k=-1;k<=1;k++){vec3 g=vec3(i,j,k);vec3 r=g+h3(n+g)-f;float d=dot(r,r);if(d<a){b=a;a=d;}else if(d<b)b=d;}return sqrt(b)-sqrt(a);}`;

/** The ember of the logo: a device that is attacking right now. */
export function emberRock(radius: number, detail = 5, glow = ['.87,.035,.042', '.95,.43,.018'], stone = '#1a1718') {
  const geo = new T.IcosahedronGeometry(radius, detail), p = geo.attributes.position, v = new T.Vector3();
  for (let i = 0; i < p.count; i++) {
    v.fromBufferAttribute(p, i);
    const n = v.clone().normalize();
    v.multiplyScalar(1 + 0.13 * Math.sin(n.x * 4.1 + 1) * Math.cos(n.y * 3.7) + 0.08 * Math.sin(n.z * 7.3 + n.x * 5) + 0.04 * Math.sin(n.y * 17 + n.z * 13));
    p.setXYZ(i, v.x, v.y, v.z);
  }
  geo.computeVertexNormals();
  const mat = new T.MeshStandardMaterial({ color: stone, roughness: 0.72, metalness: 0.15, flatShading: true });
  const time = { value: 0 }, heat = { value: 1 }, s1 = (1.7 / radius).toFixed(2), s2 = (4.42 / radius).toFixed(2);
  mat.customProgramCacheKey = () => `ember${s1}${glow}`;
  mat.onBeforeCompile = (s) => {
    s.uniforms.uTime = time;
    s.uniforms.uHeat = heat;
    s.vertexShader = s.vertexShader.replace('#include <common>', '#include <common>\nvarying vec3 vAt;').replace('#include <begin_vertex>', '#include <begin_vertex>\nvAt=position;');
    s.fragmentShader = s.fragmentShader
      .replace('#include <common>', `#include <common>\nvarying vec3 vAt;uniform float uTime,uHeat;${CRACKS}`)
      .replace(
        '#include <emissivemap_fragment>',
        `float c1=crack(vAt*${s1}+3.),c2=crack(vAt*${s2}+9.);float br=.75+.25*sin(uTime*1.6+vAt.y*3.+c2*4.);
         float e=smoothstep(.13,.0,c1)*br,e2=smoothstep(.09,.0,c2)*.35*smoothstep(.5,.05,c1);
         totalEmissiveRadiance+=uHeat*(vec3(${glow[0]})*(e*2.3+e2*1.5+smoothstep(.55,.0,c1)*.12)+vec3(${glow[1]})*pow(e,3.)*3.);`,
      );
  };
  return { mesh: new T.Mesh(geo, mat), time, heat };
}

/** Soft boxes of a photo studio, so that metal and glass have something to reflect. */
export function studioEnvironment(renderer: T.WebGLRenderer): T.Texture {
  const scene = new T.Scene();
  scene.background = new T.Color('#101013');
  const box = (w: number, h: number, x: number, y: number, z: number, color: string, power: number) => {
    const m = new T.Mesh(new T.PlaneGeometry(w, h), new T.MeshBasicMaterial({ color: new T.Color(color).multiplyScalar(power), side: T.DoubleSide }));
    m.position.set(x, y, z);
    m.lookAt(0, 0, 0);
    scene.add(m);
  };
  box(9, 2.2, 0, 9, 3, BRAND.ash, 7);
  box(1, 9, -9, 2, 3, BRAND.ash, 5);
  box(1.6, 7, 9, 1, -3, BRAND.warm, 3);
  box(14, 0.5, 0, 1.5, -10, BRAND.ash, 5);
  box(6, 1, 4, -2, 10, BRAND.ash, 1.2);
  box(30, 30, 0, -9, 0, '#17171a', 1);
  const pmrem = new T.PMREMGenerator(renderer), tex = pmrem.fromScene(scene, 0.025).texture;
  pmrem.dispose();
  return tex;
}
