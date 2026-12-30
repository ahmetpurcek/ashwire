import { useEffect, useRef } from 'react';
import * as T from 'three';
import type { DeviceKind } from '../lib/device';
import { BRAND, deviceModels, emberRock, studioEnvironment } from './deviceModels';

/** One device on a turntable. Its ring and its screen have the colour of what it does. */
export default function DeviceHero({ kind, attack, measured, onReady }: { kind: DeviceKind; attack: number; measured: boolean; onReady: () => void }) {
  const box = useRef<HTMLDivElement>(null);
  const rock = attack >= 80, tone = rock ? BRAND.crimson : attack >= 15 ? BRAND.amber : BRAND.ash;

  useEffect(() => {
    const el = box.current!;
    let r: T.WebGLRenderer;
    try {
      r = new T.WebGLRenderer({ antialias: true, alpha: true, powerPreference: 'low-power' });
    } catch {
      return;   /* no WebGL: the picture stays */
    }
    const w = el.clientWidth, h = el.clientHeight, glow = (c: string, p: number) => new T.Color(c).multiplyScalar(p);
    r.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    r.setSize(w, h);
    r.toneMapping = T.ACESFilmicToneMapping;
    r.toneMappingExposure = 1.25;
    r.shadowMap.enabled = true;
    el.append(r.domElement);

    const scene = new T.Scene(), cam = new T.PerspectiveCamera(26, w / h, 0.1, 50), turn = new T.Group();
    scene.environment = studioEnvironment(r);
    scene.environmentIntensity = 0.75;
    scene.add(turn);
    const key = new T.DirectionalLight(BRAND.ash, 2.6);
    key.position.set(-3, 5, 4);
    key.castShadow = true;
    key.shadow.mapSize.set(1024, 1024);
    Object.assign(key.shadow.camera, { left: -2, right: 2, top: 2.5, bottom: -1 });
    key.shadow.normalBias = 0.02;
    const rim = new T.PointLight(attack >= 15 ? tone : BRAND.warm, 14, 8);
    rim.position.set(1.8, 1.4, -1.6);
    scene.add(key, rim);

    let height = 1.9, time: { value: number } | null = null;
    if (rock) {
      const e = emberRock(0.85, 6);
      e.mesh.position.y = 1;
      e.mesh.castShadow = true;
      time = e.time;
      turn.add(e.mesh);
    } else {
      const m = deviceModels('hero', kind)[kind]!;
      const body = new T.Mesh(m.body, new T.MeshStandardMaterial({ vertexColors: true, roughness: 0.36, metalness: 0.5 }));
      body.castShadow = body.receiveShadow = true;
      turn.add(body, new T.Mesh(m.light, new T.MeshBasicMaterial({ vertexColors: true, color: !measured ? '#0A0A0C' : glow(tone, attack >= 15 ? 1.5 : 1) })));
      m.body.computeBoundingBox();
      height = m.body.boundingBox!.max.y;
    }
    const plate = new T.Mesh(new T.CylinderGeometry(1.15, 1.22, 0.1, 80), new T.MeshPhysicalMaterial({ color: '#3a3a40', metalness: 0.6, roughness: 0.22, clearcoat: 1 }));
    plate.position.y = -0.06;
    plate.receiveShadow = true;
    const ring = new T.Mesh(new T.TorusGeometry(1.15, 0.012, 8, 120), new T.MeshBasicMaterial({ color: glow(tone, 1.6) }));
    ring.rotation.x = Math.PI / 2;
    ring.position.y = -0.01;
    scene.add(plate, ring);
    const away = Math.max(5.4, height * 2.9);
    cam.position.set(0, height * 0.62 + 1.1, away);
    cam.lookAt(0, height * 0.47, 0);

    const still = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const t0 = performance.now();
    const draw = () => {
      const t = still ? 0 : (performance.now() - t0) / 1000;
      turn.rotation.y = -0.5 + t * 0.35;
      if (time) time.value = t;
      r.render(scene, cam);
    };
    draw();
    onReady();
    if (!still) r.setAnimationLoop(draw);
    return () => {
      r.setAnimationLoop(null);
      scene.traverse((o) => {
        if (o instanceof T.Mesh) {
          o.geometry.dispose();
          (o.material as T.Material).dispose();
        }
      });
      scene.environment?.dispose();
      r.dispose();
      r.forceContextLoss();
      r.domElement.remove();
    };
  }, [kind, rock, tone, attack >= 15, measured]);   // eslint-disable-line react-hooks/exhaustive-deps

  return <div ref={box} className="dv-hero-3d" aria-hidden="true" />;
}
