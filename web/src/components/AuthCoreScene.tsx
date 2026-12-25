import { useEffect, useRef } from 'react';
import * as THREE from 'three';

const VERTEX_SHADER = /* glsl */ `
  attribute vec3 aColor;
  attribute float aSize;
  attribute float aPhase;
  attribute vec3 aOrbit;
  attribute vec3 aAxis;

  uniform float uTime;
  uniform float uPixelRatio;
  uniform vec3 uPointer;
  uniform float uPointerStrength;

  varying vec3 vColor;
  varying float vAlpha;

  vec3 rotateAxis(vec3 v, vec3 axis, float angle) {
    float s = sin(angle);
    float c = cos(angle);
    float oc = 1.0 - c;
    return v * c + cross(axis, v) * s + axis * dot(axis, v) * oc;
  }

  void main() {
    float orbitSpeed = aOrbit.x;
    float driftAmp = aOrbit.y;
    float baseAlpha = aOrbit.z;

    // Continuous orbital flow around each particle's stream axis
    vec3 pos = rotateAxis(position, aAxis, uTime * orbitSpeed);

    // Subtle organic 3D turbulence so the sculpture breathes like suspended ash/dust
    float t = uTime * 0.65 + aPhase;
    pos.x += sin(t * 1.13 + pos.y * 1.45) * driftAmp;
    pos.y += cos(t * 0.97 + pos.z * 1.45) * driftAmp;
    pos.z += sin(t * 1.07 + pos.x * 1.45) * driftAmp;

    // Subtle localized cursor dust breeze (no exaggerated swelling or blow-up)
    float boost = 0.0;
    if (uPointerStrength > 0.001) {
      vec3 diff = pos - uPointer;
      float dist = length(diff);
      float influence = exp(-dist * dist * 1.65) * uPointerStrength;
      if (influence > 0.001) {
        vec3 dir = normalize(diff + vec3(0.0001));
        vec3 swirl = normalize(cross(aAxis, dir) + vec3(0.0001));
        pos += (dir * 0.13 + swirl * 0.09) * influence;
        boost = influence;
      }
    }

    vec4 mvPosition = modelViewMatrix * vec4(pos, 1.0);
    float depth = max(1.5, -mvPosition.z);

    // Gentle per-mote shimmer
    float twinkle = 0.72 + 0.28 * sin(uTime * 1.9 + aPhase * 3.1);

    gl_PointSize = clamp(aSize * uPixelRatio * (18.5 / depth), 1.2, 16.0);
    gl_Position = projectionMatrix * mvPosition;

    // Gentle warm ember glint where the cursor brushes past
    vec3 highlight = vec3(1.0, 0.78, 0.42);
    vColor = mix(aColor, highlight, boost * 0.22);
    vAlpha = clamp(baseAlpha * twinkle + boost * 0.08, 0.05, 1.0);
  }
`;

const FRAGMENT_SHADER = /* glsl */ `
  varying vec3 vColor;
  varying float vAlpha;

  void main() {
    vec2 centered = gl_PointCoord - vec2(0.5);
    float d = length(centered);
    if (d > 0.5) discard;

    // Soft glowing dust mote with bright pinpoint center and smoky falloff
    float soft = 1.0 - smoothstep(0.0, 0.5, d);
    float core = pow(soft, 2.35);
    float halo = pow(soft, 1.25) * 0.24;
    float alpha = (core + halo) * vAlpha;

    gl_FragColor = vec4(vColor, alpha);
  }
`;

/**
 * Interactive mouse-controlled 3D Ashwire Luminous Dust Sculpture ("Kor Düğüm" Particle Cloud)
 * - Pure 3D volumetric dust & ember particles (no solid geometric meshes)
 * - Hover cursor gently parts and swirls nearby dust motes in 3D space
 * - Click & drag 360° orbit rotation with smooth momentum inertia
 * - Scroll wheel bounded zoom & aspect-aware auto-fit
 * - Respects prefers-reduced-motion & pauses when tab is hidden
 */
export function AuthCoreScene() {
  const hostRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const container = hostRef.current;
    if (!container) return;

    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({
        antialias: true,
        alpha: true,
        powerPreference: 'high-performance',
      });
    } catch {
      return;
    }

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    renderer.setPixelRatio(dpr);
    renderer.setClearColor(0x000000, 0);

    const canvas = renderer.domElement;
    canvas.className = 'auth-3d-canvas';
    container.appendChild(canvas);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(42, 1, 0.1, 100);
    let baseZoom = 8.9;
    let targetZoom = baseZoom;
    let currentZoom = baseZoom;
    camera.position.set(0, 0, currentZoom);

    // Master interactive rig
    const rig = new THREE.Group();
    scene.add(rig);

    // Brand palette (Ashwire Ember Crimson, Ember Amber, Ash White, Signal Green, Telemetry Steel)
    const cCrimson = new THREE.Color(0xf0343a);
    const cCrimsonBright = new THREE.Color(0xff565b);
    const cAmber = new THREE.Color(0xfab024);
    const cAmberSoft = new THREE.Color(0xffd073);
    const cAsh = new THREE.Color(0xece8e2);
    const cSignal = new THREE.Color(0x26d67e);
    const cSteel = new THREE.Color(0x7ba6d4);

    // Deterministic-ish fast PRNG so the cloud looks balanced every load
    let seed = 0x5a7f31c9;
    const rand = () => {
      seed = (seed * 1664525 + 1013904223) >>> 0;
      return seed / 4294967296;
    };
    const gaussian = () => (rand() + rand() + rand() - 1.5) * 0.66;

    const totalCount = 6600;
    const positions = new Float32Array(totalCount * 3);
    const colors = new Float32Array(totalCount * 3);
    const sizes = new Float32Array(totalCount);
    const phases = new Float32Array(totalCount);
    const orbits = new Float32Array(totalCount * 3);
    const axes = new Float32Array(totalCount * 3);

    const tmpColor = new THREE.Color();
    const tmpVec = new THREE.Vector3();
    const tmpAxis = new THREE.Vector3();
    const tmpQuat = new THREE.Quaternion();
    const upVec = new THREE.Vector3(0, 1, 0);

    let idx = 0;
    const pushParticle = (
      x: number,
      y: number,
      z: number,
      color: THREE.Color,
      size: number,
      orbitSpeed: number,
      driftAmp: number,
      alpha: number,
      axis: THREE.Vector3,
    ) => {
      if (idx >= totalCount) return;
      const i3 = idx * 3;
      positions[i3] = x;
      positions[i3 + 1] = y;
      positions[i3 + 2] = z;

      colors[i3] = color.r;
      colors[i3 + 1] = color.g;
      colors[i3 + 2] = color.b;

      sizes[idx] = size;
      phases[idx] = rand() * Math.PI * 2;

      orbits[i3] = orbitSpeed;
      orbits[i3 + 1] = driftAmp;
      orbits[i3 + 2] = alpha;

      axes[i3] = axis.x;
      axes[i3 + 1] = axis.y;
      axes[i3 + 2] = axis.z;
      idx++;
    };

    // 1. Dense Glowing Ember Core Nebula (~1,450 particles)
    const coreAxis = new THREE.Vector3(0.18, 0.96, 0.21).normalize();
    for (let i = 0; i < 1450; i++) {
      const u = rand();
      const r = Math.pow(u, 0.62) * 1.18;
      const theta = rand() * Math.PI * 2;
      const phi = Math.acos(2 * rand() - 1);
      const x = r * Math.sin(phi) * Math.cos(theta);
      const y = r * Math.sin(phi) * Math.sin(theta) * 0.92;
      const z = r * Math.cos(phi);

      const radialT = r / 1.18;
      if (radialT < 0.45) {
        tmpColor.copy(cAmberSoft).lerp(cAmber, radialT / 0.45);
      } else {
        tmpColor.copy(cAmber).lerp(cCrimson, (radialT - 0.45) / 0.55);
      }
      if (rand() < 0.12) tmpColor.lerp(cAsh, 0.45);

      pushParticle(
        x,
        y,
        z,
        tmpColor,
        1.15 + (1 - radialT) * 1.7 + rand() * 0.7,
        0.22 + (1 - radialT) * 0.25,
        0.045 + radialT * 0.05,
        0.48 + (1 - radialT) * 0.42,
        coreAxis,
      );
    }

    // 2. Ethereal Sculpted Dust Shell + Geodesic Filaments (~2,350 particles)
    //    Fibonacci sphere with soft volumetric scatter & subtle meridian wisps
    const shellAxis = new THREE.Vector3(-0.14, 0.98, -0.12).normalize();
    const goldenAngle = Math.PI * (3 - Math.sqrt(5));
    const shellCount = 2350;
    for (let i = 0; i < shellCount; i++) {
      const ny = 1 - (i / (shellCount - 1)) * 2;
      const radiusAtY = Math.sqrt(Math.max(0, 1 - ny * ny));
      const theta = goldenAngle * i + gaussian() * 0.14;
      const wave = Math.sin(ny * 7.0) * 0.08 + Math.cos(theta * 5.0) * 0.06;
      const r = 1.74 + wave + gaussian() * 0.22;

      const x = Math.cos(theta) * radiusAtY * r;
      const y = ny * r;
      const z = Math.sin(theta) * radiusAtY * r;

      const mixTone = rand();
      if (mixTone < 0.44) {
        tmpColor.copy(cAsh).lerp(cCrimsonBright, rand() * 0.35);
      } else if (mixTone < 0.78) {
        tmpColor.copy(cCrimson).lerp(cAmber, rand() * 0.55);
      } else if (mixTone < 0.93) {
        tmpColor.copy(cAmber);
      } else {
        tmpColor.copy(cSteel);
      }

      pushParticle(
        x,
        y,
        z,
        tmpColor,
        0.95 + rand() * 1.45,
        -0.09 - rand() * 0.06,
        0.055 + rand() * 0.045,
        0.28 + rand() * 0.48,
        shellAxis,
      );
    }

    // 3. Three Sweeping Orbital Dust Belts (~1,900 particles)
    const belts = [
      {
        count: 720,
        radius: 2.34,
        spreadR: 0.22,
        spreadY: 0.11,
        speed: 0.24,
        tilt: new THREE.Euler(Math.PI * 0.38, Math.PI * 0.14, 0),
        c1: cCrimson,
        c2: cAmber,
        alpha: 0.72,
      },
      {
        count: 660,
        radius: 2.74,
        spreadR: 0.26,
        spreadY: 0.14,
        speed: -0.17,
        tilt: new THREE.Euler(-Math.PI * 0.28, Math.PI * 0.32, Math.PI * 0.12),
        c1: cAmber,
        c2: cAsh,
        alpha: 0.62,
      },
      {
        count: 520,
        radius: 3.1,
        spreadR: 0.3,
        spreadY: 0.16,
        speed: 0.11,
        tilt: new THREE.Euler(Math.PI * 0.18, -Math.PI * 0.42, 0.08),
        c1: cAsh,
        c2: cSteel,
        alpha: 0.44,
      },
    ];

    for (const belt of belts) {
      tmpQuat.setFromEuler(belt.tilt);
      tmpAxis.copy(upVec).applyQuaternion(tmpQuat).normalize();
      const beltAxis = tmpAxis.clone();

      for (let i = 0; i < belt.count; i++) {
        const ang = rand() * Math.PI * 2;
        // Subtle density clustering so the ring reads like organic star-dust streams
        const radialOffset = gaussian() * belt.spreadR;
        const heightOffset = gaussian() * belt.spreadY;
        const rad = belt.radius + radialOffset;

        tmpVec.set(Math.cos(ang) * rad, heightOffset, Math.sin(ang) * rad);
        tmpVec.applyQuaternion(tmpQuat);

        const tMix = rand();
        tmpColor.copy(belt.c1).lerp(belt.c2, tMix);
        if (rand() < 0.06) tmpColor.copy(cSignal);

        const isSpark = rand() < 0.055;
        pushParticle(
          tmpVec.x,
          tmpVec.y,
          tmpVec.z,
          isSpark ? cAmberSoft : tmpColor,
          isSpark ? 2.4 + rand() * 1.1 : 0.85 + rand() * 1.3,
          belt.speed * (0.8 + rand() * 0.45),
          0.035 + rand() * 0.035,
          isSpark ? 0.92 : belt.alpha * (0.55 + rand() * 0.45),
          beltAxis,
        );
      }
    }

    // 4. Surrounding Deep Spatial Ash & Telemetry Spark Halo (remaining ~900 particles)
    const haloAxis = new THREE.Vector3(0.08, 0.99, -0.06).normalize();
    while (idx < totalCount) {
      const r = 1.9 + Math.pow(rand(), 0.78) * 2.45;
      const theta = rand() * Math.PI * 2;
      const phi = Math.acos(2 * rand() - 1);
      const x = r * Math.sin(phi) * Math.cos(theta);
      const y = r * Math.sin(phi) * Math.sin(theta);
      const z = r * Math.cos(phi);

      const pick = rand();
      if (pick < 0.52) tmpColor.copy(cAsh);
      else if (pick < 0.74) tmpColor.copy(cAmber);
      else if (pick < 0.88) tmpColor.copy(cCrimsonBright);
      else if (pick < 0.95) tmpColor.copy(cSteel);
      else tmpColor.copy(cSignal);

      pushParticle(
        x,
        y,
        z,
        tmpColor,
        0.75 + rand() * 1.35,
        (rand() < 0.5 ? 1 : -1) * (0.03 + rand() * 0.05),
        0.06 + rand() * 0.06,
        0.18 + rand() * 0.38,
        haloAxis,
      );
    }

    const geometry = new THREE.BufferGeometry();
    geometry.setAttribute('position', new THREE.BufferAttribute(positions, 3));
    geometry.setAttribute('aColor', new THREE.BufferAttribute(colors, 3));
    geometry.setAttribute('aSize', new THREE.BufferAttribute(sizes, 1));
    geometry.setAttribute('aPhase', new THREE.BufferAttribute(phases, 1));
    geometry.setAttribute('aOrbit', new THREE.BufferAttribute(orbits, 3));
    geometry.setAttribute('aAxis', new THREE.BufferAttribute(axes, 3));

    const uniforms = {
      uTime: { value: 0 },
      uPixelRatio: { value: dpr },
      uPointer: { value: new THREE.Vector3(0, 0, 0) },
      uPointerStrength: { value: 0 },
    };

    const material = new THREE.ShaderMaterial({
      vertexShader: VERTEX_SHADER,
      fragmentShader: FRAGMENT_SHADER,
      uniforms,
      transparent: true,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
    });

    const dustCloud = new THREE.Points(geometry, material);
    rig.add(dustCloud);

    // Resize handling — auto-fit full outer orbital dust radius with clean margin on any aspect ratio
    const halfFovTan = Math.tan(THREE.MathUtils.degToRad(camera.fov * 0.5));
    const handleResize = () => {
      const w = Math.max(1, container.clientWidth);
      const h = Math.max(1, container.clientHeight);
      const aspect = w / h;
      camera.aspect = aspect;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h, false);
      uniforms.uPixelRatio.value = Math.min(window.devicePixelRatio || 1, 2);

      const boundRadius = 3.45;
      const fitV = boundRadius / halfFovTan;
      const fitH = boundRadius / (halfFovTan * aspect);
      const nextBase = Math.max(8.8, fitV, fitH);
      if (Math.abs(targetZoom - baseZoom) < 0.05) {
        targetZoom = nextBase;
        currentZoom = nextBase;
      } else {
        targetZoom = Math.max(nextBase * 0.72, Math.min(nextBase * 1.38, targetZoom));
      }
      baseZoom = nextBase;
    };
    handleResize();
    const ro = new ResizeObserver(handleResize);
    ro.observe(container);

    // Interactive pointer orbit + hover tilt + 3D dust cursor ripple + wheel zoom
    let dragging = false;
    let activePointerId: number | null = null;
    let lastX = 0;
    let lastY = 0;
    let dragRotY = 0.35;
    let dragRotX = 0.18;
    let velY = 0;
    let velX = 0;
    let hoverX = 0;
    let hoverY = 0;
    let smoothHoverX = 0;
    let smoothHoverY = 0;
    let pointerInside = false;
    let pointerStrength = 0;

    const raycaster = new THREE.Raycaster();
    const ndcPointer = new THREE.Vector2();
    const hitPlane = new THREE.Plane(new THREE.Vector3(0, 0, 1), 0);
    const worldHit = new THREE.Vector3();
    const localHit = new THREE.Vector3();
    const smoothLocalHit = new THREE.Vector3();
    const invRigMatrix = new THREE.Matrix4();

    const onPointerDown = (e: PointerEvent) => {
      if (activePointerId !== null) return;
      dragging = true;
      activePointerId = e.pointerId;
      lastX = e.clientX;
      lastY = e.clientY;
      velX = 0;
      velY = 0;
      canvas.setPointerCapture(e.pointerId);
      canvas.dataset.dragging = 'true';
    };

    const onPointerMove = (e: PointerEvent) => {
      const rect = canvas.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        const nx = ((e.clientX - rect.left) / rect.width) * 2 - 1;
        const ny = -(((e.clientY - rect.top) / rect.height) * 2 - 1);
        hoverX = nx;
        hoverY = -ny;
        ndcPointer.set(nx, ny);
        pointerInside = true;
      }
      if (!dragging || e.pointerId !== activePointerId) return;
      const dx = e.clientX - lastX;
      const dy = e.clientY - lastY;
      lastX = e.clientX;
      lastY = e.clientY;
      velY = dx * 0.0085;
      velX = dy * 0.0075;
      dragRotY += velY;
      dragRotX = Math.max(-1.25, Math.min(1.25, dragRotX + velX));
    };

    const endDrag = (e: PointerEvent) => {
      if (e.pointerId !== activePointerId) return;
      dragging = false;
      activePointerId = null;
      canvas.dataset.dragging = 'false';
      if (canvas.hasPointerCapture(e.pointerId)) {
        canvas.releasePointerCapture(e.pointerId);
      }
    };

    const onPointerLeave = () => {
      hoverX = 0;
      hoverY = 0;
      pointerInside = false;
    };

    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      targetZoom = Math.max(baseZoom * 0.72, Math.min(baseZoom * 1.38, targetZoom + e.deltaY * 0.0035));
    };

    canvas.addEventListener('pointerdown', onPointerDown);
    canvas.addEventListener('pointermove', onPointerMove);
    canvas.addEventListener('pointerup', endDrag);
    canvas.addEventListener('pointercancel', endDrag);
    canvas.addEventListener('pointerleave', onPointerLeave);
    canvas.addEventListener('wheel', onWheel, { passive: false });

    // Animation loop
    let rafId = 0;
    let prevTime = performance.now();
    let elapsed = 0;

    const updateFrame = (now: number) => {
      rafId = window.requestAnimationFrame(updateFrame);
      if (document.hidden) {
        prevTime = now;
        return;
      }
      const dt = Math.min(0.05, (now - prevTime) / 1000);
      prevTime = now;

      if (!reducedMotion) {
        elapsed += dt;
      }

      // Smooth inertia decay & gentle idle spin
      if (!dragging) {
        if (!reducedMotion) {
          dragRotY += dt * 0.11;
        }
        dragRotY += velY;
        dragRotX = Math.max(-1.25, Math.min(1.25, dragRotX + velX));
        velY *= 0.93;
        velX *= 0.93;
      }

      // Smooth hover parallax & zoom interpolation
      smoothHoverX += (hoverX - smoothHoverX) * 0.07;
      smoothHoverY += (hoverY - smoothHoverY) * 0.07;
      currentZoom += (targetZoom - currentZoom) * 0.09;
      camera.position.z = currentZoom;

      rig.rotation.y = dragRotY + smoothHoverX * 0.26;
      rig.rotation.x = dragRotX + smoothHoverY * 0.2;
      rig.updateMatrixWorld();

      // Project hover pointer onto rig-local 3D dust space for interactive ripple/swirl
      const targetStrength = !reducedMotion && pointerInside && !dragging ? 1.0 : 0.0;
      pointerStrength += (targetStrength - pointerStrength) * 0.09;
      if (pointerStrength > 0.002) {
        raycaster.setFromCamera(ndcPointer, camera);
        if (raycaster.ray.intersectPlane(hitPlane, worldHit)) {
          invRigMatrix.copy(rig.matrixWorld).invert();
          localHit.copy(worldHit).applyMatrix4(invRigMatrix);
          smoothLocalHit.lerp(localHit, 0.18);
          uniforms.uPointer.value.copy(smoothLocalHit);
        }
      }

      uniforms.uTime.value = elapsed;
      uniforms.uPointerStrength.value = pointerStrength;

      renderer.render(scene, camera);
    };

    // Render initial frame immediately
    updateFrame(performance.now());

    return () => {
      window.cancelAnimationFrame(rafId);
      ro.disconnect();
      canvas.removeEventListener('pointerdown', onPointerDown);
      canvas.removeEventListener('pointermove', onPointerMove);
      canvas.removeEventListener('pointerup', endDrag);
      canvas.removeEventListener('pointercancel', endDrag);
      canvas.removeEventListener('pointerleave', onPointerLeave);
      canvas.removeEventListener('wheel', onWheel);
      geometry.dispose();
      material.dispose();
      renderer.dispose();
      if (canvas.parentNode === container) {
        container.removeChild(canvas);
      }
    };
  }, []);

  return <div ref={hostRef} className="auth-3d-stage" aria-label="Interactive 3D Ashwire luminous particle cloud" />;
}
