import { useEffect, useRef } from 'react';
import * as THREE from 'three';

/**
 * Interactive mouse-controlled 3D Ashwire Defense Core ("Kor Düğüm" Lattice)
 * - Hover parallax tilt following pointer
 * - Click & drag 360° orbit rotation with smooth momentum inertia
 * - Scroll wheel bounded zoom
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

    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setClearColor(0x000000, 0);
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.15;

    const canvas = renderer.domElement;
    canvas.className = 'auth-3d-canvas';
    container.appendChild(canvas);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(42, 1, 0.1, 100);
    let baseZoom = 8.9;
    let targetZoom = baseZoom;
    let currentZoom = baseZoom;
    camera.position.set(0, 0, currentZoom);

    // Lighting — Obsidian studio rig with Brand Ember Crimson + Amber rim lights
    const ambient = new THREE.AmbientLight(0xd4d0dc, 0.45);
    scene.add(ambient);

    const keyLight = new THREE.DirectionalLight(0xfff4e6, 1.35);
    keyLight.position.set(5, 6, 7);
    scene.add(keyLight);

    const crimsonRim = new THREE.PointLight(0xf0343a, 5.2, 22);
    crimsonRim.position.set(-4.5, -2.5, 4);
    scene.add(crimsonRim);

    const amberRim = new THREE.PointLight(0xfab024, 4.4, 22);
    amberRim.position.set(4.5, 3.2, 3.5);
    scene.add(amberRim);

    const coolBack = new THREE.PointLight(0x7ba6d4, 2.2, 18);
    coolBack.position.set(0, 4.5, -5);
    scene.add(coolBack);

    // Master interactive rig
    const rig = new THREE.Group();
    scene.add(rig);

    const geometries: THREE.BufferGeometry[] = [];
    const materials: THREE.Material[] = [];

    const trackGeo = <T extends THREE.BufferGeometry>(g: T): T => {
      geometries.push(g);
      return g;
    };
    const trackMat = <T extends THREE.Material>(m: T): T => {
      materials.push(m);
      return m;
    };

    // 1. Inner Ember Spark Core
    const sparkGeo = trackGeo(new THREE.OctahedronGeometry(0.58, 1));
    const sparkMat = trackMat(
      new THREE.MeshStandardMaterial({
        color: 0xfab024,
        emissive: 0xf0343a,
        emissiveIntensity: 1.45,
        roughness: 0.22,
        metalness: 0.3,
      }),
    );
    const sparkCore = new THREE.Mesh(sparkGeo, sparkMat);
    rig.add(sparkCore);

    // 2. Faceted Dark Obsidian Crystal Shell
    const shellGeo = trackGeo(new THREE.IcosahedronGeometry(1.18, 1));
    const shellMat = trackMat(
      new THREE.MeshPhysicalMaterial({
        color: 0x101018,
        emissive: 0x1d080c,
        emissiveIntensity: 0.55,
        roughness: 0.18,
        metalness: 0.82,
        clearcoat: 0.85,
        clearcoatRoughness: 0.15,
        transparent: true,
        opacity: 0.82,
        flatShading: true,
      }),
    );
    const crystalShell = new THREE.Mesh(shellGeo, shellMat);
    rig.add(crystalShell);

    // 3. Glowing Ember Wireframe Lattice around Core
    const wireGeo = trackGeo(new THREE.WireframeGeometry(shellGeo));
    const wireMat = trackMat(
      new THREE.LineBasicMaterial({
        color: 0xf0343a,
        transparent: true,
        opacity: 0.62,
      }),
    );
    const coreWire = new THREE.LineSegments(wireGeo, wireMat);
    coreWire.scale.setScalar(1.03);
    rig.add(coreWire);

    // 4. Outer Geodesic Defense Cage
    const cageBaseGeo = trackGeo(new THREE.IcosahedronGeometry(2.05, 1));
    const cageEdgesGeo = trackGeo(new THREE.EdgesGeometry(cageBaseGeo));
    const cageMat = trackMat(
      new THREE.LineBasicMaterial({
        color: 0xece8e2,
        transparent: true,
        opacity: 0.16,
      }),
    );
    const defenseCage = new THREE.LineSegments(cageEdgesGeo, cageMat);
    rig.add(defenseCage);

    // 5. Three Concentric Tilted Telemetry Rings
    const ring1 = new THREE.Mesh(
      trackGeo(new THREE.TorusGeometry(2.38, 0.018, 12, 128)),
      trackMat(
        new THREE.MeshBasicMaterial({
          color: 0xf0343a,
          transparent: true,
          opacity: 0.65,
        }),
      ),
    );
    ring1.rotation.set(Math.PI * 0.38, Math.PI * 0.14, 0);
    rig.add(ring1);

    const ring2 = new THREE.Mesh(
      trackGeo(new THREE.TorusGeometry(2.74, 0.014, 12, 128)),
      trackMat(
        new THREE.MeshBasicMaterial({
          color: 0xfab024,
          transparent: true,
          opacity: 0.48,
        }),
      ),
    );
    ring2.rotation.set(-Math.PI * 0.28, Math.PI * 0.32, Math.PI * 0.12);
    rig.add(ring2);

    const ring3 = new THREE.Mesh(
      trackGeo(new THREE.TorusGeometry(3.08, 0.01, 10, 128)),
      trackMat(
        new THREE.MeshBasicMaterial({
          color: 0xece8e2,
          transparent: true,
          opacity: 0.22,
        }),
      ),
    );
    ring3.rotation.set(Math.PI * 0.18, -Math.PI * 0.42, 0);
    rig.add(ring3);

    // 6. Orbiting Network Satellite Nodes + Luminous Links + Moving Packet Pulses
    interface OrbitNode {
      group: THREE.Group;
      mesh: THREE.Mesh;
      radius: number;
      speed: number;
      phase: number;
      tiltX: number;
      tiltZ: number;
      pulse: THREE.Mesh;
      pulseSpeed: number;
      pulseOffset: number;
      linePositions: Float32Array;
      lineGeo: THREE.BufferGeometry;
    }

    const nodePalette = [0xf0343a, 0xfab024, 0x26d67e, 0xece8e2, 0xfab024, 0x7ba6d4, 0xf0343a, 0x26d67e];
    const nodeGeo = trackGeo(new THREE.SphereGeometry(0.085, 14, 14));
    const pulseGeo = trackGeo(new THREE.SphereGeometry(0.042, 10, 10));
    const orbitNodes: OrbitNode[] = [];

    for (let i = 0; i < nodePalette.length; i++) {
      const color = nodePalette[i];
      const radius = 2.15 + (i % 3) * 0.42;
      const phase = (i / nodePalette.length) * Math.PI * 2;
      const tiltX = ((i % 4) - 1.5) * 0.48;
      const tiltZ = ((i % 3) - 1) * 0.35;

      const nodeMesh = new THREE.Mesh(
        nodeGeo,
        trackMat(
          new THREE.MeshStandardMaterial({
            color,
            emissive: color,
            emissiveIntensity: 1.25,
            roughness: 0.25,
            metalness: 0.2,
          }),
        ),
      );

      const pulseMesh = new THREE.Mesh(
        pulseGeo,
        trackMat(
          new THREE.MeshBasicMaterial({
            color: i % 2 === 0 ? 0xfab024 : 0xf0343a,
          }),
        ),
      );

      const linePositions = new Float32Array(6);
      const lineGeo = trackGeo(new THREE.BufferGeometry());
      lineGeo.setAttribute('position', new THREE.BufferAttribute(linePositions, 3));
      const lineMat = trackMat(
        new THREE.LineBasicMaterial({
          color,
          transparent: true,
          opacity: 0.28,
        }),
      );
      const linkLine = new THREE.Line(lineGeo, lineMat);

      const group = new THREE.Group();
      group.add(nodeMesh, pulseMesh, linkLine);
      rig.add(group);

      orbitNodes.push({
        group,
        mesh: nodeMesh,
        radius,
        speed: (i % 2 === 0 ? 1 : -1) * (0.24 + (i % 3) * 0.09),
        phase,
        tiltX,
        tiltZ,
        pulse: pulseMesh,
        pulseSpeed: 0.45 + (i % 4) * 0.14,
        pulseOffset: i * 0.37,
        linePositions,
        lineGeo,
      });
    }

    // 7. Ambient Spatial Telemetry Dust Field
    const particleCount = 140;
    const dustPositions = new Float32Array(particleCount * 3);
    for (let i = 0; i < particleCount; i++) {
      const r = 3.2 + Math.random() * 4.4;
      const theta = Math.random() * Math.PI * 2;
      const phi = Math.acos(2 * Math.random() - 1);
      dustPositions[i * 3] = r * Math.sin(phi) * Math.cos(theta);
      dustPositions[i * 3 + 1] = r * Math.sin(phi) * Math.sin(theta);
      dustPositions[i * 3 + 2] = r * Math.cos(phi);
    }
    const dustGeo = trackGeo(new THREE.BufferGeometry());
    dustGeo.setAttribute('position', new THREE.BufferAttribute(dustPositions, 3));
    const dustMat = trackMat(
      new THREE.PointsMaterial({
        color: 0xece8e2,
        size: 0.032,
        transparent: true,
        opacity: 0.42,
        sizeAttenuation: true,
      }),
    );
    const dustField = new THREE.Points(dustGeo, dustMat);
    rig.add(dustField);

    // Resize handling — auto-fit full outer orbital radius (3.15) with clean margin on any aspect ratio
    const halfFovTan = Math.tan(THREE.MathUtils.degToRad(camera.fov * 0.5));
    const handleResize = () => {
      const w = Math.max(1, container.clientWidth);
      const h = Math.max(1, container.clientHeight);
      const aspect = w / h;
      camera.aspect = aspect;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h, false);

      const boundRadius = 3.42;
      const fitV = boundRadius / halfFovTan;
      const fitH = boundRadius / (halfFovTan * aspect);
      const nextBase = Math.max(8.8, fitV, fitH);
      if (Math.abs(targetZoom - baseZoom) < 0.05) {
        targetZoom = nextBase;
        currentZoom = nextBase;
      } else {
        targetZoom = Math.max(nextBase * 0.78, Math.min(nextBase * 1.35, targetZoom));
      }
      baseZoom = nextBase;
    };
    handleResize();
    const ro = new ResizeObserver(handleResize);
    ro.observe(container);

    // Interactive pointer orbit + hover tilt + momentum inertia + wheel zoom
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
        hoverX = ((e.clientX - rect.left) / rect.width - 0.5) * 2;
        hoverY = ((e.clientY - rect.top) / rect.height - 0.5) * 2;
      }
      if (!dragging || e.pointerId !== activePointerId) return;
      const dx = e.clientX - lastX;
      const dy = e.clientY - lastY;
      lastX = e.clientX;
      lastY = e.clientY;
      velY = dx * 0.0085;
      velX = dy * 0.0075;
      dragRotY += velY;
      dragRotX = Math.max(-1.2, Math.min(1.2, dragRotX + velX));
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
    };

    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      targetZoom = Math.max(baseZoom * 0.78, Math.min(baseZoom * 1.35, targetZoom + e.deltaY * 0.0035));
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
          dragRotY += dt * 0.14;
        }
        dragRotY += velY;
        dragRotX = Math.max(-1.2, Math.min(1.2, dragRotX + velX));
        velY *= 0.93;
        velX *= 0.93;
      }

      // Smooth spring-like hover parallax & zoom interpolation
      smoothHoverX += (hoverX - smoothHoverX) * 0.07;
      smoothHoverY += (hoverY - smoothHoverY) * 0.07;
      currentZoom += (targetZoom - currentZoom) * 0.09;
      camera.position.z = currentZoom;

      rig.rotation.y = dragRotY + smoothHoverX * 0.28;
      rig.rotation.x = dragRotX + smoothHoverY * 0.22;

      // Sub-component motion
      sparkCore.rotation.y = elapsed * 0.9;
      sparkCore.rotation.x = elapsed * 0.55;
      const pulseScale = 1 + Math.sin(elapsed * 2.4) * 0.07;
      sparkCore.scale.setScalar(pulseScale);

      crystalShell.rotation.y = -elapsed * 0.22;
      crystalShell.rotation.z = elapsed * 0.12;
      coreWire.rotation.copy(crystalShell.rotation);

      defenseCage.rotation.y = elapsed * 0.08;
      defenseCage.rotation.x = -elapsed * 0.05;

      ring1.rotation.z = elapsed * 0.24;
      ring2.rotation.z = -elapsed * 0.18;
      ring3.rotation.z = elapsed * 0.11;

      dustField.rotation.y = -elapsed * 0.03;

      // Update orbiting satellite nodes & travelling data packet sparks
      for (const n of orbitNodes) {
        const ang = n.phase + elapsed * n.speed;
        const x = Math.cos(ang) * n.radius;
        const z = Math.sin(ang) * n.radius;
        const y = Math.sin(ang + n.tiltZ) * Math.sin(n.tiltX) * n.radius;

        n.mesh.position.set(x, y, z);

        n.linePositions[0] = 0;
        n.linePositions[1] = 0;
        n.linePositions[2] = 0;
        n.linePositions[3] = x;
        n.linePositions[4] = y;
        n.linePositions[5] = z;
        (n.lineGeo.attributes.position as THREE.BufferAttribute).needsUpdate = true;

        const t = (elapsed * n.pulseSpeed + n.pulseOffset) % 1;
        n.pulse.position.set(x * t, y * t, z * t);
      }

      renderer.render(scene, camera);
    };

    // Render initial frame immediately (even in reduced motion)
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
      geometries.forEach((g) => g.dispose());
      materials.forEach((m) => m.dispose());
      renderer.dispose();
      if (canvas.parentNode === container) {
        container.removeChild(canvas);
      }
    };
  }, []);

  return <div ref={hostRef} className="auth-3d-stage" aria-label="Interactive 3D Ashwire network defense core" />;
}
