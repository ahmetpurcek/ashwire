/* What the two views of the map have in common. */
import * as T from 'three';
import { BRAND } from './deviceModels';
import { Devices, Streams, attackArc, type MapDevice, type Stream } from './parts';
import { LIVELY } from './scenePass';
import { disposeTree, glow, v3, type Lens, type Stage } from './stage';

/** A place on the internet that devices talk to. */
export interface MapSite {
  key: string;
  name: string;
  blocked: boolean;
  traffic: number;
  peers: string[];
}

export interface MapAttack {
  from: string;
  to: string;
  cut: boolean;
}

export interface MapGroup {
  key: string;
  name: string;
  devices: MapDevice[];
}

export interface MapData {
  devices: MapDevice[];
  groups: MapGroup[];
  attacks: MapAttack[];
  sites: MapSite[];
}

export abstract class MapView {
  readonly root = new T.Group();
  abstract readonly lens: Lens;
  abstract devices: Devices;
  /** where the name of a ring or a room is written */
  abstract groupTags: Array<{ key: string; name: string; at: T.Vector3 }>;
  protected clocks: Array<(time: number) => void> = [];
  private arcs = new T.Group();
  private wires = new T.Group();
  private streams: Streams | null = null;
  private arcClocks: Array<{ value: number }> = [];
  private traffic = true;

  constructor(protected stage: Stage, protected data: MapData) {
    this.root.add(this.arcs, this.wires);
  }

  /** the head of a device or a site, for tags and lines; null when it is not drawn */
  abstract headOf(key: string): T.Vector3 | null;
  /** camera and target for one device or site */
  abstract viewOf(key: string): [T.Vector3, T.Vector3] | null;
  abstract viewOfGroup(key: string): [T.Vector3, T.Vector3] | null;
  protected abstract streamsOf(): Stream[];
  protected abstract bow(from: T.Vector3, to: T.Vector3, i: number): T.Vector3;
  protected streamSize = 0.2;

  update(data: MapData) {
    this.data = data;
    this.devices.update(data.devices);
    this.live();
  }

  /** What moves: attacks and traffic. Drawn anew with every answer of the engine. */
  protected live() {
    disposeTree(this.arcs);
    this.arcs.clear();
    this.arcClocks = [];
    this.data.attacks.slice(0, 24).forEach((a, i) => {
      const from = this.headOf(a.from), to = this.headOf(a.to);
      if (!from || !to) return;
      const { mesh, time } = attackArc(from, to, this.bow(from, to, i), a.cut);
      this.arcs.add(mesh);
      this.arcClocks.push(time);
    });
    if (this.streams) {
      this.root.remove(this.streams.mesh);
      disposeTree(this.streams.mesh);
      this.streams = null;
    }
    const list = this.streamsOf().slice(0, 700);
    if (list.length) {
      this.streams = new Streams(list, this.streamSize);
      this.streams.mesh.visible = this.traffic;
      this.root.add(this.streams.mesh);
    }
  }

  showTraffic(on: boolean) {
    this.traffic = on;
    if (this.streams) this.streams.mesh.visible = on;
  }

  /** The connections of the chosen device or site. */
  connect(from: string, to: string[]) {
    disposeTree(this.wires);
    this.wires.clear();
    const a = this.headOf(from);
    if (!a) return;
    const mat = new T.MeshBasicMaterial({ color: glow(BRAND.ash, 1.1), transparent: true, opacity: 0.75, depthWrite: false });
    for (const [i, key] of to.slice(0, 40).entries()) {
      const b = this.headOf(key);
      if (!b || key === from) continue;
      const curve = new T.QuadraticBezierCurve3(a, a.clone().lerp(b, 0.5).add(this.bow(a, b, i).multiplyScalar(0.7)), b);
      const line = new T.Mesh(new T.TubeGeometry(curve, 48, 0.028, 5), mat);
      line.renderOrder = 4;
      line.layers.set(LIVELY);
      this.wires.add(line);
    }
  }

  pick(ray: T.Raycaster): string {
    return this.devices.pick(ray);
  }

  frame(time: number, chosen: string) {
    this.devices.frame(time, chosen);
    if (this.streams?.mesh.visible) this.streams.frame(time);
    for (const c of this.arcClocks) c.value = time;
    for (const c of this.clocks) c(time);
  }

  dispose() {
    this.root.removeFromParent();
    disposeTree(this.root);
  }
}

export const facing = (from: T.Vector3) => (Math.hypot(from.x, from.z) < 0.01 ? v3(0, 0, 1) : from.clone().setY(0).normalize());
