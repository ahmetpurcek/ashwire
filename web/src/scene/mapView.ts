/* What the two views of the map have in common. */
import * as T from 'three';
import { BRAND } from './deviceModels';
import { Cables, Line, beside, loadOf, trimmed, type Load } from './cables';
import type { Devices, MapDevice } from './parts';
import { disposeTree, v3, type Lens, type Stage } from './stage';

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
  protected cables: Cables | null = null;
  /** thickness of a line on this map */
  protected thick = 0.07;
  private attacks = new T.Group();
  private wires = new T.Group();
  private attackKey = '';
  private wireKey = '';
  private times: Array<{ value: number }> = [];

  constructor(protected stage: Stage, protected data: MapData) {
    this.root.add(this.attacks, this.wires);
  }

  /** the head of a device or a site, for names; null when it is not drawn */
  abstract headOf(key: string): T.Vector3 | null;
  /** camera and target for one device or site */
  abstract viewOf(key: string): [T.Vector3, T.Vector3] | null;
  abstract viewOfGroup(key: string): [T.Vector3, T.Vector3] | null;
  /** the way a packet takes from one to the other, through the middle of the network */
  protected abstract route(from: string, to: string): T.Vector3[] | null;
  /** how far the edge of a device or site is from its middle, on the ground */
  protected edgeOf(_key: string): number {
    return 0;
  }

  private lineOf(from: string, to: string, lane: number): T.Vector3[] | null {
    const way = this.route(from, to);
    return way && beside(trimmed(way, this.edgeOf(from), this.edgeOf(to)), lane * this.thick * 3.4);
  }

  /** what runs through a cable that is not one of a device */
  protected loadOfMore(_key: string): Load | undefined {
    return undefined;
  }

  update(data: MapData) {
    this.data = data;
    this.devices.update(data.devices);
    this.live();
  }

  /** Traffic and attacks, with every answer of the engine. */
  protected live() {
    const by = new Map(this.data.devices.map((d) => [d.ip, d]));
    if (this.cables?.load((k) => (by.has(k) ? loadOf(by.get(k)!) : this.loadOfMore(k)))) this.stage.changed();

    const list = this.data.attacks.slice(0, 24), key = list.map((a) => `${a.from}>${a.to}${a.cut}`).sort().join();
    if (key === this.attackKey) return;
    this.attackKey = key;
    disposeTree(this.attacks);
    this.attacks.clear();
    this.times = [];
    /* every attacker has a lane of its own */
    const lanes = [...new Set(list.map((a) => a.from))].sort();
    for (const a of list) {
      const way = this.lineOf(a.from, a.to, lanes.indexOf(a.from));
      if (!way) continue;
      const line = new Line(way, { color: BRAND.crimson, radius: this.thick, glow: 0.95, arrow: true, pulse: BRAND.amber, stop: a.cut ? this.cutAt(a.from) : undefined });
      this.attacks.add(line.group);
      this.times.push(line.time);
    }
    this.stage.changed();
  }

  /** Close to the attacker: that is where Ashwire stops it. */
  protected cutAt(ip: string): number {
    return 1.1 * (this.devices.spots.get(ip)?.size ?? 1) + 0.5;
  }

  showTraffic(on: boolean) {
    this.cables?.show(on);
  }

  /** The connections of the chosen device or site. */
  connect(from: string, to: string[]) {
    const now = `${from}>${to.join()}>${this.attackKey}`;
    if (now === this.wireKey) return;
    this.wireKey = now;
    this.stage.changed();
    disposeTree(this.wires);
    this.wires.clear();
    const attacked = new Set(this.data.attacks.flatMap((a) => [`${a.from}>${a.to}`, `${a.to}>${a.from}`]));
    for (const key of to.slice(0, 40)) {
      const way = key !== from && !attacked.has(`${from}>${key}`) ? this.lineOf(from, key, -1) : null;
      if (way) this.wires.add(new Line(way.map((p) => p.clone().add(v3(0, 0.02, 0))), { color: BRAND.ash, radius: this.thick * 0.6 }).group);
    }
  }

  pick(ray: T.Raycaster): string {
    return this.devices.pick(ray);
  }

  frame(time: number, chosen: string) {
    this.devices.frame(time, chosen);
    this.cables?.frame(time);
    for (const t of this.times) t.value = time;
    for (const c of this.clocks) c(time);
  }

  dispose() {
    this.root.removeFromParent();
    disposeTree(this.root);
  }
}

export const facing = (from: T.Vector3) => (Math.hypot(from.x, from.z) < 0.01 ? v3(0, 0, 1) : from.clone().setY(0).normalize());
