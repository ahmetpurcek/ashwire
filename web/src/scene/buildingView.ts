/*
 * Building: every floor is a glass storey with its rooms, every device stands
 * where it was placed. For "where is it?", which in a large house comes first.
 */
import * as T from 'three';
import { BRAND } from './deviceModels';
import { MapView, type MapData } from './mapView';
import { Cables, type Cable, type Load } from './cables';
import { Devices, dark, glass, hash, instances, metal, seats, type MapDevice, type Spot } from './parts';
import { LIVELY } from './scenePass';
import { glow, v3, type Lens, type Stage } from './stage';


/** `key` of a group in this view: `<floor>/<zone id>` */
export const floorOf = (key: string) => Number(key.split('/')[0]);

interface Room {
  key: string;
  name: string;
  floor: number;
  x0: number;
  x1: number;
  y: number;
}

export class BuildingView extends MapView {
  readonly lens: Lens;
  devices: Devices;
  groupTags: Array<{ key: string; name: string; at: T.Vector3 }> = [];
  private rooms: Room[] = [];
  private spots = new Map<string, Spot & { floorY: number }>();
  private W = 27;
  private D = 15.5;
  private H = 0;
  /** height of a storey */
  private fh = 4.7;
  private router = '';
  private edges: Array<{ keys: string[]; mat: T.MeshBasicMaterial; hot?: boolean }> = [];

  constructor(stage: Stage, data: MapData) {
    super(stage, data);
    this.router = data.devices.find((d) => d.router)?.ip ?? '';
    this.plan(data);
    const furniture = this.furnish();
    this.devices = new Devices(stage, data.groups.flatMap((g) => g.devices), (d) => this.spots.get(d.ip)!, false, 19, 0.7);
    this.root.add(this.devices.group, furniture);
    const { W, D, H } = this, k = Math.max(H / 33, W / 40, 0.55);
    this.lens = {
      fov: 29, look: v3(0, H * 0.5 + 0.3, 0), fog: 0.0042 / Math.max(1, k), exposure: 1.3, light: 0.42, bloom: [0.42, 0.55, 0.88],
      from: () => ({ way: v3(0.42, 0.235, 0.88), width: W * 0.98 + D * 0.62, height: H + 5 + D * 0.32 }),
    };
    this.house();
    const all = data.groups.flatMap((g) => g.devices), many = all.length > 100;
    this.thick = many ? 0.055 : 0.075;
    /* every device to the shaft, and inside the shaft one riser per floor to the floor of the router */
    const list: Cable[] = all.map((d) => ({ key: d.ip, way: this.wayIn(d.ip)! }));
    const home = this.spots.get(this.router)?.floorY;
    if (home !== undefined)
      [...new Set([...this.spots.values()].map((x) => x.floorY))].forEach((y, i) => {
        const a = 0.9 + i * 0.55, x = Math.cos(a) * 0.95, z = Math.sin(a) * 0.95;
        if (y !== home) list.push({ key: `floor${y}`, way: [v3(x, y, z), v3(x, home, z)] });
      });
    this.cables = new Cables(list, many ? 0.02 : 0.03, many ? 0.8 : 1.25);
    this.root.add(this.cables.group);
    this.live();
  }

  /** Rooms share a floor by their number of devices; every room keeps a readable width. */
  private plan(data: MapData) {
    const floors = [...new Set(data.groups.map((g) => floorOf(g.key)))].sort((a, b) => a - b);
    const most = Math.max(...floors.map((f) => data.groups.filter((g) => floorOf(g.key) === f).reduce((n, g) => n + g.devices.length, 0)));
    const grow = Math.min(2, Math.max(1, Math.sqrt(most / 95)));
    this.W = 27 * grow;
    this.D = 15.5 * grow;
    if (floors.length <= 4) this.fh = 5.9;   /* a low house has room to look into */
    this.H = floors.length * this.fh + 1;
    floors.forEach((f, fi) => {
      const here = data.groups.filter((g) => floorOf(g.key) === f), y = fi * this.fh + 1, all = here.reduce((n, g) => n + g.devices.length + 6, 0);
      let x = -this.W / 2;
      for (const g of here) {
        const w = (this.W * (g.devices.length + 6)) / all, room = { key: g.key, name: g.name, floor: f, x0: x, x1: x + w, y };
        x += w;
        this.rooms.push(room);
        this.groupTags.push({ key: g.key, name: g.name, at: v3(room.x0 + Math.min(2.4, w / 2), y + 2.4, this.D / 2 + 0.2) });
        this.seat(room, g.devices);
      }
    });
  }

  private seat(room: Room, list: MapDevice[]) {
    const w = room.x1 - room.x0 - 1.4, d = this.D - 2.4, want = Math.max(6, Math.ceil(list.length * 1.18));
    /* the grid that comes closest to square desks and leaves the shaft free */
    const free: Array<[number, number]> = [];
    let step = 2.5;
    for (; step > 0.7; step -= 0.08) {
      free.length = 0;
      const nx = Math.floor(w / step), nz = Math.floor(d / (step * 1.12));
      for (let j = 0; j < nz; j++)
        for (let i = 0; i < nx; i++) {
          const x = room.x0 + 0.7 + ((i + 0.5) / nx) * w, z = ((j + 0.5) / nz - 0.5) * d;
          if (Math.hypot(x, z) > 2.5) free.push([x, z]);
        }
      if (free.length >= want) break;
    }
    const size = Math.min(1.35, step / 1.95), seatOf = seats(list, Math.max(list.length, free.length));
    for (const x of list) {
      const [px, pz] = free[seatOf.get(x.ip)!] ?? [room.x0 + 1, 0], h = hash(x.id);
      const rack = ['server', 'nas', 'switch', 'router'].includes(x.kind), desk = ['pc', 'laptop', 'phone', 'printer', 'unknown', 'iot'].includes(x.kind);
      const s = size * (x.kind === 'tv' ? 0.8 : rack ? 1.05 : 0.92);
      this.spots.set(x.ip, { at: v3(px, room.y + 0.12 + (desk ? 0.8 * size : 0), pz), turn: rack ? 0 : ((h % 100) / 100 - 0.5) * 0.3, size: s, floorY: room.y + 0.12 });
    }
  }

  /** Tables under what stands on tables. They carry no data. */
  private furnish(): T.Group {
    const g = new T.Group(), tops: Array<{ at: T.Vector3; turn: number; scale: number }> = [], chairs: typeof tops = [];
    for (const grp of this.data.groups)
      for (const d of grp.devices) {
        const s = this.spots.get(d.ip)!, base = s.at.clone().setY(s.floorY), size = (s.at.y - s.floorY) / 0.8;
        if (size < 0.1) continue;
        tops.push({ at: base, turn: s.turn, scale: size });
        if (d.kind === 'pc' || d.kind === 'laptop') chairs.push({ at: base.clone().add(v3(0, 0, 1.02 * size)), turn: s.turn + ((hash(d.id) % 90) / 90 - 0.5) * 0.8, scale: size });
      }
    const wood = new T.MeshStandardMaterial({ color: '#87766d', roughness: 0.55, metalness: 0.05 }), steel = metal(), black = dark();
    g.add(instances(new T.BoxGeometry(1.72, 0.06, 1).translate(0, 0.77, 0), wood, tops, true));
    g.add(instances(new T.BoxGeometry(0.05, 0.75, 0.85).translate(-0.78, 0.38, 0), steel, tops), instances(new T.BoxGeometry(0.05, 0.75, 0.85).translate(0.78, 0.38, 0), steel, tops));
    g.add(instances(new T.CylinderGeometry(0.29, 0.27, 0.09, 12).translate(0, 0.48, 0), black, chairs), instances(new T.BoxGeometry(0.5, 0.55, 0.06).translate(0, 0.85, 0.27), black, chairs), instances(new T.CylinderGeometry(0.03, 0.2, 0.46, 8).translate(0, 0.23, 0), steel, chairs));
    return g;
  }

  private box(w: number, h: number, d: number, x: number, y: number, z: number, mat: T.Material, shadow = true): T.Mesh {
    const m = new T.Mesh(new T.BoxGeometry(w, h, d), mat);
    m.position.set(x, y, z);
    m.castShadow = m.receiveShadow = shadow;
    this.root.add(m);
    return m;
  }

  private house() {
    const { W, D, H } = this, rich = this.stage.rich, steel = metal(), black = dark();
    const carpet = new T.MeshStandardMaterial({ color: '#1d1d21', roughness: 0.98, envMapIntensity: 0.2 }), ceiling = new T.MeshStandardMaterial({ color: '#2a2a2e', roughness: 1, envMapIntensity: 0.2 });
    const pane = glass(this.stage, 0.022, { color: '#cfcac2', roughness: 0.3, metalness: 0, envMapIntensity: 3.2, side: T.DoubleSide });
    const key = new T.DirectionalLight(BRAND.ash, 1.5), reach = Math.max(H, W) * 0.95 + 4;
    key.position.set(30, H + 27, 40);
    key.castShadow = true;
    key.shadow.mapSize.setScalar(rich ? 2048 : 1024);
    Object.assign(key.shadow.camera, { left: -reach, right: reach, top: reach + 6, bottom: -reach, far: 190 });
    key.shadow.normalBias = 0.05;
    key.shadow.intensity = 0.75;
    this.root.add(key, new T.HemisphereLight(rich ? BRAND.ash : BRAND.warm, rich ? '#141416' : '#38302e', rich ? 0.35 : 1.7));

    const ground = new T.Mesh(new T.CircleGeometry(190, 64).rotateX(-Math.PI / 2), new T.MeshStandardMaterial({ color: '#0e0e11', roughness: 0.92, metalness: 0.1, envMapIntensity: 0.25 }));
    ground.receiveShadow = true;
    this.root.add(ground);
    this.box(W + 7, 0.5, D + 7, 0, 0.05, 0, black);
    this.box(W + 4, 0.35, D + 4, 0, 0.42, 0, steel);

    const posts: Array<{ at: T.Vector3 }> = [], lamps: Array<{ at: T.Vector3 }> = [], floors = [...new Set(this.rooms.map((r) => r.y))];
    floors.forEach((y) => {
      const here = this.rooms.filter((r) => r.y === y);
      this.box(W, 0.22, D, 0, y - 0.02, 0, carpet);
      this.box(W + 0.5, 0.16, D + 0.5, 0, y - 0.2, 0, ceiling);
      const edge = new T.MeshBasicMaterial();
      this.edges.push({ keys: here.map((r) => r.key), mat: edge });
      for (const [w, d, x, z] of [[W + 0.54, 0.05, 0, D / 2 + 0.26], [0.05, D + 0.54, W / 2 + 0.26, 0], [0.05, D + 0.54, -W / 2 - 0.26, 0]]) this.box(w, 0.05, d, x, y - 0.13, z, edge, false);
      const n = Math.round(W / 6.5);
      for (let i = 0; i < n; i++) lamps.push({ at: v3(-W / 2 + ((i + 0.5) * W) / n, y + this.fh - 0.42, -1.2) });
      if (rich && floors.length <= 9)
        for (const x of [-W * 0.24, W * 0.26]) {
          const l = new T.PointLight(BRAND.warm, 56, 20, 1.6);
          l.position.set(x, y + 3, 3.2);
          this.root.add(l);
        }
      for (let i = 0; i <= 9; i++) posts.push({ at: v3(-W / 2 + (i * W) / 9, y + this.fh / 2, -D / 2) });
      for (let i = 1; i <= 5; i++) {
        posts.push({ at: v3(-W / 2, y + this.fh / 2, -D / 2 + (i * D) / 5) });
        if (i < 3) posts.push({ at: v3(W / 2, y + this.fh / 2, -D / 2 + (i * D) / 5) });
      }
      const wall = (w: number, h: number, x: number, yy: number, z: number, turn: number) => {
        const m = new T.Mesh(new T.PlaneGeometry(w, h), pane);
        m.position.set(x, yy, z);
        m.rotation.y = turn;
        this.root.add(m);
      };
      wall(W, this.fh - 0.3, 0, y + this.fh / 2, -D / 2, 0);
      wall(D, this.fh - 0.3, -W / 2, y + this.fh / 2, 0, Math.PI / 2);
      wall(D, this.fh - 0.3, W / 2, y + this.fh / 2, 0, Math.PI / 2);
      wall(W, 1.05, 0, y + 0.6, D / 2, 0);
      this.box(W, 0.04, 0.05, 0, y + 1.14, D / 2, steel, false);
      /* glass between two rooms */
      for (const r of here.slice(1)) {
        wall(D, this.fh - 0.5, r.x0, y + this.fh / 2, 0, Math.PI / 2);
        this.box(0.07, this.fh - 0.4, 0.07, r.x0, y + this.fh / 2, D / 2, steel, false);
        this.box(0.05, 0.05, D, r.x0, y + 0.14, 0, steel, false);
      }
    });
    this.root.add(instances(new T.BoxGeometry(0.09, this.fh - 0.2, 0.09), steel, posts, true));
    this.root.add(instances(new T.BoxGeometry(4.2, 0.05, 0.14), new T.MeshBasicMaterial({ color: glow(BRAND.warm, 1.7) }), lamps));
    for (const x of [-W / 2 + 0.1, W / 2 - 0.1]) for (const z of [-D / 2 + 0.1, D / 2 - 0.1]) this.box(0.34, H - 0.6, 0.34, x, (H + 1) / 2, z, steel);

    /* the roof: machines, an aerial */
    this.box(W + 0.6, 0.4, D + 0.6, 0, H, 0, ceiling);
    for (const [x, z] of [[-8, -3], [-4, -3], [-8, 2], [8.5, -3.5]]) {
      this.box(3, 1.6, 2.4, x, H + 1, z, black);
      for (const o of [-0.7, 0.7]) {
        const fan = new T.Mesh(new T.CylinderGeometry(0.55, 0.55, 0.12, 24), steel);
        fan.position.set(x + o, H + 1.86, z);
        this.root.add(fan);
      }
    }
    this.box(5, 2.4, 4, 2.4, H + 1.4, -2, black);
    this.box(0.1, 6, 0.1, 4.6, H + 4, -2, steel);

    /* the shaft in the middle carries all traffic */
    const shaft = new T.Mesh(new T.CylinderGeometry(1.5, 1.5, H - 1, 40, 1, true), glass(this.stage, 0.07, { roughness: 0.3, side: T.DoubleSide }));
    shaft.position.y = (H + 1) / 2;
    this.root.add(shaft);
    const fibres = Array.from({ length: 9 }, (_, i) => ({ at: v3(Math.cos((i / 9) * 6.283) * 0.75, (H + 1) / 2, Math.sin((i / 9) * 6.283) * 0.75), scale: v3(1, H - 1, 1) }));
    this.root.add(instances(new T.BoxGeometry(0.05, 1, 0.05), new T.MeshBasicMaterial({ color: glow(BRAND.ash, 0.8) }), fibres));
    this.root.add(instances(new T.TorusGeometry(1.52, 0.07, 8, 48).rotateX(Math.PI / 2), steel, [...floors, H].map((y) => ({ at: v3(0, y, 0) }))));

    /* behind the house and beside it, never in front */
    const trees = Array.from({ length: 22 }, (_, i) => {
      const a = Math.PI * 1.02 + (i / 21) * Math.PI * 0.9 + 0.05 * (i % 3), r = W * 0.85 + (hash(`tree${i}`) % 130) / 10;
      return { at: v3(Math.cos(a) * r * 1.15, 0, Math.sin(a) * r), turn: i, scale: 0.8 + (hash(`t${i}`) % 70) / 100 };
    });
    this.root.add(instances(new T.IcosahedronGeometry(1.4, 1).translate(0, 3, 0), new T.MeshStandardMaterial({ color: '#1d1d20', roughness: 0.95, flatShading: true }), trees), instances(new T.CylinderGeometry(0.1, 0.16, 2.4, 7).translate(0, 1.2, 0), black, trees));
    this.root.traverse((o) => o instanceof T.Light && o.layers.enable(LIVELY));
    this.tint();
  }

  /** The edge of a floor is red while an attacker is on it. */
  private tint() {
    for (const e of this.edges) {
      const here = this.data.groups.filter((g) => e.keys.includes(g.key)).flatMap((g) => g.devices);
const hot = here.some((d) => d.attack >= 80);
      if (hot !== e.hot) this.stage.changed();
      e.hot = hot;
      e.mat.color.copy(hot ? glow(BRAND.crimson, 2.6) : glow(BRAND.warm, 0.95));
    }
  }

  update(data: MapData) {
    super.update(data);
    this.tint();
  }

  headOf(key: string) {
    const s = this.spots.get(key);
    return s ? s.at.clone().add(v3(0, 1.3 * s.size, 0)) : null;
  }

  viewOf(key: string): [T.Vector3, T.Vector3] | null {
    const s = this.spots.get(key);
    if (!s) return null;
    const p = s.at.clone().add(v3(0, 0.6 * s.size, 0));
    return [p.clone().add(v3(6, 3.4, 15).multiplyScalar(Math.max(0.75, s.size))), p];
  }

  viewOfGroup(key: string): [T.Vector3, T.Vector3] | null {
    const r = this.rooms.find((x) => x.key === key);
    if (!r) return null;
    const x = (r.x0 + r.x1) / 2, w = Math.max(12, r.x1 - r.x0);
    return [v3(x + w * 0.45, r.y + 6 + w * 0.2, this.D * 0.7 + w * 1.05 + 6), v3(x, r.y + 0.6, 0)];
  }

  /** From a device down its table, over the floor to the line of the shaft, and into the shaft. */
  private wayIn(ip: string): T.Vector3[] | null {
    const s = this.spots.get(ip);
    if (!s) return null;
    const { x, z } = s.at, y = s.floorY + 0.05, side = x < 0 ? -1 : 1;
    if (Math.abs(x) < 1.7) return [s.at.clone(), v3(x, y, z), v3(x, y, Math.sign(z) * 1.5), v3(0, y, Math.sign(z) * 0.95)];
    return [s.at.clone(), v3(x, y, z), v3(x, y, 0), v3(side * 1.5, y, 0), v3(side * 0.5, y, 0.85), v3(0, y, 0.95)];
  }

  protected edgeOf(key: string) {
    const s = this.spots.get(key);
    return s && s.at.y - s.floorY < 0.1 ? 0.62 * s.size : 0;   /* on a table the cable goes down behind it */
  }

  protected route(from: string, to: string): T.Vector3[] | null {
    const a = this.wayIn(from), b = this.wayIn(to);
    if (!a || !b) return null;
    const lift = (p: T.Vector3) => p.clone().add(v3(0, 0.04, 0));
    /* on one floor it need not go through the shaft */
    const near = this.spots.get(from)!.floorY === this.spots.get(to)!.floorY && a.length === 6 && b.length === 6;
    return [...(near ? a.slice(0, 3) : a), ...(near ? b.slice(0, 3) : b).reverse()].map(lift);
  }

  protected loadOfMore(key: string): Load | undefined {
    const load = { out: 0, in: 0, warm: false, dead: false };
    for (const d of this.data.devices) {
      const s = this.spots.get(d.ip);
      if (!s || d.cut || key !== `floor${s.floorY}`) continue;
      load.out += d.sends;
      load.in += d.gets;
    }
    return load;
  }
}
