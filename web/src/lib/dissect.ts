import type { SiphonPacketDetail } from './types';

/** One line of the packet tree and the bytes it was read from. */
export interface Field {
  label: string;
  value: string;
  /** place in the packet; unknown for what the engine works out itself */
  at?: number;
  len?: number;
  /** belongs to the line above it */
  sub?: boolean;
  /** the same as a filter of SIPHON */
  filter?: string;
}
export interface Layer {
  /** for the engine's name of the layer */
  id: string;
  title: string;
  at: number;
  len: number;
  fields: Field[];
}

/* Where the fields that the engine names stand in their header: label, first byte, length. */
const PLACE: Array<[layer: string, places: Record<string, [number, number]>]> = [
  ['Ethernet II', { Destination: [0, 6], Source: [6, 6] }],
  ['Internet Protocol Version 4', { Version: [0, 1], 'Header Length': [0, 1], 'Total Length': [2, 2], Identification: [4, 2], Flags: [6, 1], TTL: [8, 1], Protocol: [9, 1], Source: [12, 4], Destination: [16, 4] }],
  ['Internet Protocol Version 6', { Version: [0, 1], 'Traffic Class': [0, 2], 'Flow Label': [1, 3], 'Payload Length': [4, 2], 'Next Header': [6, 1], 'Hop Limit': [7, 1], Source: [8, 16], Destination: [24, 16] }],
  ['Transmission Control', { 'Source Port': [0, 2], 'Destination Port': [2, 2], 'Sequence Number': [4, 4], 'Acknowledgment Number': [8, 4], 'Header Length': [12, 1], Flags: [13, 1], Window: [14, 2] }],
  ['User Datagram', { 'Source Port': [0, 2], 'Destination Port': [2, 2], Length: [4, 2] }],
  ['Address Resolution', { 'Hardware type': [0, 2], 'Protocol type': [2, 2], Opcode: [6, 2], 'Sender MAC': [8, 6], 'Sender IP': [14, 4], 'Target MAC': [18, 6], 'Target IP': [24, 4] }],
  ['Internet Control', { Type: [0, 1], Code: [1, 1], Checksum: [2, 2] }],
  ['Domain Name System', { 'Transaction ID': [0, 2], Flags: [2, 2], Opcode: [2, 1], Response: [2, 1], Questions: [4, 2], Answers: [6, 2], Authority: [8, 2], Additional: [10, 2], 'Return Code': [3, 1] }],
  ['Transport Layer Security', { 'Content Type': [0, 1], Version: [1, 2], Length: [3, 2] }],
];
const FLAGS = ['FIN', 'SYN', 'RST', 'PSH', 'ACK', 'URG', 'ECE', 'CWR'];
const TYPES: Record<number, string> = { 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 65: 'HTTPS', 255: 'ANY' };
const OPTIONS: Record<number, string> = { 2: 'Maximum segment size', 3: 'Window scale', 4: 'Selective acknowledgment permitted', 5: 'Selective acknowledgment', 8: 'Timestamps' };

class Bytes {
  constructor(readonly b: Uint8Array) {}
  has(at: number, n: number) {
    return at >= 0 && at + n <= this.b.length;
  }
  num(at: number, n: number) {
    let v = 0;
    for (let i = 0; i < n; i++) v = v * 256 + this.b[at + i];
    return v;
  }
  hex(at: number, n: number) {
    return `0x${this.num(at, n).toString(16).padStart(n * 2, '0')}`;
  }
}

/* A name of DNS: labels, or a jump to an earlier place in the same message. */
function dnsName(b: Bytes, base: number, end: number, at: number): [name: string, next: number] | null {
  const out: string[] = [];
  let next = -1;
  for (let hops = 0; hops < 40; hops++) {
    if (at >= end || !b.has(at, 1)) return null;
    const n = b.b[at];
    if (n === 0) return [out.join('.') || '(root)', next < 0 ? at + 1 : next];
    if (n >= 0xc0) {
      if (!b.has(at, 2)) return null;
      if (next < 0) next = at + 2;
      at = base + (b.num(at, 2) & 0x3fff);
      continue;
    }
    if (n > 63 || at + 1 + n > end || !b.has(at + 1, n)) return null;
    out.push(String.fromCharCode(...b.b.slice(at + 1, at + 1 + n)).replace(/[^\x21-\x7e]/g, '.'));
    at += n + 1;
  }
  return null;
}

/** Questions and answers. Stops where something does not add up, instead of guessing. */
function dnsRecords(b: Bytes, base: number, len: number): Field[] {
  const out: Field[] = [], end = base + len;
  if (!b.has(base, 12)) return out;
  let at = base + 12;
  for (let i = 0; i < Math.min(20, b.num(base + 4, 2)); i++) {
    const q = dnsName(b, base, end, at);
    if (!q || q[1] + 4 > end || !b.has(q[1], 4)) return out;
    const type = b.num(q[1], 2);
    out.push({ label: 'Question', value: `${q[0]}, type ${TYPES[type] ?? type}`, at, len: q[1] + 4 - at, filter: `dns.qry.name == ${q[0]}` });
    at = q[1] + 4;
  }
  for (const [title, count] of [['Answer', b.num(base + 6, 2)], ['Authority', b.num(base + 8, 2)]] as const)
    for (let i = 0; i < Math.min(30, count); i++) {
      const n = dnsName(b, base, end, at);
      if (!n || n[1] + 10 > end || !b.has(n[1], 10)) return out;
      const type = b.num(n[1], 2), ttl = b.num(n[1] + 4, 4), size = b.num(n[1] + 8, 2), data = n[1] + 10;
      if (data + size > end || !b.has(data, size)) return out;
      const text = type === 1 && size === 4 ? [...b.b.slice(data, data + 4)].join('.') : type === 28 && size === 16 ? ipv6(b, data) : type === 5 || type === 2 || type === 12 ? dnsName(b, base, end, data)?.[0] ?? '' : `${size} bytes`;
      out.push({ label: title, value: `${n[0]}, type ${TYPES[type] ?? type}, ${text}, valid ${ttl} s`, at, len: data + size - at });
      at = data + size;
    }
  return out;
}

/* The longest run of zeros is written as "::". */
function ipv6(b: Bytes, at: number): string {
  const w = Array.from({ length: 8 }, (_, i) => b.num(at + i * 2, 2).toString(16));
  let best = [0, 0];
  for (let i = 0; i < 8; i++) {
    let n = 0;
    while (i + n < 8 && w[i + n] === '0') n++;
    if (n > best[1]) best = [i, n];
  }
  return best[1] < 2 ? w.join(':') : `${w.slice(0, best[0]).join(':')}::${w.slice(best[0] + best[1]).join(':')}`;
}

function tcpOptions(b: Bytes, from: number, end: number): Field[] {
  const out: Field[] = [];
  for (let at = from; at < end && b.has(at, 1); ) {
    const kind = b.b[at];
    if (kind === 0) break;
    if (kind === 1) {
      at++;
      continue;
    }
    const n = b.has(at + 1, 1) ? b.b[at + 1] : 0;
    if (n < 2 || at + n > end || !b.has(at, n)) break;
    const value = kind === 2 && n === 4 ? `${b.num(at + 2, 2)} bytes` : kind === 3 && n === 3 ? `times ${2 ** b.b[at + 2]}` : kind === 8 && n === 10 ? `${b.num(at + 2, 4)}, answers ${b.num(at + 6, 4)}` : kind === 4 ? 'yes' : `${n} bytes`;
    out.push({ label: OPTIONS[kind] ?? `Option ${kind}`, value, at, len: n, sub: true });
    at += n;
  }
  return out;
}

/** The request or status line and every header, each with its bytes. */
function httpLines(b: Bytes, at: number, end: number): Field[] {
  const out: Field[] = [];
  let first = true;
  for (let i = at; i < end && b.has(i, 1) && out.length < 60; ) {
    let j = i;
    while (j < end && b.has(j, 1) && b.b[j] !== 10) j++;
    const line = String.fromCharCode(...b.b.slice(i, j)).replace(/\r$/, '').replace(/[^\x20-\x7e]/g, '.');
    if (!line) break;
    const c = first ? -1 : line.indexOf(': '), len = Math.min(j + 1, end) - i;
    if (!first && c < 1) break;
    out.push(first ? { label: line, value: '', at: i, len } : { label: line.slice(0, c), value: line.slice(c + 2), at: i, len, ...(/^host$/i.test(line.slice(0, c)) && { filter: `http.host == ${line.slice(c + 2).replace(/:\d+$/, '')}` }) });
    first = false;
    i = j + 1;
  }
  return out;
}

const port = (v: string) => v.replace(/ \(\?\)$/, '');

/** What the engine read, with the bytes of each field, and what stands in the bytes besides. */
export function dissect(p: SiphonPacketDetail): Layer[] {
  const b = new Bytes(Uint8Array.from(p.raw_hex.match(/../g) ?? [], (x) => parseInt(x, 16))), when = new Date(p.ts * 1000);
  const frame: Layer = {
    id: 'Frame',
    title: `Frame ${p.num}: ${p.length} bytes on the wire${b.b.length < p.length ? `, ${b.b.length} kept` : ''}`,
    at: 0,
    len: b.b.length,
    fields: [
      { label: 'Arrived', value: `${when.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })} ${when.toLocaleTimeString('en-GB')}.${String(Math.round((p.ts % 1) * 1e6)).padStart(6, '0').slice(0, 6)}` },
      { label: 'Length', value: `${p.length} bytes`, filter: `frame.len == ${p.length}` },
      { label: 'Protocols', value: p.layers.map((l) => l.name).join(', ') },
    ],
  };
  return [
    frame,
    ...p.layers.map((l) => {
      const places = PLACE.find(([n]) => l.name.startsWith(n))?.[1] ?? {}, tcp = l.name.startsWith('Transmission'), udp = l.name.startsWith('User Datagram'), v4 = l.name.endsWith('Version 4'), v6 = l.name.endsWith('Version 6'), eth = l.name === 'Ethernet II', o = l.offset;
      const fields: Field[] = [], more = (after: string, ...add: Field[]) => {
        const i = fields.findIndex((f) => f.label === after);
        fields.splice(i < 0 ? fields.length : i + 1, 0, ...add.filter((f) => f.at === undefined || b.has(f.at, f.len ?? 1)));
      };
      for (const line of l.fields.split('\n').filter(Boolean)) {
        const c = line.indexOf(': '), label = c > 0 ? line.slice(0, c) : line, value = c > 0 ? port(line.slice(c + 2)).trim() : '', at = c > 0 ? places[label] : undefined;
        const ends = label === 'Source' ? 'src' : label === 'Destination' ? 'dst' : '', side = label === 'Source Port' ? 'srcport' : label === 'Destination Port' ? 'dstport' : '';
        const filter = ends && (v4 || v6) ? `ip.${ends} == ${value}` : ends && eth ? `eth.${ends} == ${value}` : side && (tcp || udp) ? `${tcp ? 'tcp' : 'udp'}.${side} == ${parseInt(value, 10)}` : undefined;
        fields.push({ label, value, ...(at && b.has(o + at[0], at[1]) && { at: o + at[0], len: at[1] }), ...(filter && { filter }) });
      }
      if (eth) {
        /* behind the VLAN tags, if there are any */
        const t = fields.find((f) => f.label === 'Type');
        if (t && b.has(o + l.length - 2, 2)) Object.assign(t, { at: o + l.length - 2, len: 2 });
      } else if (v4 && b.has(o, 20)) {
        const f = b.b[o + 6];
        more('Header Length', { label: 'Service class (DSCP)', value: String(b.b[o + 1] >> 2), at: o + 1, len: 1 });
        more('Flags', { label: "Don't fragment", value: f & 0x40 ? 'set' : 'not set', at: o + 6, len: 1, sub: true }, { label: 'More fragments', value: f & 0x20 ? 'set' : 'not set', at: o + 6, len: 1, sub: true }, { label: 'Fragment offset', value: `${(b.num(o + 6, 2) & 0x1fff) * 8}`, at: o + 6, len: 2 });
        more('Protocol', { label: 'Header checksum', value: b.hex(o + 10, 2), at: o + 10, len: 2 });
      } else if (tcp && b.has(o, 20)) {
        const bits = b.b[o + 13];
        more('Flags', ...FLAGS.map((n, i) => ({ label: n, value: bits & (1 << i) ? 'set' : 'not set', at: o + 13, len: 1, sub: true, ...(i < 6 && { filter: `tcp.flags.${n.toLowerCase()} == ${bits & (1 << i) ? 1 : 0}` }) })).reverse());
        const options = tcpOptions(b, o + 20, o + l.length);
        more('Window', { label: 'Checksum', value: b.hex(o + 16, 2), at: o + 16, len: 2 }, { label: 'Urgent pointer', value: String(b.num(o + 18, 2)), at: o + 18, len: 2 }, ...(l.length > 20 ? [{ label: 'Options', value: `${l.length - 20} bytes`, at: o + 20, len: l.length - 20 }, ...options] : []));
      } else if (udp && b.has(o, 8)) more('Length', { label: 'Checksum', value: b.hex(o + 6, 2), at: o + 6, len: 2 });
      else if (l.name.startsWith('Internet Control') && b.has(o, 8) && [0, 8, 128, 129].includes(b.b[o])) more('Checksum', { label: 'Identifier', value: String(b.num(o + 4, 2)), at: o + 4, len: 2 }, { label: 'Sequence number', value: String(b.num(o + 6, 2)), at: o + 6, len: 2 });
      else if (l.name === 'Domain Name System' && b.has(o, 12) && fields.some((f) => f.label === 'Transaction ID' && f.value === b.hex(o, 2))) more('', ...dnsRecords(b, o, l.length));
      else if (l.name === 'Hypertext Transfer Protocol') {
        const lines = httpLines(b, o, o + l.length);
        if (lines.length) fields.splice(0, fields.length, ...lines);
      }
      return { id: l.name, title: `${l.name}${l.summary && `, ${l.summary}`}`, at: o, len: l.length, fields };
    }),
  ];
}

/** The smallest thing that holds this byte. */
export function atByte(tree: Layer[], byte: number): [layer: number, field: number] | null {
  let hit: [number, number] | null = null, best = Infinity;
  tree.forEach((l, i) => {
    if (!i || byte < l.at || byte >= l.at + l.len) return;
    if (!hit || l.len < best) [hit, best] = [[i, -1], l.len];
    l.fields.forEach((f, k) => {
      if (f.at === undefined || f.sub || byte < f.at || byte >= f.at + (f.len ?? 1) || (f.len ?? 1) >= best) return;
      [hit, best] = [[i, k], f.len ?? 1];
    });
  });
  return hit;
}
