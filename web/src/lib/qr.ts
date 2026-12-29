/**
 * A QR code of one fixed kind: version 6 (41x41), level L, byte mode, mask 0.
 * That holds 134 bytes, enough for the address an authenticator app reads, and
 * keeps the secret in the browser without another package. ISO/IEC 18004.
 */
const SIZE = 41;
const DATA = 68; // data bytes in each of the two blocks
const EC = 18;

const EXP: number[] = [];
const LOG: number[] = [];
for (let i = 0, x = 1; i < 255; i++) {
  EXP[i] = x;
  LOG[x] = i;
  x = x & 128 ? (x << 1) ^ 0x11d : x << 1;
}
const mul = (a: number, b: number) => (a && b ? EXP[(LOG[a] + LOG[b]) % 255] : 0);

function errorCorrection(data: number[]): number[] {
  let gen = [1];
  for (let i = 0; i < EC; i++) {
    const next = [...gen, 0];
    gen.forEach((g, k) => (next[k + 1] ^= mul(g, EXP[i])));
    gen = next;
  }
  const rem = [...data, ...Array<number>(EC).fill(0)];
  for (let i = 0; i < data.length; i++) {
    const f = rem[i];
    if (f) gen.forEach((g, k) => (rem[i + k] ^= mul(g, f)));
  }
  return rem.slice(data.length);
}

/** Rows of dark (true) and light modules, without the quiet zone; null when the text is too long. */
export function qrMatrix(text: string): boolean[][] | null {
  const bytes = [...new TextEncoder().encode(text)];
  if (bytes.length > 134) return null;

  const bits: number[] = [];
  const put = (v: number, n: number) => {
    for (let i = n - 1; i >= 0; i--) bits.push((v >> i) & 1);
  };
  put(4, 4);
  put(bytes.length, 8);
  bytes.forEach((b) => put(b, 8));
  put(0, 4);
  const words: number[] = [];
  for (let i = 0; i < bits.length; i += 8) words.push(parseInt(bits.slice(i, i + 8).join(''), 2));
  for (let pad = 0xec; words.length < 2 * DATA; pad ^= 0xec ^ 0x11) words.push(pad);

  const blocks = [words.slice(0, DATA), words.slice(DATA)];
  const ecs = blocks.map(errorCorrection);
  const stream: number[] = [];
  for (let i = 0; i < DATA; i++) blocks.forEach((b) => stream.push(b[i]));
  for (let i = 0; i < EC; i++) ecs.forEach((b) => stream.push(b[i]));

  const m: (boolean | null)[][] = Array.from({ length: SIZE }, () => Array<boolean | null>(SIZE).fill(null));
  const set = (r: number, c: number, dark: boolean) => {
    if (r >= 0 && c >= 0 && r < SIZE && c < SIZE) m[r][c] = dark;
  };
  for (const [r0, c0] of [[0, 0], [0, SIZE - 7], [SIZE - 7, 0]]) {
    for (let r = -1; r <= 7; r++)
      for (let c = -1; c <= 7; c++) {
        const d = Math.max(Math.abs(r - 3), Math.abs(c - 3));
        set(r0 + r, c0 + c, d !== 2 && d !== 4);
      }
  }
  for (let r = -2; r <= 2; r++) for (let c = -2; c <= 2; c++) set(34 + r, 34 + c, Math.max(Math.abs(r), Math.abs(c)) !== 1);
  for (let i = 8; i < SIZE - 8; i++) {
    m[6][i] = i % 2 === 0;
    m[i][6] = i % 2 === 0;
  }
  /* level L with mask 0, already with its check bits */
  const FORMAT = 0b111011111000100;
  for (let i = 0; i < 15; i++) {
    const dark = ((FORMAT >> i) & 1) === 1;
    m[i < 6 ? i : i < 8 ? i + 1 : SIZE - 15 + i][8] = dark;
    m[8][i < 8 ? SIZE - 1 - i : i === 8 ? 7 : 14 - i] = dark;
  }
  m[SIZE - 8][8] = true;

  let bit = 0;
  for (let right = SIZE - 1, up = true; right > 0; right -= 2, up = !up) {
    if (right === 6) right--;
    for (let i = 0; i < SIZE; i++) {
      const r = up ? SIZE - 1 - i : i;
      for (const c of [right, right - 1]) {
        if (m[r][c] !== null) continue;
        const v = bit < stream.length * 8 ? (stream[bit >> 3] >> (7 - (bit & 7))) & 1 : 0;
        bit++;
        m[r][c] = (v === 1) !== ((r + c) % 2 === 0);
      }
    }
  }
  return m as boolean[][];
}

/** The dark modules as one SVG path, in units of one module. */
export function qrPath(m: boolean[][]): string {
  return m.map((row, r) => row.map((d, c) => (d ? `M${c} ${r}h1v1h-1z` : '')).join('')).join('');
}
