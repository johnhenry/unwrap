// Draws the icon (three nested frames, the innermost solid) as PNG files, and the Mac icon set. Run once: node src/icons.mjs
import { deflateSync, crc32 } from 'node:zlib';
import { writeFileSync, mkdirSync } from 'node:fs';
const chunk = (t, d) => { const b = Buffer.concat([Buffer.from(t), d]), l = Buffer.alloc(4), c = Buffer.alloc(4); l.writeUInt32BE(d.length); c.writeUInt32BE(crc32(b)); return Buffer.concat([l, b, c]); };
export function icon(n) {
  const S = 4, raw = Buffer.alloc((n * 4 + 1) * n), green = [20, 104, 63], pale = [230, 238, 231];
  const at = (x, y) => { // unit square -> colour or null
    const m = 0.04, r = 0.2, dx = Math.max(m + r - x, x - (1 - m - r), 0), dy = Math.max(m + r - y, y - (1 - m - r), 0);
    if (Math.hypot(dx, dy) > r) return null;
    const d = Math.min(x, y, 1 - x, 1 - y);
    return (d > 0.2 && d < 0.275) || d > 0.35 ? pale : green;
  };
  for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) {
    let a = 0; const c = [0, 0, 0];
    for (let i = 0; i < S; i++) for (let j = 0; j < S; j++) { const p = at((x + (i + 0.5) / S) / n, (y + (j + 0.5) / S) / n); if (p) { a++; p.forEach((v, k) => { c[k] += v; }); } }
    const o = y * (n * 4 + 1) + 1 + x * 4; if (a) c.forEach((v, k) => { raw[o + k] = Math.round(v / a); }); raw[o + 3] = Math.round((a / S / S) * 255);
  }
  const h = Buffer.alloc(13); h.writeUInt32BE(n, 0); h.writeUInt32BE(n, 4); h.set([8, 6, 0, 0, 0], 8);
  return Buffer.concat([Buffer.from('89504e470d0a1a0a', 'hex'), chunk('IHDR', h), chunk('IDAT', deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]);
}
for (const n of [16, 32, 48, 128]) writeFileSync(new URL(`../extension/icons/icon-${n}.png`, import.meta.url), icon(n));
const set = new URL('../mac/Unwrap.iconset/', import.meta.url); mkdirSync(set, { recursive: true });
for (const n of [16, 32, 128, 256, 512]) { writeFileSync(new URL(`icon_${n}x${n}.png`, set), icon(n)); writeFileSync(new URL(`icon_${n}x${n}@2x.png`, set), icon(n * 2)); }
