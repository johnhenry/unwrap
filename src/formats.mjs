// Extra formats, plus formats people define themselves. Importing this module registers them.
import { det, detBytes, plural, num, humanBytes, short, rel, bytesToHex, bytesToB64, b64ToBytes, tryText, inflate, jsonChildren } from './core.mjs';

// ---------- MessagePack and CBOR ----------
const bigOr = (b) => (b <= 9007199254740991n && b >= -9007199254740991n ? Number(b) : String(b));
const hexLit = (b) => `h'${bytesToHex(b)}'`;
class Reader {
  constructor(b) { this.b = b; this.dv = new DataView(b.buffer, b.byteOffset, b.byteLength); this.o = 0; }
  take(n) { if (n < 0 || this.o + n > this.b.length) throw new Error('short'); const s = this.b.subarray(this.o, this.o + n); this.o += n; return s; }
  uint(n) { const at = this.o; this.take(n); return n === 1 ? this.dv.getUint8(at) : n === 2 ? this.dv.getUint16(at) : n === 4 ? this.dv.getUint32(at) : bigOr(this.dv.getBigUint64(at)); }
  int(n) { const at = this.o; this.take(n); return n === 1 ? this.dv.getInt8(at) : n === 2 ? this.dv.getInt16(at) : n === 4 ? this.dv.getInt32(at) : bigOr(this.dv.getBigInt64(at)); }
  float(n) { const at = this.o; this.take(n); return n === 4 ? this.dv.getFloat32(at) : this.dv.getFloat64(at); }
  str(n) { return new TextDecoder('utf-8', { fatal: true }).decode(this.take(n)); }
}
// Object.fromEntries, unlike assignment, keeps a "__proto__" key as plain data.
function mapOf(n, item, d) {
  if (n > 1e5) throw new Error('big');
  const out = [];
  for (let i = 0; i < n; i++) { const k = item(d + 1); if (typeof k !== 'string' && typeof k !== 'number') throw new Error('key'); out.push([k, item(d + 1)]); }
  return Object.fromEntries(out);
}
function listOf(n, item, d) { if (n > 1e5) throw new Error('big'); const out = []; for (let i = 0; i < n; i++) out.push(item(d + 1)); return out; }
export function decodeMsgpack(b) {
  const r = new Reader(b);
  const ext = (n) => { const t = r.int(1), v = r.take(n); if (t === -1 && n === 4) return new Date(new DataView(v.buffer, v.byteOffset).getUint32(0) * 1000).toISOString(); return `ext(${t}, ${hexLit(v)})`; };
  const item = (d) => {
    if (d > 40) throw new Error('deep');
    const c = r.uint(1);
    if (c < 0x80) return c;
    if (c < 0x90) return mapOf(c & 15, item, d);
    if (c < 0xa0) return listOf(c & 15, item, d);
    if (c < 0xc0) return r.str(c & 31);
    if (c >= 0xe0) return c - 256;
    switch (c) {
      case 0xc0: return null; case 0xc2: return false; case 0xc3: return true;
      case 0xc4: return hexLit(r.take(r.uint(1))); case 0xc5: return hexLit(r.take(r.uint(2))); case 0xc6: return hexLit(r.take(r.uint(4)));
      case 0xc7: return ext(r.uint(1)); case 0xc8: return ext(r.uint(2)); case 0xc9: return ext(r.uint(4));
      case 0xca: return r.float(4); case 0xcb: return r.float(8);
      case 0xcc: return r.uint(1); case 0xcd: return r.uint(2); case 0xce: return r.uint(4); case 0xcf: return r.uint(8);
      case 0xd0: return r.int(1); case 0xd1: return r.int(2); case 0xd2: return r.int(4); case 0xd3: return r.int(8);
      case 0xd4: return ext(1); case 0xd5: return ext(2); case 0xd6: return ext(4); case 0xd7: return ext(8); case 0xd8: return ext(16);
      case 0xd9: return r.str(r.uint(1)); case 0xda: return r.str(r.uint(2)); case 0xdb: return r.str(r.uint(4));
      case 0xdc: return listOf(r.uint(2), item, d); case 0xdd: return listOf(r.uint(4), item, d);
      case 0xde: return mapOf(r.uint(2), item, d); case 0xdf: return mapOf(r.uint(4), item, d);
      default: throw new Error('bad');
    }
  };
  const v = item(0);
  if (r.o !== b.length) throw new Error('trailing');
  return v;
}
export function decodeCbor(b) {
  const r = new Reader(b), BREAK = Symbol('break');
  const half = (h) => { const e = (h >> 10) & 31, f = h & 1023, s = h >> 15 ? -1 : 1; return s * (e === 0 ? f * 2 ** -24 : e === 31 ? (f ? NaN : Infinity) : (1 + f / 1024) * 2 ** (e - 15)); };
  const item = (d) => { const v = any(d); if (v === BREAK) throw new Error('break'); return v; };
  const any = (d) => {
    if (d > 40) throw new Error('deep');
    const c = r.uint(1), major = c >> 5, low = c & 31;
    if (major === 7) {
      if (low === 20) return false; if (low === 21) return true; if (low === 22 || low === 23) return null;
      if (low === 25) return half(r.uint(2)); if (low === 26) return r.float(4); if (low === 27) return r.float(8);
      if (low === 31) return BREAK;
      throw new Error('simple');
    }
    if (low > 27 && low !== 31) throw new Error('bad');
    const open = low === 31;
    if (open && (major < 2 || major === 6)) throw new Error('bad');
    const n = open ? 0 : low < 24 ? low : r.uint(2 ** (low - 24));
    if (typeof n === 'string') { if (major === 0) return n; if (major === 1) return String(-1n - BigInt(n)); throw new Error('big'); }
    const chunks = () => { const out = []; for (;;) { const v = any(d + 1); if (v === BREAK) return out; out.push(v); } };
    switch (major) {
      case 0: return n;
      case 1: return -1 - n;
      case 2: return open ? chunks().join(' ') : hexLit(r.take(n));
      case 3: return open ? chunks().join('') : r.str(n);
      case 4: return open ? chunks() : listOf(n, item, d);
      case 5: {
        if (!open) return mapOf(n, item, d);
        const flat = chunks(); if (flat.length % 2) throw new Error('odd');
        return Object.fromEntries(Array.from({ length: flat.length / 2 }, (_, i) => [String(flat[i * 2]), flat[i * 2 + 1]]));
      }
      default: { const v = item(d + 1); return n === 55799 || n === 0 ? v : n === 1 && typeof v === 'number' ? new Date(v * 1000).toISOString() : { [`tag ${n}`]: v }; }
    }
  };
  const v = item(0);
  if (r.o !== b.length) throw new Error('trailing');
  return v;
}
const packed = (kind, label, v, bytes, ctx) => ({
  kind, label, confidence: 0.8, json: v, fields: [{ k: 'Size', v: humanBytes(bytes.length) }], children: jsonChildren(v, ctx),
  summary: Array.isArray(v) ? `array of ${plural(v.length, 'item')}` : `map with ${plural(Object.keys(v).length, 'key')}`,
});
detBytes((b, ctx, magic) => {
  if (magic || b.length < 4) return null;
  const c = b[0];
  if ((c >= 0x80 && c < 0xa0) || (c >= 0xdc && c <= 0xdf)) {
    try { const v = decodeMsgpack(b); if (Object.keys(v).length) return packed('msgpack', 'MessagePack', v, b, ctx); } catch { /* try CBOR */ }
  }
  if (c >= 0x80 && c <= 0xdb) {
    try { const v = decodeCbor(b); if (v && typeof v === 'object' && Object.keys(v).length) return packed('cbor', 'CBOR', v, b, ctx); } catch { /* neither */ }
  }
  return null;
});

// ---------- Protocol Buffers without a schema ----------
export function decodeProtobuf(b, depth = 0) {
  let o = 0, texts = 0, count = 0;
  const varint = () => { let v = 0n, s = 0n; for (let i = 0; i < 10; i++) { if (o >= b.length) throw new Error('short'); const x = b[o++]; v |= BigInt(x & 127) << s; if (x < 128) return v; s += 7n; } throw new Error('long'); };
  const out = {};
  while (o < b.length) {
    const tag = varint(), field = Number(tag >> 3n), wire = Number(tag & 7n);
    if (field < 1 || field > 5000) throw new Error('field');
    let v;
    if (wire === 0) v = bigOr(varint());
    else if (wire === 1 || wire === 5) {
      const n = wire === 1 ? 8 : 4; if (o + n > b.length) throw new Error('short');
      const dv = new DataView(b.buffer, b.byteOffset + o, n); o += n;
      const f = n === 8 ? dv.getFloat64(0, true) : dv.getFloat32(0, true);
      v = Math.abs(f) > 1e-6 && Math.abs(f) < 1e12 ? +f.toPrecision(n === 8 ? 15 : 7) : n === 8 ? bigOr(dv.getBigUint64(0, true)) : dv.getUint32(0, true);
    } else if (wire === 2) {
      const n = Number(varint()); if (o + n > b.length) throw new Error('short');
      const part = b.subarray(o, o + n); o += n;
      const t = n ? tryText(part) : '';
      if (t !== null) { v = t; if (n > 2) texts++; } else {
        let sub = null; if (depth < 12) try { sub = decodeProtobuf(part, depth + 1); } catch { /* bytes */ }
        if (sub) { v = sub.value; texts += sub.texts; } else v = hexLit(part);
      }
    } else throw new Error('wire');
    count++;
    out[field] = field in out ? [].concat(out[field], [v]) : v;
  }
  if (!count) throw new Error('empty');
  return { value: out, texts, count };
}
detBytes((b, ctx, magic) => {
  if (magic || b.length < 4) return null;
  const p = decodeProtobuf(b);
  // Random bytes sometimes parse. Require readable text, or several fields with small numbers.
  if (!p.texts && !(p.count >= 4 && Object.keys(p.value).every((k) => +k < 32))) return null;
  return {
    kind: 'protobuf', label: 'Protocol Buffers', confidence: 0.6, summary: `${plural(p.count, 'field')}, read without a schema`,
    fields: [{ k: 'Size', v: humanBytes(b.length) }], json: p.value, children: jsonChildren(p.value, ctx),
    warnings: ['Best guess: without the .proto file only field numbers are known, and some values could be another type.'],
  };
});

// ---------- ZIP ----------
detBytes((b, ctx, magic) => {
  if (magic !== 'ZIP archive') return null;
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  let e = b.length - 22;
  while (e >= 0 && dv.getUint32(e, true) !== 0x06054b50) e--;
  if (e < 0) return null;
  const files = [], warnings = []; let o = dv.getUint32(e + 16, true), packedSize = 0, size = 0;
  const total = dv.getUint16(e + 10, true);
  for (let i = 0; i < total && dv.getUint32(o, true) === 0x02014b50; i++) {
    const nameLen = dv.getUint16(o + 28, true), t = dv.getUint16(o + 12, true), d = dv.getUint16(o + 14, true);
    const p = (n) => String(n).padStart(2, '0');
    const f = { name: new TextDecoder().decode(b.subarray(o + 46, o + 46 + nameLen)), size: dv.getUint32(o + 24, true), encrypted: !!(dv.getUint16(o + 8, true) & 1), when: `${1980 + (d >> 9)}-${p((d >> 5) & 15)}-${p(d & 31)} ${p(t >> 11)}:${p((t >> 5) & 63)}` };
    packedSize += dv.getUint32(o + 20, true); size += f.size; files.push(f);
    o += 46 + nameLen + dv.getUint16(o + 30, true) + dv.getUint16(o + 32, true);
  }
  const has = (n) => files.some((f) => f.name.startsWith(n));
  const type = has('word/') ? 'Word document' : has('xl/') ? 'Excel workbook' : has('ppt/') ? 'PowerPoint deck' : has('META-INF/MANIFEST.MF') ? 'Java archive' : has('AndroidManifest.xml') ? 'Android app' : has('META-INF/container.xml') ? 'EPUB book' : 'ZIP archive';
  if (files.some((f) => /(^|[\\/])\.\.([\\/]|$)|^[\\/]/.test(f.name))) warnings.push('Some names point outside the archive folder. Unpack it with care.');
  if (files.some((f) => f.encrypted)) warnings.push('Some files are password-protected.');
  const w = Math.min(12, Math.max(4, ...files.map((f) => num(f.size).length)));
  return {
    kind: 'zip', label: type, confidence: 0.97, summary: `${plural(files.length, 'file')} · ${humanBytes(size)} unpacked`, warnings,
    fields: [{ k: 'Files', v: num(files.length) }, { k: 'Packed', v: humanBytes(packedSize) }, { k: 'Unpacked', v: humanBytes(size) }],
    text: files.slice(0, 500).map((f) => `${f.when}  ${num(f.size).padStart(w)}  ${f.name}`).join('\n') + (files.length > 500 ? `\n… ${num(files.length - 500)} more` : ''),
  };
});

// ---------- XML and SAML ----------
const unxml = (t) => t.replace(/&(lt|gt|quot|apos|amp);/g, (_, e) => ({ lt: '<', gt: '>', quot: '"', apos: "'", amp: '&' })[e]).trim();
det((s, ctx) => {
  const m = s.match(/^(?:<\?xml[^>]*\?>\s*)?(?:<!--[\s\S]*?-->\s*)*(?:<!DOCTYPE[^>]*>\s*)?<([A-Za-z_][\w.:-]*)(\s[^>]*)?>/i);
  if (!m || !s.endsWith('>')) return null;
  const root = m[1], attr = (n, src = m[2] || '') => unxml((src.match(new RegExp(`\\s${n}\\s*=\\s*["']([^"']*)["']`)) || [])[1] || '');
  const local = root.replace(/^.*:/, '');
  const saml = /urn:oasis:names:tc:SAML/.test(s) && /^(Response|Assertion|AuthnRequest|LogoutRequest|LogoutResponse|EntityDescriptor)$/.test(local);
  const count = (s.match(/<[A-Za-z_]/g) || []).length;
  if (!saml) {
    const html = /^html$/i.test(local) || /^<!doctype html/i.test(s);
    return { kind: html ? 'html' : 'xml', label: html ? 'HTML page' : 'XML', confidence: html || /^<\?xml/.test(s) ? 0.85 : /<\/[\w.:-]+>$|\/>$/.test(s) ? 0.65 : 0.3, summary: `<${root}> · ${plural(count, 'element')}`, fields: [{ k: 'Root element', v: root }], text: s };
  }
  const tag = (n) => [...s.matchAll(new RegExp(`<(?:[\\w.-]+:)?${n}(\\s[^>]*)?>([\\s\\S]*?)</(?:[\\w.-]+:)?${n}>`, 'g'))];
  const f = [], warnings = [], put = (k, v, tone) => v && f.push({ k, v, tone });
  put('Issuer', unxml(tag('Issuer')[0]?.[2] || ''));
  put('Destination', attr('Destination')); put('Reply URL', attr('AssertionConsumerServiceURL'));
  put('User', unxml(tag('NameID')[0]?.[2] || '')); put('Audience', tag('Audience').map((x) => unxml(x[2])).join(', '));
  const status = (s.match(/StatusCode\s[^>]*Value\s*=\s*["'][^"']*:(\w+)["']/) || [])[1];
  put('Status', status, status === 'Success' ? 'good' : 'bad');
  put('ID', attr('ID')); put('In response to', attr('InResponseTo'));
  const issued = Date.parse(attr('IssueInstant')); if (issued) put('Issued', `${new Date(issued).toISOString()} (${rel(issued, ctx.now)})`);
  const cond = (s.match(/<(?:[\w.-]+:)?Conditions(\s[^>]*)>/) || [])[1] || '';
  const nb = Date.parse(attr('NotBefore', cond)), na = Date.parse(attr('NotOnOrAfter', cond));
  if (nb) put('Not before', `${new Date(nb).toISOString()} (${rel(nb, ctx.now)})`, nb > ctx.now ? 'warn' : undefined);
  if (na) { put('Expires', `${new Date(na).toISOString()} (${rel(na, ctx.now)})`, na < ctx.now ? 'bad' : 'good'); if (na < ctx.now) warnings.push(`Expired ${rel(na, ctx.now)}.`); }
  for (const a of tag('Attribute')) put(attr('FriendlyName', a[1]) || attr('Name', a[1]).replace(/^.*\//, ''), [...a[2].matchAll(/AttributeValue(?:\s[^>]*)?>([\s\S]*?)</g)].map((x) => unxml(x[1])).join(', '));
  const signed = /<(?:[\w.-]+:)?Signature[\s>]/.test(s);
  put('Signature', signed ? 'present, not verified here' : 'none in the XML');
  if (!signed && /Response|Assertion/.test(local) && !/EncryptedAssertion/.test(s)) warnings.push('This response is not signed.');
  if (/EncryptedAssertion/.test(s)) warnings.push('The assertion is encrypted and cannot be read without the key.');
  const names = { Response: 'SAML response', Assertion: 'SAML assertion', AuthnRequest: 'SAML sign-in request', LogoutRequest: 'SAML sign-out request', LogoutResponse: 'SAML sign-out response', EntityDescriptor: 'SAML metadata' };
  return { kind: 'saml', label: names[local], confidence: 0.96, summary: f.slice(0, 1).map((x) => `from ${x.v}`).join('') || 'SAML message', fields: f, warnings, text: s };
});

// ---------- SSH public keys ----------
det((s) => {
  const m = s.match(/^((?:sk-)?(?:ssh|ecdsa)-[\w@.-]+) (AAAA[A-Za-z0-9+/]+={0,2})(?: ([^\n]*))?$/);
  const b = m && b64ToBytes(m[2]);
  if (!b) return null;
  const r = new Reader(b), part = () => r.take(r.uint(4));
  const type = new TextDecoder().decode(part());
  if (type !== m[1]) return null;
  let key = type.replace(/^ssh-|@openssh\.com$/g, '');
  const warnings = [];
  if (type === 'ssh-rsa') { part(); const n = part(), bits = (n.length - (n[0] === 0 ? 1 : 0)) * 8; key = `RSA ${bits} bits`; if (bits < 2048) warnings.push('RSA keys under 2048 bits are too weak.'); }
  else if (type === 'ssh-ed25519') key = 'Ed25519';
  else if (type === 'ssh-dss') { key = 'DSA'; warnings.push('DSA keys are obsolete, and current OpenSSH refuses them.'); }
  else if (/^ecdsa/.test(type)) key = `ECDSA ${new TextDecoder().decode(part()).replace('nistp', 'P-')}`;
  if (/^sk-/.test(type)) key += ' on a security key';
  return {
    kind: 'sshkey', label: 'SSH public key', confidence: 0.96, summary: `${key}${m[3] ? ` · ${m[3]}` : ''}`, warnings,
    fields: [{ k: 'Key', v: key }, ...(m[3] ? [{ k: 'Comment', v: m[3] }] : [])],
    enrich: async (n) => { n.fields.push({ k: 'Fingerprint', v: 'SHA256:' + bytesToB64(new Uint8Array(await crypto.subtle.digest('SHA-256', b))).replace(/=+$/, '') }); },
  };
});

// ---------- stack traces ----------
det((s) => {
  if (!s.includes('\n')) return null;
  const lines = s.split(/\r?\n/);
  let lang, frames, error;
  const js = lines.map((l) => l.match(/^\s*at (?:(.+?) \()?((?:[a-z-]+:\/{0,3})?[^()\s][^()]*?):(\d+):(\d+)\)?$/)).filter(Boolean);
  const java = lines.map((l) => l.match(/^\s*at ([\w$.<>/]+)\(([\w$]+\.(?:java|kt|scala)):(\d+)\)$/)).filter(Boolean);
  const py = lines.map((l) => l.match(/^\s*File "([^"]+)", line (\d+)(?:, in (.+))?$/)).filter(Boolean);
  if (js.length >= 2) { lang = 'JavaScript'; frames = js.map((m) => ({ fn: m[1] || '(anonymous)', file: m[2], line: m[3], lib: /node_modules|^node:|^internal\//.test(m[2]) })); error = lines.find((l) => l.trim() && !/^\s*at /.test(l)); }
  else if (java.length >= 2) { lang = 'Java'; frames = java.map((m) => ({ fn: m[1], file: m[2], line: m[3], lib: /^(java|javax|jdk|sun|kotlin|scala|org\.(springframework|apache|junit|hibernate))\./.test(m[1]) })); error = [...lines].reverse().find((l) => /^Caused by:/.test(l)) || lines[0]; }
  else if (py.length && /Traceback/.test(s)) { lang = 'Python'; frames = py.map((m) => ({ fn: m[3] || '(module)', file: m[1], line: m[2], lib: /site-packages|\/lib\/python|^</.test(m[1]) })).reverse(); error = [...lines].reverse().find((l) => /^\S/.test(l)); }
  else return null;
  const at = (f) => `${f.fn} — ${f.file}:${f.line}`, own = frames.find((f) => !f.lib);
  return {
    kind: 'stacktrace', label: `${lang} stack trace`, confidence: 0.88, summary: short((error || '').trim(), 100), text: s,
    fields: [{ k: 'Error', v: (error || '(none)').trim() }, { k: 'Thrown at', v: at(frames[0]) }, ...(own && own !== frames[0] ? [{ k: 'First line of your code', v: at(own), tone: 'good' }] : []), { k: 'Frames', v: `${frames.length}, ${frames.filter((f) => f.lib).length} in libraries` }],
  };
});

// ---------- trace headers ----------
det((s, ctx) => {
  let m = s.match(/^(?:traceparent:\s*)?([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/i);
  if (m && m[1] !== 'ff') {
    const on = !!(parseInt(m[4], 16) & 1), zero = /^0+$/.test(m[2]) || /^0+$/.test(m[3]);
    return { kind: 'traceparent', label: 'Trace context', confidence: 0.97, summary: on ? 'sampled' : 'not sampled', warnings: zero ? ['An all-zero ID is invalid, so services will ignore this header.'] : [], fields: [{ k: 'Trace ID', v: m[2] }, { k: 'Parent span', v: m[3] }, { k: 'Sampled', v: on ? 'yes' : 'no' }, { k: 'Version', v: m[1] }] };
  }
  m = s.match(/^(?:x-amzn-trace-id:\s*)?(?:.*;)?\s*Root=1-([0-9a-f]{8})-([0-9a-f]{24})(?:;.*)?$/i);
  if (!m) return null;
  const ms = parseInt(m[1], 16) * 1000;
  return { kind: 'xray', label: 'AWS trace header', confidence: 0.96, summary: `started ${rel(ms, ctx.now)}`, fields: [{ k: 'Started', v: `${new Date(ms).toISOString()} (${rel(ms, ctx.now)})` }, { k: 'Trace ID', v: `1-${m[1]}-${m[2]}` }, ...[...s.matchAll(/(Parent|Self|Sampled)=([^;]+)/g)].map((x) => ({ k: x[1], v: x[2] }))] };
});

// ---------- formats people define ----------
// { "name": "Order ID", "pattern": "^ord_(?<region>[a-z]{2})_(?<time>\\d{10})$", "link": "https://…/{0}", "secret": false }
let custom = [];
/** Replace the set of custom formats. Throws with a readable message when one is wrong. */
export function setFormats(list) {
  if (!Array.isArray(list)) throw new Error('Formats must be a JSON list: [ { "name": …, "pattern": … } ]');
  custom = list.map((d, i) => {
    const who = `Format ${i + 1}${d?.name ? ` (${d.name})` : ''}`;
    if (typeof d?.name !== 'string' || typeof d.pattern !== 'string') throw new Error(`${who} needs a "name" and a "pattern".`);
    if (d.link !== undefined && !/^https?:\/\//i.test(d.link)) throw new Error(`${who}: "link" must start with http:// or https://`);
    let re; try { re = new RegExp(d.pattern, 'u'); } catch (e) { throw new Error(`${who}: ${e.message}`); }
    return { ...d, re };
  });
}
/** Patterns of the formats people marked as secret. */
export const customSecrets = () => custom.filter((d) => d.secret);
det((s) => {
  if (s.length > 4000) return null;
  for (const d of custom) {
    const m = d.re.exec(s);
    if (!m) continue;
    const groups = Object.entries(m.groups || {}).filter(([, v]) => v !== undefined);
    const fields = groups.map(([k, v]) => ({ k, v }));
    if (d.link) fields.push({ k: 'Link', v: d.link.replace(/\{(\w+)\}/g, (_, g) => encodeURIComponent((/^\d+$/.test(g) ? m[g] : m.groups?.[g]) ?? '')) });
    return { kind: 'custom', label: d.name, confidence: 0.99, summary: d.description || short(s, 60), fields, warnings: d.secret ? ['Marked as secret in your formats. Do not share it.'] : [], children: groups.filter(([, v]) => v.length >= 8).map(([k, v]) => ({ label: k, input: v })) };
  }
  return null;
});
