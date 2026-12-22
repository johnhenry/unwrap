// Protocol Buffers with a schema: reads .proto text and decodes messages with their real field names.
import { detBytesFirst, det, jsonChildren, plural, humanBytes, tryText, b64ToBytes, bytesToHex, rel, num } from './core.mjs';

const SCALAR = { double: 1, float: 5, int32: 0, int64: 0, uint32: 0, uint64: 0, sint32: 0, sint64: 0, fixed32: 5, fixed64: 1, sfixed32: 5, sfixed64: 1, bool: 0, string: 2, bytes: 2 };
const KNOWN = `syntax="proto3"; package google.protobuf;
message Timestamp { int64 seconds = 1; int32 nanos = 2; } message Duration { int64 seconds = 1; int32 nanos = 2; }
message Any { string type_url = 1; bytes value = 2; } message Empty {} message FieldMask { repeated string paths = 1; }
message StringValue { string value = 1; } message BytesValue { bytes value = 1; } message BoolValue { bool value = 1; } message DoubleValue { double value = 1; } message FloatValue { float value = 1; }
message Int32Value { int32 value = 1; } message Int64Value { int64 value = 1; } message UInt32Value { uint32 value = 1; } message UInt64Value { uint64 value = 1; }
message Struct { map<string, Value> fields = 1; } message ListValue { repeated Value values = 1; } enum NullValue { NULL_VALUE = 0; }
message Value { oneof kind { NullValue null_value = 1; double number_value = 2; string string_value = 3; bool bool_value = 4; Struct struct_value = 5; ListValue list_value = 6; } }`;

/** Parse .proto text into { messages: Map(name -> { name, fields: Map(number -> field) }), enums: Map(name -> Map(number -> name)) }. */
export function parseProto(text, into = { messages: new Map(), enums: new Map() }) {
  const src = text.replace(/"(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?|\/\/[^\n]*|\/\*[\s\S]*?(?:\*\/|$)/g, (m) => (m[0] === '/' ? m.replace(/[^\n]/g, ' ') : m));
  const toks = [...src.matchAll(/"(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?|[A-Za-z_][\w.]*|\.[A-Za-z_][\w.]*|-?\d[\w.+-]*|[^\s\w]/g)].map((m) => ({ v: m[0], at: m.index }));
  let i = 0, pkg = '';
  const fail = (why) => { const at = toks[Math.min(i, toks.length - 1)]?.at ?? 0; throw new Error(`Line ${src.slice(0, at).split('\n').length} of the .proto file: ${why}`); };
  const peek = () => toks[i]?.v, next = () => { if (i >= toks.length) { fail('it ends too early.'); } return toks[i++].v; };
  const want = (v) => { if (peek() !== v) fail(`expected "${v}"${peek() ? ` but found "${peek()}"` : ''}.`); i++; };
  const statement = () => { let d = 0; for (;;) { const v = next(); if (v === '{') d++; else if (v === '}') { if (!--d) { if (peek() === ';') i++; return; } } else if (v === ';' && !d) return; } };
  const options = () => { const o = {}; if (peek() !== '[') return o; let d = 0; do { const v = next(); if (v === '[') d++; else if (v === ']') d--; else if (v === 'packed') { want('='); o.packed = next() === 'true'; } } while (d); return o; };
  const enumeration = (scope) => {
    const name = scope + next(), m = new Map(); want('{');
    while (peek() !== '}') { if (peek() === 'option' || peek() === 'reserved') { statement(); continue; } if (peek() === ';') { i++; continue; } const k = next(); want('='); const n = Number(next()); options(); want(';'); if (!m.has(n)) m.set(n, k); }
    i++; into.enums.set(name, m);
  };
  const message = (scope, given) => {
    const name = given || scope + next(), fields = new Map(); into.messages.set(name, { name, fields });
    if (name.split('.').length > 64) fail('messages are nested too deeply.');
    const body = (depth = 0) => {
      if (depth > 64) fail('oneof blocks are nested too deeply.');
      want('{');
      while (peek() !== '}') {
        const v = peek();
        if (v === ';') { i++; continue; }
        if (v === 'message' && toks[i + 2]?.v === '{') { i++; message(`${name}.`); continue; }
        if (v === 'enum' && toks[i + 2]?.v === '{') { i++; enumeration(`${name}.`); continue; }
        if (v === 'oneof' && toks[i + 2]?.v === '{') { i += 2; body(depth + 1); continue; }
        if (/^(option|reserved|extensions|extend)$/.test(v) && toks[i + 1]?.v !== '=') { statement(); continue; }
        const f = { scope: name };
        if (/^(repeated|optional|required)$/.test(v)) { i++; f.repeated = v === 'repeated'; }
        if (peek() === 'map' && toks[i + 1]?.v === '<') { i += 2; f.key = next(); want(','); f.type = next(); want('>'); f.map = true; } else f.type = next();
        const group = f.type === 'group';
        f.name = next(); want('='); const n = Number(next());
        if (!Number.isInteger(n) || n < 1) i--, fail(`"${f.name}" needs a field number.`);
        if (group) { f.type = f.name; f.group = true; message(`${name}.`, `${name}.${f.name}`); } else { f.packed = options().packed; want(';'); }
        fields.set(n, f);
      }
      i++;
    };
    body();
  };
  while (i < toks.length) {
    const v = next();
    if (v === 'package') { pkg = `${next()}.`; want(';'); } else if (v === 'message') message(pkg); else if (v === 'enum') enumeration(pkg);
    else if (v === ';') continue; else if (/^(syntax|edition|import|option|service|extend)$/.test(v)) statement(); else { i--; fail(`did not expect "${v}".`); }
  }
  return into;
}

let schema = null, only = null;
/** Use these .proto texts from now on. message: always decode as this one. Returns the message names. */
export function setSchemas(texts, { message } = {}) {
  schema = null; only = null;
  const list = [].concat(texts || []).filter((t) => t.trim());
  if (!list.length) return [];
  const made = parseProto(KNOWN); for (const t of list) parseProto(t, made);
  const names = [...made.messages.keys()].filter((n) => !n.startsWith('google.protobuf.'));
  if (!names.length) throw new Error('This .proto file defines no messages.');
  if (message) { const hit = names.filter((n) => n === message || n.endsWith(`.${message}`)); if (hit.length !== 1) throw new Error(`${hit.length ? 'Several messages are' : 'No message is'} named "${message}". Choose from: ${(hit.length ? hit : names).join(', ')}.`); [only] = hit; }
  schema = made; return names;
}
const find = (map, type, scope) => { // names resolve from the innermost scope outwards
  if (type[0] === '.') return map.get(type.slice(1));
  for (let s = scope; ; s = s.slice(0, Math.max(0, s.lastIndexOf('.')))) { const hit = map.get(s ? `${s}.${type}` : type); if (hit || !s) return hit; }
};
const fit = (b) => (b <= 9007199254740991n && b >= -9007199254740991n ? Number(b) : String(b));
/** Decode bytes as one message. Returns { value, known, unknown }; throws when the bytes do not fit. */
export function decodeWith(sc, name, b, depth = 0) {
  if (depth > 40) throw new Error('deep');
  const msg = sc.messages.get(name), out = new Map(); let o = 0, known = 0, unknown = 0;
  const take = (n) => { if (o + n > b.length) throw new Error('short'); const s = b.subarray(o, o + n); o += n; return s; };
  const varint = () => { let v = 0n, s = 0n; for (let i = 0; i < 10; i++) { const x = take(1)[0]; v |= BigInt(x & 127) << s; if (x < 128) return BigInt.asUintN(64, v); s += 7n; } throw new Error('long'); };
  const view = (n) => { const s = take(n); return new DataView(s.buffer, s.byteOffset, n); };
  const scalar = (type) => {
    switch (type) {
      case 'bool': return varint() !== 0n;
      case 'int32': return Number(BigInt.asIntN(32, varint())); case 'uint32': return Number(BigInt.asUintN(32, varint()));
      case 'int64': return fit(BigInt.asIntN(64, varint())); case 'uint64': return fit(varint());
      case 'sint32': case 'sint64': { const v = varint(); return fit((v >> 1n) ^ -(v & 1n)); }
      case 'fixed32': return view(4).getUint32(0, true); case 'sfixed32': return view(4).getInt32(0, true); case 'float': return +view(4).getFloat32(0, true).toPrecision(7);
      case 'fixed64': return fit(view(8).getBigUint64(0, true)); case 'sfixed64': return fit(view(8).getBigInt64(0, true)); default: return view(8).getFloat64(0, true);
    }
  };
  const skip = (wire) => { if (wire === 0) varint(); else if (wire === 1) take(8); else if (wire === 5) take(4); else if (wire === 2) take(Number(varint())); else throw new Error('wire'); };
  const inner = (type, bytes) => { const r = decodeWith(sc, type, bytes, depth + 1); known += r.known; unknown += r.unknown; return r.value; };
  while (o < b.length) {
    const tag = varint(), n = Number(tag >> 3n), wire = Number(tag & 7n), f = msg.fields.get(n);
    if (n < 1 || n > 536870911) throw new Error('field');
    if (!f || f.group) { unknown++; const from = o; skip(wire); out.set(`#${n}`, `h'${bytesToHex(b.subarray(from, o))}'`); continue; }
    const isEnum = f.type in SCALAR ? null : find(sc.enums, f.type, f.scope), sub = f.type in SCALAR || isEnum ? null : find(sc.messages, f.type, f.scope);
    const needs = f.map || sub ? 2 : isEnum ? 0 : SCALAR[f.type];
    if (needs === undefined) throw new Error(`The type "${f.type}" is not in the .proto file.`);
    const one = () => (isEnum ? (() => { const v = Number(BigInt.asIntN(32, varint())); return isEnum.get(v) ?? v; })() : scalar(f.type));
    let v; known++;
    if (f.map) {
      const entry = { messages: new Map(sc.messages).set('*entry', { fields: new Map([[1, { name: 'key', type: f.key, scope: f.scope }], [2, { name: 'value', type: f.type, scope: f.scope }]]) }), enums: sc.enums };
      const r = decodeWith(entry, '*entry', take(Number(varint())), depth + 1), m = out.get(f.name) || [];
      if (r.unknown) throw new Error('entry');
      m.push([String(r.value.key ?? (f.key === 'string' ? '' : f.key === 'bool' ? false : 0)), r.value.value ?? null]); out.set(f.name, m); m.map = true; continue;
    }
    if (wire === 2 && needs !== 2 && f.repeated) { const end = Number(varint()) + o; if (end > b.length) throw new Error('short'); const list = out.get(f.name) || []; while (o < end) list.push(one()); if (o !== end) throw new Error('packed'); out.set(f.name, list); continue; }
    if (wire !== needs) throw new Error('wire');
    if (needs === 2) { const part = take(Number(varint())); v = f.type === 'string' ? new TextDecoder('utf-8', { fatal: true }).decode(part) : f.type === 'bytes' ? `h'${bytesToHex(part)}'` : inner(sub.name, part); } else v = one();
    if (f.repeated) { const list = out.get(f.name) || []; list.push(v); out.set(f.name, list); } else out.set(f.name, v);
  }
  let value = Object.fromEntries([...out].map(([k, v]) => [k, v?.map ? (v.map === true ? Object.fromEntries(v) : v) : v]));
  if (name === 'google.protobuf.Timestamp') { const ms = Number(value.seconds ?? 0) * 1000 + Math.floor((value.nanos ?? 0) / 1e6); if (Math.abs(ms) < 8e15) value = new Date(ms).toISOString(); }
  else if (name === 'google.protobuf.Duration') value = `${Number(value.seconds ?? 0) + (value.nanos ?? 0) / 1e9}s`;
  else if (/^google\.protobuf\.\w+Value$/.test(name) && msg.fields.size === 1 && msg.fields.get(1).name === 'value') value = value.value ?? null;
  return { value, known, unknown };
}
/** The message in the loaded schemas that fits these bytes best, or null. */
export function readWithSchema(b) {
  if (!schema || b.length < 2) return null;
  const framed = b.length > 5 && b[0] === 0 && new DataView(b.buffer, b.byteOffset).getUint32(1) === b.length - 5, body = framed ? b.subarray(5) : b;
  const fits = [];
  for (const name of only ? [only] : schema.messages.keys()) {
    if (!only && name.startsWith('google.protobuf.')) continue;
    try { const r = decodeWith(schema, name, body); if (r.known && (only || r.known > r.unknown * 2)) fits.push({ name, ...r }); } catch (e) { if (only && /is not in the/.test(e.message)) throw e; }
  }
  fits.sort((x, y) => x.unknown - y.unknown || y.known - x.known);
  const [best] = fits; if (!best) return null;
  // Readable text can pass for a tiny message, so a guess on text needs every field to be known and more than one of them.
  if (!only && tryText(b) !== null && (best.unknown || best.known < 2)) return null;
  return { ...best, framed, same: fits.filter((x) => x.unknown === best.unknown && x.known === best.known).slice(1) };
}
detBytesFirst((b, ctx) => {
  const best = readWithSchema(b); if (!best) return null;
  const { same, framed } = best, warnings = [];
  if (same.length) warnings.push(`It also fits ${same.slice(0, 4).map((x) => x.name).join(', ')}. Name the message to be sure.`);
  if (best.unknown) warnings.push(`${plural(best.unknown, 'field')} (shown as #number) ${best.unknown === 1 ? 'is' : 'are'} not in the .proto file.`);
  return { kind: 'protobuf', label: `${framed ? 'gRPC message' : 'Protocol Buffers'}: ${best.name}`, confidence: 0.95, summary: `${plural(best.known, 'value')}, read with your schema`, fields: [{ k: 'Message', v: best.name }, { k: 'Size', v: humanBytes(b.length) }], json: best.value, children: jsonChildren(best.value, ctx), warnings };
});

// ---------- PASETO ----------
det((s, ctx) => {
  const m = s.match(/^v([1-4])\.(local|public)\.([\w-]+)(?:\.([\w-]+))?$/);
  if (!m) return null;
  const [, version, purpose, body, foot] = m, raw = b64ToBytes(body), footer = foot && tryText(b64ToBytes(foot) || new Uint8Array());
  if (!raw || raw.length < 32) return null;
  const fields = [{ k: 'Version', v: `${version}${+version < 3 ? ' (older; v3 and v4 replace it)' : ''}` }, { k: 'Purpose', v: purpose === 'local' ? 'local: encrypted with a shared key' : 'public: signed, readable by anyone' }], warnings = [], out = { kind: 'paseto', label: 'PASETO token', confidence: 0.97, fields, warnings, children: [] };
  if (footer) fields.push({ k: 'Footer', v: footer });
  let status = 'no expiry';
  if (purpose === 'local') { warnings.push('The payload is encrypted and cannot be read without the key.'); return { ...out, summary: `v${version} · encrypted` }; }
  const size = { 1: 256, 2: 64, 3: 96, 4: 64 }[version], text = raw.length > size ? tryText(raw.subarray(0, raw.length - size)) : null;
  let claims = null; try { claims = JSON.parse(text); } catch { /* not JSON */ }
  if (!claims || typeof claims !== 'object') return null;
  for (const [c, k] of [['iss', 'Issuer'], ['sub', 'Subject'], ['aud', 'Audience'], ['jti', 'Token ID']]) if (claims[c] !== undefined) fields.push({ k, v: String(claims[c]) });
  for (const [c, k] of [['iat', 'Issued'], ['nbf', 'Not before'], ['exp', 'Expires']]) {
    const ms = Date.parse(claims[c]); if (!ms) continue;
    const row = { k, v: `${new Date(ms).toISOString()} (${rel(ms, ctx.now)})` };
    if (c === 'exp') { const over = ms < ctx.now; row.tone = over ? 'bad' : 'good'; status = `${over ? 'expired' : 'expires'} ${rel(ms, ctx.now)}`; if (over) warnings.push(`Expired ${rel(ms, ctx.now)}.`); }
    if (c === 'nbf' && ms > ctx.now) { row.tone = 'warn'; warnings.push(`Not valid until ${rel(ms, ctx.now)}.`); }
    fields.push(row);
  }
  fields.push({ k: 'Signature', v: `${size} bytes, not verified here` });
  return { ...out, summary: `v${version} · signed · ${status}`, json: claims, children: jsonChildren(claims, ctx, new Set(['iat', 'nbf', 'exp'])) };
});

// ---------- otpauth (authenticator app links) ----------
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32(s) { let bits = 0, n = 0; const out = []; for (const c of s.toUpperCase().replace(/[=\s-]/g, '')) { const i = B32.indexOf(c); if (i < 0) return null; bits = (bits << 5) | i; n += 5; if (n >= 8) { n -= 8; out.push((bits >> n) & 255); bits &= (1 << n) - 1; } } return new Uint8Array(out); }
export async function oneTimeCode(secret, counter, digits = 6, hash = 'SHA-1') {
  const key = await crypto.subtle.importKey('raw', secret, { name: 'HMAC', hash }, false, ['sign']), msg = new DataView(new ArrayBuffer(8)); msg.setBigUint64(0, BigInt(counter));
  const mac = new DataView(await crypto.subtle.sign('HMAC', key, msg.buffer)), at = mac.getUint8(mac.byteLength - 1) & 15;
  return String((mac.getUint32(at) & 0x7fffffff) % 10 ** digits).padStart(digits, '0');
}
det((s, ctx) => {
  const m = s.match(/^otpauth:\/\/(totp|hotp)\/([^?\s]*)\?(\S+)$/i);
  if (!m) return null;
  const q = new URLSearchParams(m[3]), type = m[1].toLowerCase(), key = base32(q.get('secret') || ''), warnings = ['The secret in this link makes valid sign-in codes forever. Never share it.'];
  let label = m[2]; try { label = decodeURIComponent(label); } catch { /* as written */ }
  const cut = label.indexOf(':'), issuer = q.get('issuer') || (cut > 0 ? label.slice(0, cut) : ''), digits = +(q.get('digits') || 6), period = +(q.get('period') || 30), alg = (q.get('algorithm') || 'SHA1').toUpperCase().replace(/^SHA-?/, 'SHA-');
  const fields = [{ k: 'Account', v: label.slice(cut + 1).trim() || '(none)' }];
  if (issuer) fields.unshift({ k: 'Issuer', v: issuer });
  fields.push({ k: 'Code', v: `${digits} digits, ${type === 'totp' ? `new every ${period} seconds` : `counter ${q.get('counter') ?? '(missing)'}`}` }, { k: 'Hash', v: alg });
  if (!key?.length) warnings.unshift('The secret is missing or not valid base32, so no app can use this link.');
  else { fields.push({ k: 'Secret size', v: `${num(key.length * 8)} bits` }); if (key.length < 16) warnings.push('The secret is shorter than the 128 bits the standard asks for.'); }
  return { kind: 'otpauth', label: 'One-time code link', confidence: 0.98, summary: [issuer, type.toUpperCase()].filter(Boolean).join(' · '), fields, warnings, enrich: async (n) => {
    if (type !== 'totp' || !key?.length || !(digits >= 6 && digits <= 8) || !(period > 0) || !/^SHA-(1|256|512)$/.test(alg)) return;
    const left = period - Math.floor(ctx.now / 1000) % period;
    n.fields.push({ k: 'Code when opened', v: `${await oneTimeCode(key, Math.floor(ctx.now / 1000 / period), digits, alg)} (${plural(left, 'second')} left then)` });
  } };
});
