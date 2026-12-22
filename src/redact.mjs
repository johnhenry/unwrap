// Masks secrets anywhere in a text, including inside encoded layers, and wraps everything back up.
// It rewrites text directly instead of using the decoded tree, because the tree stops after a set number of values.
// When a layer holds a secret and cannot be rebuilt, the whole layer is masked.
import { b64ToBytes, bytesToB64, bytesToHex, tryText, sniff, inflate, deflate, toBytes, secretsAnywhere, SECRETS, der, plural } from './core.mjs';
import { readWithSchema } from './schema.mjs';
import { decodeMsgpack, decodeCbor, decodeProtobuf, customSecrets } from './formats.mjs';

const DEEP = 9, ANY_SECRET = secretsAnywhere();
// Prefixes so distinctive that the token counts even when other letters touch it.
const RUN_IN = /gh[porsu]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,}|sk-ant-[\w-]{20,}|glpat-[\w-]{20,}|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|xox[baprs]-[\w-]{10,}/g;
const PLACEHOLDER = /^REDACTED-[A-Z0-9-]+-\d+$/;
const snake = (k) => k.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|[_\d]+$/g, '');
const SENSITIVE = /(password|passwd|passphrase|passcode|secret|token|api_?key|sessid|sessionid|credentials?)$|(^|_)(pwd|jwt|pat|(secret|access|private|signing|encryption|master|account|shared|auth|license|subscription|service|admin|webhook|storage)_?key|authorization|cookie|session|session_id|sid|otp|totp|pin|cvv|cvc|csrf|xsrf|saml_?response|saml_?assertion|refresh|mnemonic|seed_phrase|secret_key_base)$|_pass$/;
const IN_URL = /^(key|code|sig|signature|x_amz_signature|x_amz_credential|x_goog_signature|x_goog_credential|auth|pass|hmac)$/;
const GROUP = /(^|_)(secrets|passwords|credentials|tokens|cookies|api_?keys)$/;
const seenNames = new Map(); // the same few names come up on every line
export function isSensitive(key) { let v = seenNames.get(key); if (v === undefined) { v = SENSITIVE.test(snake(key)); if (seenNames.size > 5000) seenNames.clear(); seenNames.set(key, v); } return v; }
// Values that follow a sensitive name without being a secret: words from messages, and references to a variable.
const NOT_SECRET = /^(|true|false|null|nil|none|undefined|yes|no|on|off|is|was|has|not|must|the|a|an|and|or|for|expired|invalid|missing|required|empty|unknown|revoked|valid|ok|failed|bearer|basic|\*+|•+|x{3,}|\[?redacted\]?|\[?filtered\]?|\$\{[\w.:-]+\}|\$[A-Z_][A-Z0-9_]*|\{\{.*\}\}|<[\w -]+>|%[A-Z_]+%|-+|n\/a)$/i;
// A type where a value could be, as in "password: string" or "token: Optional[str]".
const TYPE = String.raw`(?:&?(?:string|str|number|int|integer|float|bool|boolean|text|bytes|any|object|unknown|uuid|buffer|SecretStr)(?:\[\]|!)?|(?:Option|Optional|Promise|Maybe)[<[](?:string|str|number)[>\]])`;
const IS_TYPE = new RegExp(String.raw`${TYPE}(?:\s*\|\s*(?:${TYPE}|null|undefined|None))*`, 'iy');
/** Code that reads a secret from somewhere else, such as req.body.password. */
const isReference = (v) => /^(?:await\s+)?(?:req|request|process\.env|import\.meta\.env|os\.environ|this|self|config|args|options|opts|props|state|params|body|ctx|event|user|env|settings)(?:\.[A-Za-z_$][\w$]*)+[;,]?$/.test(v) && isSensitive(v.replace(/[;,]$/, '').split('.').at(-1));
/** Whether a word looks made up instead of ordinary, for places where the name beside it proves little. */
const looks = (v) => v.length >= 6 && !/^(?:sha|md|base|utf|rfc|aes|rsa|oauth|http|hs|rs|es)-?\d/i.test(v) && !/^\d{4}-\d\d-\d\d/.test(v) && !/:\/\/|^[\w.-]+=[^=]/.test(v) && ((/[A-Za-z]/.test(v) && /[\d!@#$%^&*+]/.test(v)) || /[a-z][A-Z].*[a-z][A-Z]/.test(v) || v.length >= 24);
// Column titles and field names, which are not values themselves.
const LABEL = /^(?:id|name|(?:user|first|last|full)?[ _]?name|user|login|account|e-?mail|type|value|description|role|status|created|updated|expires|expiry|notes?|comments?|url|host|port|field|key|required|optional|default|example|parameter|team|service|environment|env|string|number|boolean|integer|text)$/i;
/** A table cell or a line that can be a name: short, few words, no code. */
const isName = (c) => c.length <= 40 && /^[A-Za-z][\w .-]*$/.test(c) && c.split(/\s+/).length < 5 && !/^(?:add|cannot|change|check|copy|create|expired|forgot|generate|get|hide|invalid|missing|no|reset|revoke|rotate|set|setup|show|use|verify|wrong)\s/i.test(c) && !PLACEHOLDER.test(c) && isSensitive(c);
// Passwords and codes can be any word. Tokens and keys are never plain words, but "token" and "session" often title a column of them.
const ANY_WORD = /pass|pwd|secret|pin|otp|cv[vc]|mnemonic|seed|cred/i;
const NAME_IN = /pass|pwd|secret|token|key|cred|jwt|pat|sess|sid|cookie|otp|pin|cv[vc]|c?x?srf|refresh|mnemonic|seed|auth/i;
const RULE = /^[\s+|│:=─┼-]+$/; // the line under a table's titles
/** Cells of one line as [start, end], without the spaces, quotes and emphasis around them. */
function cells(line, base, d) {
  const out = [], put = (a, b) => {
    while (a < b && /\s/.test(line[a])) a++; while (b > a && /\s/.test(line[b - 1])) b--;
    for (const q of ['**', '`', '"', "'"]) if (b - a > 2 * q.length && line.startsWith(q, a) && line.endsWith(q, b)) { a += q.length; b -= q.length; }
    out.push([base + a, base + b]);
  };
  let a = 0, quoted = false;
  for (let i = 0; i < line.length; i++) { const c = line[i]; if (c === '"' && (d === ',' || d === ';') && (quoted || i === a)) quoted = !quoted; else if (c === d && !quoted) { put(a, i); a = i + 1; } }
  put(a, line.length); return out;
}

/** Parse JSON text into spans, so one value can be replaced without touching any other byte. */
function jsonAst(s) {
  JSON.parse(s);
  let i = 0;
  const ws = () => { while (' \t\r\n'.includes(s[i]) && i < s.length) i++; };
  const str = () => { const a = i++; while (s[i] !== '"') i += s[i] === '\\' ? 2 : 1; i++; return { t: 'str', a, b: i, v: JSON.parse(s.slice(a, i)) }; };
  const val = () => {
    ws(); const a = i;
    if (s[i] === '"') return str();
    if (s[i] === '{') {
      const kids = []; i++; ws();
      while (s[i] !== '}') { const k = str(); ws(); i++; const v = val(); kids.push({ k, v }); ws(); if (s[i] === ',') { i++; ws(); } }
      i++; return { t: 'obj', a, b: i, kids };
    }
    if (s[i] === '[') { const kids = []; i++; ws(); while (s[i] !== ']') { kids.push({ v: val() }); ws(); if (s[i] === ',') { i++; ws(); } } i++; return { t: 'arr', a, b: i, kids }; }
    while (i < s.length && !/[\s,\]}]/.test(s[i])) i++;
    return { t: 'lit', a, b: i, v: s.slice(a, i) };
  };
  return val();
}
/** End of the JSON object or array that opens at i, or -1. */
function jsonEnd(s, i, limit) {
  let depth = 0, str = false;
  for (let j = i; j < limit; j++) {
    const c = s[j];
    if (str) { if (c === '\\') j++; else if (c === '"') str = false; } else if (c === '"') str = true;
    else if (c === '{' || c === '[') depth++;
    else if ((c === '}' || c === ']') && !--depth) return j + 1;
  }
  return -1;
}
function tooDeep(s) { let d = 0, str = false; for (let i = 0; i < s.length; i++) { const c = s[i]; if (str) { if (c === '\\') i++; else if (c === '"') str = false; } else if (c === '"') str = true; else if (c === '{' || c === '[') { if (++d > 500) return true; } else if (c === '}' || c === ']') d--; } return false; }
const luhn = (d) => { let n = 0; [...d].reverse().forEach((c, i) => { let x = +c; if (i % 2 && (x *= 2) > 9) x -= 9; n += x; }); return n % 10 === 0; };
const mixed = (t) => /[a-z]/.test(t) && /[A-Z]/.test(t) && /\d/.test(t);

/** Starts unpacking raw deflate data and reports whether it can be readable text. Much cheaper than a real
 *  decompression stream, which matters because every long word in a log gets asked. */
const LEN = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258], LEN_X = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
function table(lengths) { // canonical Huffman codes: "length:code" -> symbol
  const count = new Array(16).fill(0), next = [0, 0], t = new Map(); for (const l of lengths) if (l) count[l]++;
  for (let i = 2; i < 16; i++) next[i] = (next[i - 1] + count[i - 1]) << 1;
  lengths.forEach((l, i) => { if (l) t.set((l << 16) | next[l]++, i); });
  return t;
}
const FIXED = [table(Array.from({ length: 288 }, (_, i) => (i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8))), table(new Array(30).fill(5))];
function mayInflate(b, want = 48) {
  let at = 0, out = 0, odd = 0; const bit = () => { if (at >= b.length * 8) return -1e9; const v = (b[at >> 3] >> (at & 7)) & 1; at++; return v; };
  const bits = (n) => { let v = 0; for (let i = 0; i < n; i++) v |= Math.max(0, bit()) << i; return at > b.length * 8 ? -1 : v; };
  const symbol = (t) => { let c = 0; for (let l = 1; l < 16; l++) { const x = bit(); if (x < 0) return -1; c = (c << 1) | x; const s = t.get((l << 16) | c); if (s !== undefined) return s; } return -1; };
  for (;;) {
    const last = bit(), type = bits(2); let lit, dist;
    if (last < 0 || type < 0 || type === 3) return false;
    if (type === 0) { at = (at + 7) & ~7; const n = bits(16), m = bits(16); if (n < 0 || m < 0 || (n ^ 0xffff) !== m) return false; return true; }
    if (type === 1) [lit, dist] = FIXED; else {
      const hl = bits(5) + 257, hd = bits(5) + 1, hc = bits(4) + 4, cl = new Array(19).fill(0), all = [];
      if (hl > 286 || hd > 30) return false;
      for (let i = 0; i < hc; i++) cl[[16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15][i]] = bits(3);
      const t = table(cl);
      while (all.length < hl + hd) { const s = symbol(t); if (s < 0 || (s === 16 && !all.length)) return false; if (s < 16) all.push(s); else { const v = s === 16 ? all.at(-1) : 0; let n = s === 16 ? 3 + bits(2) : s === 17 ? 3 + bits(3) : 11 + bits(7); while (n--) all.push(v); } }
      if (all.length !== hl + hd || !all[256]) return false;
      lit = table(all.slice(0, hl)); dist = table(all.slice(hl));
    }
    for (;;) {
      const s = symbol(lit); if (s < 0 || s > 285) return false;
      if (s === 256) break;
      if (s < 256) { out++; if ((s < 32 && s !== 9 && s !== 10 && s !== 13) || s === 127) odd++; } else {
        const n = LEN[s - 257] + bits(LEN_X[s - 257]), d = symbol(dist); if (d < 0 || d > 29) return false;
        const x = d < 4 ? 0 : (d >> 1) - 1, far = d < 4 ? d + 1 : ((2 + (d & 1)) << x) + 1 + bits(x); if (far > out) return false; out += n;
      }
      if (odd / out > 0.02 && odd) return false;
      if (out >= want) return true;
    }
    if (last) return out > 0;
  }
}
/** Rejects most binary data without the cost of a failed text decoding. */
function printable(b) { let odd = 0; const n = Math.min(b.length, 256); for (let i = 0; i < n; i++) { const c = b[i]; if ((c < 32 && c !== 9 && c !== 10 && c !== 13) || c === 127 || c > 0xf4) odd++; } return odd <= n * 0.02 || (n < b.length && odd <= n * 0.05); }
const UUID = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;
// First bytes that can open a map or list, or a protobuf field. Anything else is not worth a try.
const PACKED = [[decodeMsgpack, (c) => (c >= 0x80 && c < 0xa0) || (c >= 0xdc && c <= 0xdf)], [decodeCbor, (c) => c >= 0x80 && c <= 0xdb], [(x) => { const p = decodeProtobuf(x); if (!p.texts) throw 0; return p.value; }, (c) => c > 7 && [0, 1, 2, 5].includes(c & 7)]];

class Redactor {
  constructor(opts) { this.opts = opts; this.last = performance.now(); this.names = new Map(); this.counts = {}; this.known = new Map(); this.index = new Map(); this.starts = new Set(); this.reset(); }
  reset() { this.found = new Map(); this.dull = new Set(); this.unchecked = new Map(); this.pos = null; }
  hide(value, what, at, keep = true) {
    if (PLACEHOLDER.test(value)) return value;
    if (this.quiet) return 'REDACTED-VALUE-0';
    let name = this.names.get(value);
    if (!name) {
      const slug = what.replace(/\(.*\)/, '').toUpperCase().replace(/[^A-Z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 32).replace(/-$/, '') || 'VALUE';
      this.counts[slug] = (this.counts[slug] || 0) + 1;
      this.names.set(value, name = `REDACTED-${slug}-${this.counts[slug]}`);
    }
    if (keep && value.length >= 6 && !this.known.has(value)) {
      this.known.set(value, what); // indexed by first six characters, then by length, longest first
      this.starts.add(value.charCodeAt(0));
      const p = value.slice(0, 6), by = this.index.get(p) || new Map();
      if (!by.has(value.length)) { by.set(value.length, new Set()); this.index.set(p, new Map([...by].sort((a, b) => b[0] - a[0]))); }
      this.index.get(p).get(value.length).add(value);
    }
    let f = this.found.get(name);
    if (!f) this.found.set(name, f = { name, what, count: 0, where: at.join(' › '), paths: new Set(), positions: [] });
    f.count++; if (f.paths.size < 1e5) f.paths.add(at.join(' › ')); if (this.pos !== null) f.positions.push(this.pos);
    return name;
  }
  skip(value, why, at) {
    if (this.quiet) return;
    if (this.unchecked.has(value)) { this.unchecked.get(value).count++; return; }
    this.unchecked.set(value, { why, length: value.length, start: value.slice(0, 6), count: 1, where: at.join(' › '), position: this.pos });
  }

  // ----- values whose meaning is known from their name
  async named(v, key, at, inUrl) {
    const t = v.trim();
    if (NOT_SECRET.test(t) || PLACEHOLDER.test(t)) return v;
    const k = snake(key);
    if (/authorization$/.test(k)) return this.auth(v, at);
    if (/cookie$/.test(k)) return this.cookies(v, at, /set_cookie$/.test(k));
    if (/^eyJ[\w-]+\.[\w-]+\.[\w-]*$/.test(t)) return v.replace(t, await this.jwt(t, at));
    if (/^(Bearer|Basic|Token|Digest)\s+\S/i.test(t)) return this.auth(v, at);
    if (inUrl && k === 'code' && t.length < 6) return v;
    const type = SECRETS.find(([re]) => re.test(t))?.[1];
    return v.replace(t, () => this.hide(t, type || key, at));
  }
  async auth(v, at) {
    const m = v.match(/^(\s*)([A-Za-z][\w-]*)(\s+)([\s\S]+?)(\s*)$/);
    if (!m) return this.hide(v, 'authorization', at);
    let [, a, scheme, gap, cred, z] = m;
    if (PLACEHOLDER.test(cred)) return v;
    if (/^basic$/i.test(scheme)) {
      const t = tryText(b64ToBytes(cred) || new Uint8Array()), i = t ? t.indexOf(':') : -1;
      if (i >= 0) { if (PLACEHOLDER.test(t.slice(i + 1)) || i === t.length - 1) return v; cred = bytesToB64(toBytes(t.slice(0, i + 1) + this.hide(t.slice(i + 1), 'password', [...at, 'Basic credentials']))); return a + scheme + gap + cred + z; }
    }
    if (/^eyJ[\w-]+\.[\w-]+\.[\w-]*$/.test(cred)) cred = await this.jwt(cred, at);
    else cred = this.hide(cred, SECRETS.find(([re]) => re.test(cred))?.[1] || `${scheme} token`, at);
    return a + scheme + gap + cred + z;
  }
  async cookies(v, at, set) {
    const parts = v.split(/(;\s*)/);
    for (let i = 0; i < parts.length; i += 2) {
      if (set && i) break; // the rest of Set-Cookie is attributes
      const e = parts[i].indexOf('=');
      if (e < 0) { if (!set && parts[i].trim().length > 5 && parts.length === 1) parts[i] = this.hide(parts[i], 'cookie', at); continue; }
      const name = parts[i].slice(0, e).trim(), val = parts[i].slice(e + 1);
      if (!val || PLACEHOLDER.test(val)) continue;
      parts[i] = parts[i].slice(0, e + 1) + (/^eyJ[\w-]+\.[\w-]+\.[\w-]*$/.test(val) ? await this.jwt(val, [...at, name]) : this.hide(val, 'cookie', [...at, name]));
    }
    return parts.join('');
  }
  /** A token without its signature is useless to a thief but its claims can still be read, so only the signature goes. */
  async jwt(t, at, depth = 0) {
    const p = t.split('.');
    let head, body; try { head = tryText(b64ToBytes(p[0])); JSON.parse(head); body = tryText(b64ToBytes(p[1])); JSON.parse(body); if (head === null || body === null) throw 0; } catch { return this.hide(t, 'token', at); }
    if (p.length !== 3 || depth > DEEP) return this.hide(t, 'encrypted token', at);
    const clean = await this.clean(body, [...at, 'JWT'], depth + 1);
    const b = clean === body ? p[1] : bytesToB64(toBytes(clean)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    return `${p[0]}.${b}.${p[2] && this.hide(p[2], 'signature', [...at, 'JWT'], false)}`;
  }

  // ----- containers
  async query(q, at, depth) {
    const out = [];
    for (const seg of q.split('&')) {
      const e = seg.indexOf('=');
      if (e < 0) { out.push(await this.sweep(seg, at, depth + 1)); continue; }
      const plus = (x) => { try { return decodeURIComponent(x.replace(/\+/g, ' ')); } catch { return x; } };
      const raw = seg.slice(e + 1), k = plus(seg.slice(0, e)), n = snake(k), here = [...at, `?${k}`];
      let v = raw; try { v = decodeURIComponent(raw); } catch { /* keep */ }
      const c = isSensitive(k) || IN_URL.test(n) ? await this.named(v, k, here, true) : await this.clean(v, here, depth + 1);
      out.push(seg.slice(0, e + 1) + (c === v ? raw : encodeURIComponent(c)));
    }
    return out.join('&');
  }
  async url(u, at, depth) {
    const here = [...at, 'URL'];
    if (/^https:\/\/(hooks\.slack\.com\/(services|workflows|triggers)|(\w+\.)?discord(app)?\.com\/api\/webhooks)\//.test(u)) { const i = u.indexOf('/', u.indexOf('/', 8) + 1) + 1; return PLACEHOLDER.test(u.slice(i)) ? u : u.slice(0, i) + this.hide(u.slice(i), 'webhook', here); }
    const m = u.match(/^([a-z][a-z0-9+.-]*:\/\/)(?:([^/?#]*)@)?([^?#]*)(\?[^#]*)?(#.*)?$/i);
    if (!m) return this.sweep(u, at, depth + 1, ['url']);
    let [, scheme, user, path, q, hash] = m;
    if (user !== undefined) {
      const i = user.indexOf(':'), pw = i < 0 ? user : user.slice(i + 1);
      let plain = pw; try { plain = decodeURIComponent(pw); } catch { /* keep */ }
      if (i >= 0 ? pw && !NOT_SECRET.test(plain) : pw.length >= 16) user = user.slice(0, i + 1) + this.hide(plain, i < 0 ? 'token' : 'password', here);
    }
    path = await this.sweep(path, here, depth + 1, ['url']);
    if (q) q = '?' + await this.query(q.slice(1), here, depth);
    if (hash) hash = '#' + (/^#[^=&]+=/.test(hash) ? await this.query(hash.slice(1), here, depth) : await this.clean(hash.slice(1), here, depth + 1));
    return scheme + (user === undefined ? '' : user + '@') + path + (q || '') + (hash || '');
  }
  async json(s, at, depth, base = null) {
    // Reading a tree recurses, so one nested absurdly deep is read as plain text instead.
    if (tooDeep(s)) return this.sweep(s, at, depth + 1, ['json']);
    const edits = [], root = jsonAst(s);
    const put = (n, v) => { if (v !== n.v) edits.push([n.a, n.b, JSON.stringify(v)]); };
    const mark = (n) => { if (base !== null) this.pos = base + n.a; };
    const walk = async (n, path, key, force) => {
      const here = [...at, path];
      if (n.t === 'str') { mark(n); put(n, force ? NOT_SECRET.test(n.v) ? n.v : await this.named(n.v, key || 'secret', here) : key && (isSensitive(key) || snake(key) === 'auth' && looks(n.v)) ? await this.named(n.v, key, here) : await this.clean(n.v, here, depth + 1)); return; }
      if (n.t === 'lit') { if (key && (force || isSensitive(key)) && /^-?\d{4,}/.test(n.v)) { mark(n); edits.push([n.a, n.b, JSON.stringify(this.hide(n.v, key, here))]); } return; }
      if (n.t === 'arr') { for (const [i, x] of n.kids.entries()) await walk(x.v, `${path}[${i}]`, key, force); return; }
      const get = (k) => n.kids.find((x) => x.k.v === k)?.v;
      const label = [get('name'), get('key')].find((x) => x?.t === 'str')?.v, jwk = get('kty')?.t === 'str';
      for (const { k, v } of n.kids) {
        const name = k.v, p = /^[A-Za-z_$][\w$]*$/.test(name) ? `${path}.${name}` : `${path}[${JSON.stringify(name)}]`;
        mark(k); put(k, await this.sweep(name, [...at, path], depth + 1));
        if (jwk && /^(d|p|q|dp|dq|qi|k)$/.test(name) && v.t === 'str') { mark(v); put(v, this.hide(v.v, 'private key', [...at, p])); continue; }
        // { "name": "Cookie", "value": "…" }, as HAR files and many settings files write it
        if (key && v.t === 'str' && /^(value|val|v|s|text|#text|\$t|_|content|data|raw|plain|plaintext|string|current|default)$/i.test(name) && (isSensitive(key) || /^auth$/i.test(snake(key)))) { await walk(v, p, key, force); continue; } // "password": { "value": "…" }
        if (label !== undefined && /^value$/i.test(name) && v.t === 'str') { await walk(v, p, force ? 'cookie value' : label, force && !/^(name|key)$/.test(name)); continue; }
        if (force && /^(name|key|domain|path|expires|sameSite|type|id)$/.test(name)) { await walk(v, p, null, false); continue; }
        await walk(v, p, name, force || ((v.t === 'obj' || v.t === 'arr') && GROUP.test(snake(name))));
      }
    };
    await walk(root, '$', null, false);
    return edits.reverse().reduce((t, [a, b, v]) => t.slice(0, a) + v + t.slice(b), s);
  }
  /** Returns the bytes unchanged, new bytes, or null when they hold a secret and cannot be rebuilt. */
  async bytes(b, at, depth) {
    const magic = sniff(b);
    if (depth > DEEP) return magic || tryText(b) !== null ? null : b;
    const unzip = async (format, name) => {
      const out = await inflate(b, format), c = await this.bytes(out, [...at, name], depth + 1);
      return c === out ? b : c && deflate(c, format);
    };
    if (magic === 'gzip' || magic === 'zlib') { try { return await unzip(magic === 'gzip' ? 'gzip' : 'deflate', magic); } catch { this.skip(bytesToB64(b), `${magic} data that could not be opened`, at); return b; } }
    if (magic === 'ASN.1 DER') { try { const k = der(b, 0).kids; if (k[0].tag === 2 && (k.length > 7 || k.some((x) => x.tag === 4))) return null; } catch { /* not a key */ } return b; }
    const read = magic ? null : readWithSchema(b);
    if (read) { const j = JSON.stringify(read.value); return await this.probe().json(j, at, depth + 1) === j ? b : null; }
    const text = magic || !printable(b) ? null : tryText(b);
    if (text !== null) { const c = await this.clean(text, at, depth + 1); return c === text ? b : toBytes(c); }
    if (!magic && b.length >= 4) {
      let raw = null; if (mayInflate(b)) try { raw = await inflate(b, 'deflate-raw'); } catch { /* no */ }
      if (raw && tryText(raw) !== null) { const c = await this.bytes(raw, [...at, 'deflate'], depth + 1); return c === raw ? b : c && deflate(c, 'deflate-raw'); }
      for (const [read, opens] of PACKED) {
        if (!opens(b[0])) continue;
        let v; try { v = read(b); } catch { continue; }
        if (!v || typeof v !== 'object') continue;
        const j = JSON.stringify(v), probe = this.probe();
        if (await probe.json(j, at, depth + 1) !== j) return null;
        return b;
      }
    }
    // Readable runs inside any other file
    const runs = (b.length > 4e6 ? '' : new TextDecoder('latin1').decode(b).replace(/[^\x20-\x7e]+/g, '\n')).split('\n').filter((x) => x.length > 7).join('\n');
    if (runs && await this.probe().sweep(runs, at, DEEP) !== runs) return null;
    if (magic && !/image/.test(magic)) this.skip(bytesToB64(b), `${magic}: its contents were not checked`, at);
    return b;
  }
  /** A helper that only answers "is there a secret in here?" and reports nothing. */
  probe() { const r = new Redactor(this.opts); r.known = this.known; r.index = this.index; r.starts = this.starts; r.quiet = true; return r; }

  async blob(t, at, depth) {
    if (this.dull.has(t) || UUID.test(t)) return t;
    if (this.unchecked.has(t)) { this.unchecked.get(t).count++; return t; }
    const hex = /^(0x)?[0-9a-f]+$/i.test(t), digits = t.replace(/^0x/i, '');
    if (hex && digits.length % 2) return this.sweep(t, at, depth + 1, ['blob']);
    const b = hex ? Uint8Array.from(digits.match(/../g), (x) => parseInt(x, 16)) : b64ToBytes(t);
    if (!b) return this.sweep(t, at, depth + 1, ['blob']);
    const here = [...at, hex ? 'hex' : 'base64'], c = await this.bytes(b, here, depth + 1);
    if (c === null) return this.hide(t, 'encoded data', here);
    if (c !== b) {
      if (hex) { const h = bytesToHex(c); return (/^0x/i.test(t) ? t.slice(0, 2) : '') + (/[A-F]/.test(digits) ? h.toUpperCase() : h); }
      let o = bytesToB64(c); if (/[-_]/.test(t) || (!/[+/=]/.test(t))) o = o.replace(/\+/g, '-').replace(/\//g, '_');
      return t.endsWith('=') || (t.length % 4 === 0 && /[+/]/.test(t)) ? o : o.replace(/=+$/, '');
    }
    const plain = await this.sweep(t, at, depth + 1, ['blob']);
    if (plain !== t) return plain;
    if (!sniff(b) && tryText(b) === null && (hex ? digits.length >= 32 : t.length >= 20 && mixed(t) && (t.match(/[/]/g) || []).length < 4)) {
      if (this.opts.strict) return this.hide(t, 'unknown value', at);
      this.skip(t, 'a long random-looking value', at);
    } else if (this.dull.size < 1e5) this.dull.add(t);
    return t;
  }

  // ----- any text
  /** Every place in s that needs a look: [start, end, async () => replacement]. */
  spots(s, at, depth, without) {
    const out = [], on = (n) => !without.includes(n);
    const add = (a, b, go, rank = 5) => { if (b > a) out.push({ a, b, go, rank }); };
    const each = (re, fn) => { for (const m of s.matchAll(re)) fn(m, m.index, m.index + m[0].length); };
    /** Where an unquoted header value ends: at the quote that opened it (curl -H '…'), else at the line end. */
    let lineEnd = -1;
    const headerEnd = (from, keyAt) => {
      if (from > lineEnd) { const br = /[\r\n]/g; br.lastIndex = from; lineEnd = br.exec(s)?.index ?? s.length; } // matches come in order
      const q = s[keyAt - 1]; let e = lineEnd;
      if (q === '"' || q === "'") { const z = s.indexOf(q, from); if (z >= 0 && z < e) e = z; if (s[e - 1] === '\\') e--; }
      return e;
    };
    // Most strings are short and plain. Asking for a telltale character first saves nearly all of the work.
    const has = (c) => s.includes(c), colon = has(':'), equals = has('='), dash = /(^|\s)-/.test(s);
    if (has('REDACTED-')) each(/REDACTED-[A-Z0-9-]+-\d+/g, (m, a, b) => add(a, b, () => m[0], 0));
    for (const [a, v] of this.seen(s)) add(a, a + v.length, () => this.hide(v, this.known.get(v), at), 1);
    if (on('json') && (has('{') || has('['))) {
      let fails = 0, spent = 0; // characters read for nothing; past a budget, only look a little way ahead
      for (let i = s.search(/[{[]/); i >= 0 && i < s.length; i++) {
        const c = s[i]; if (c !== '{' && c !== '[') { const n = s.slice(i, i + 65536).search(/[{[]/); if (n < 0) { i += 65535; continue; } i += n; }
        if (!/^[{[]\s*(["{[]|-?\d)/.test(s.slice(i, i + 200))) continue;
        const line = fails < 50 ? -1 : s.indexOf('\n', i), limit = Math.min(s.length, i + (spent > 4 * s.length + 1e6 ? 200 : 5e6), line < 0 ? Infinity : line), end = jsonEnd(s, i, limit);
        if (end < 0) { fails++; spent += limit - i; continue; }
        const a = i, part = s.slice(i, end);
        try { JSON.parse(part); } catch { fails++; spent += end - i; continue; }
        add(a, end, () => this.json(part, at, depth, depth ? null : a)); i = end - 1;
      }
    }
    if (has('-----BEGIN ')) each(/-----BEGIN ([A-Z0-9 ]{0,40}PRIVATE KEY[A-Z ]{0,20})-----[\s\S]*?(?:-----END \1-----|$)/g, (m, a, b) => add(a, b, () => this.hide(m[0], 'private key', at), 1));
    if (colon) each(/(?<![\w-])((?:proxy-)?authorization|(?:set-)?cookie)(\s*:\s*)(?=[^\s"'\\])/gi, (m, a, b) => { const e = headerEnd(b, a), v = s.slice(b, e); if (v) add(a, e, async () => m[0] + (/cookie/i.test(m[1]) ? await this.cookies(v, [...at, m[1]], /^set/i.test(m[1])) : await this.auth(v, [...at, m[1]])), 2); });
    if (dash) each(/(?<=\s)(-b|--cookie)(\s+|=)(["'])([^"'\n]*=[^"'\n]*)\3/g, (m, a, b) => add(a, b, async () => m[1] + m[2] + m[3] + await this.cookies(m[4], [...at, 'Cookie']) + m[3], 2));
    if (dash) each(/(?<=\s)(-u(?![a-z]+:\/\/)|-U|--user(?=[\s=])|--proxy-user)(\s*|=)(["']?)([^\s"':]+):([^\s"']+)\3/g, (m, a, b) => {
      const cmd = s.slice(Math.max(0, a - 200), a).split(/[\n;|&]/).at(-1); // for git and docker, -u means something else
      if (m[1] === '-u' && /(?:^|\s)(?:git|docker|podman)\s/.test(cmd) && !/curl|wget|http/i.test(cmd)) return;
      add(a, b, () => m[1] + m[2] + m[3] + m[4] + ':' + (NOT_SECRET.test(m[5]) || /^\/\//.test(m[5]) || /^\d+:\d+$/.test(`${m[4]}:${m[5]}`) ? m[5] : this.hide(m[5], 'password', [...at, m[1]])) + m[3], 2);
    });
    // Commands that take a password in a one-letter option
    if (dash) for (const re of [/(?<![\w-])(?:mysql\w*|mariadb[\w-]*|sshpass)(?:\.exe)?(?=\s)[^\n;|&]{0,300}?\s-p(["']?)([^\s"']+)\1/g, /(?<![\w-])(?:sshpass|mongo\w*|(?:docker|podman|az|helm registry)\s+login)(?=\s)[^\n;|&]{0,300}?\s-p\s+(["']?)([^\s"'-][^\s"']*)\1/g, /(?<![\w-])redis-cli(?=\s)[^\n;|&]{0,300}?\s-a\s*(["']?)([^\s"']+)\1/g])
      each(re, (m, a, b) => { const e = b - m[1].length; if (!NOT_SECRET.test(m[2]) && !PLACEHOLDER.test(m[2])) add(e - m[2].length, e, () => this.named(m[2], 'password', [...at, 'command']), 2); });
    if (dash) each(/(?<![\w-])--?([A-Za-z][\w-]*)(\s+)(["']?)([^\s"'-][^\s"']*)\3/g, (m, a, b) => { if (isSensitive(m[1]) && !NOT_SECRET.test(m[4]) && !m[1].includes('REDACTED-')) add(a, b, async () => m[0].slice(0, m[0].length - m[4].length - m[3].length) + await this.named(m[4], m[1], [...at, `--${m[1]}`]) + m[3], 2); });
    // Other places a name and its value sit apart: CDATA, key="…" value="…", form-data parts, netrc and Dockerfiles.
    const apart = (name, value, a, where) => { if (value && isSensitive(name) && !NOT_SECRET.test(value.trim()) && !PLACEHOLDER.test(value)) add(a, a + value.length, () => this.named(value, name, [...at, where]), 2); };
    if (has('<![CDATA[')) each(/<((?:\w+:)?[A-Za-z][\w.-]{0,80})(?:\s[^<>]{0,200})?>\s*<!\[CDATA\[([\s\S]{0,4000}?)\]\]>/g, (m, a, b) => apart(m[1], m[2], b - 3 - m[2].length, `<${m[1]}>`));
    if (has('value')) {
      each(/\b(?:name|key)\s*=\s*(\\?["'])([\w.:[\]-]{1,80})\1[^<>\n]{0,200}?\bvalue\s*=\s*(\\?["'])([^"'<>\n\\]+)(?=\3)/g, (m, a, b) => apart(m[2], m[4], b - m[4].length, m[2]));
      each(/\bvalue\s*=\s*(\\?["'])([^"'<>\n\\]+)\1[^<>\n]{0,200}?\b(?:name|key)\s*=\s*(\\?["'])([\w.:[\]-]{1,80})\3/g, (m, a) => apart(m[4], m[2], a + m[0].indexOf(m[1]) + m[1].length, m[4]));
    }
    if (has('form-data')) each(/form-data;[^\r\n]{0,100}?\bname="([^"\r\n]{1,80})"[^\r\n]{0,200}\r?\n(?:[\w-]{1,40}:[^\r\n]{0,200}\r?\n){0,4}\r?\n([^\r\n]+)/g, (m, a, b) => apart(m[1], m[2], b - m[2].length, m[1]));
    if (has('password')) each(/(?<![\w-])(?:machine\s+\S+|default)(?:\s+(?:login|account)\s+\S+)*\s+password\s+(\S+)/g, (m, a, b) => apart('password', m[1], b - m[1].length, 'netrc'));
    if (has('ENV') || has('ARG')) each(/^([ \t]*(?:ENV|ARG)[ \t]+([A-Za-z_]\w*)[ \t]+["']?)([^\s"'=]+)(?=["']?[ \t]*$)/gm, (m, a) => apart(m[2], m[3], a + m[1].length, m[2]));
    this.tables(s, apart);
    // A name on a line of its own with the value on the next, as copied from a form or a settings page
    if (has('\n')) each(/^[ \t]*([A-Za-z][\w .-]{1,40}?)[ \t]*(:?)[ \t]*(?=(\r?\n(?:[ \t]*\r?\n)?[ \t]*)(\S{4,4000})[ \t]*\r?$)/gm, (m, a, b) => {
      const v = m[4]; if (!isName(m[1]) || LABEL.test(v) || isName(v) || /:$|^[\w.-]+=[^=]|^[{[<(#]/.test(v)) return;
      if (m[2] || looks(v)) apart(m[1], v, b + m[3].length, m[1]);
    });
    // "passwd x", "the password is x", and router settings such as "secret 5 x"
    if (/pass|pwd|secret|token|api.?key/i.test(s)) each(/(?<![\w.$/-])(password|passwd|passphrase|passcode|pwd|secret|token|api[ _-]?key)(?:[ \t]+(?:is|was))?[ \t]+(?:\d[ \t]+)?(["'`]?)([^\s"'`,;<>()|]{6,200})/gi, (m, a, b) => {
      const v = m[3].replace(/[.:?*_]+$/, ''); if (looks(v) && !/^[/~]|^--?[a-z]|^v[1-4]\.(?:local|public)\.|^eyJ/.test(v)) apart(m[1], v, b - m[3].length, m[1]);
    });
    if (has('</')) each(/<((?:\w+:)?[A-Za-z][\w.-]*)(?:\s[^<>]*)?>([^<]+)(?=<\/)/g, (m, a, b) => { if (isSensitive(m[1]) && !NOT_SECRET.test(m[2].trim())) add(a, b, async () => m[0].slice(0, m[0].length - m[2].length) + await this.named(m[2], m[1], [...at, `<${m[1]}>`]), 2); });
    if (colon || equals) each(/(?<![\w.]|[\w.]-)([A-Za-z_][\w.-]{0,80})(\\*["'`]|&quot;)?([^\S\n]*(?:=>|:=|:(?!\/\/)|=)[^\S\n]*)(\\*["'`]|&quot;)?/g, (m, a, from) => {
      if (snake(m[1]) === 'auth' ? !looks(s.slice(from, from + 200).match(/^[^\s"'`,;]*/)[0]) : !isSensitive(m[1]) || /authorization$|cookie$/i.test(m[1]) && !m[4]) return;
      let q = m[4], e;
      if (!q && m[3].includes(':')) { // "password: string" names a type; a default may follow it
        IS_TYPE.lastIndex = from;
        if (IS_TYPE.test(s)) {
          const rest = s.slice(IS_TYPE.lastIndex, IS_TYPE.lastIndex + 200), eq = rest.match(/^\s*=\s*(["'`])?/);
          if (eq) { from = IS_TYPE.lastIndex + eq[0].length; q = eq[1]; } else if (/^[ \t]*(?:[;,)}\]]|\/\/|#|\r?\n|$)/.test(rest)) return;
        }
      }
      if (!q && s[from] === '=' && /={1,2}\s/y.test(s.slice(from, from + 3))) return; // "token === null" compares, it does not assign
      // YAML block: "password: |" and the more deeply indented lines under it
      if (!q && colon && /[:=]/.test(m[3]) && (s[from] === '|' || s[from] === '>')) {
        const head = /[|>][+-]?\d?[ \t]*\r?\n/y; head.lastIndex = from;
        if (head.test(s)) {
          const line = s.slice(s.lastIndexOf('\n', a) + 1, a), own = line.length - line.trimStart().length, next = /([ \t]*)([^\r\n]*)(\r?\n|$)/y;
          let first = -1, last = -1;
          for (next.lastIndex = head.lastIndex; next.lastIndex < s.length;) {
            const at0 = next.lastIndex, l = next.exec(s);
            if (!l[2]) continue;
            if (l[1].length <= own) break;
            if (first < 0) first = at0 + l[1].length;
            last = at0 + l[1].length + l[2].length;
          }
          if (first >= 0) add(first, last, () => this.hide(s.slice(first, last), m[1], [...at, m[1]]), 2);
          return;
        }
      }
      if (q) {
        for (e = s.indexOf(q, from); e > 0 && q.length === 1 && s[e - 1] === '\\' && s[e - 2] !== '\\'; ) e = s.indexOf(q, e + 1);
        if (e < 0) { e = s.indexOf('\n', from); if (e < 0) e = s.length; }
      } else {
        if (/[{[]/.test(s[from] || '')) return;
        const rest = s.slice(from, from + 8000).match(/^[^\r\n]*/)[0], near = s.slice(Math.max(0, a - 80), a), br = near.lastIndexOf('\n'), start = br < 0 && a > 80 ? '-' : near.slice(br + 1); // never look back along a whole long line
        // At the start of a line (.env, YAML) the value may hold spaces and punctuation; elsewhere it ends at the first one.
        const whole = /^\s*(?:export\s+|set\s+|- )?$/i.test(start) && !m[2] && !/[\s&;,][\w.-]+=/.test(rest);
        e = from + (whole ? rest.trimEnd().length : rest.match(/^(?:Bearer|Basic|Token)\s+[^\s,;&"'<>]+|^[^\s,;&"'`<>)\]}\\]*/i)[0].length);
      }
      const v = s.slice(from, e); if (!v || NOT_SECRET.test(v.trim()) || !q && isReference(v.trim())) return;
      add(a, e, async () => s.slice(a, from) + await this.named(v, m[1], [...at, m[1]]), 3);
    });
    if (on('url') && has('://')) each(/(?<![\w+.-])[a-z][a-z0-9+.-]{1,30}:\/\/[^\s"'<>`\\]+/gi, (m, a) => { let u = m[0].replace(/[.,;:!]+$/, ''); if (/[)\]}]$/.test(u) && !/[([{]/.test(u)) u = u.replace(/[)\]}]+$/, ''); add(a, a + u.length, () => this.url(u, at, depth), 4); });
    if (on('query') && equals && has('&')) each(/(?<![^\s"'(?])[\w.[\]%-]+=[^\s&"'<>]*(?:&[\w.[\]%-]+=[^\s&"'<>]*)+/g, (m, a, b) => add(a, b, () => this.query(m[0], at, depth), 4));
    if (has('eyJ')) each(/(?<![\w-])eyJ[\w-]{6,}(?:\.[\w-]*){2}(?:(?:\.[\w-]*){2})?/g, (m, a, b) => add(a, b, () => this.jwt(m[0], at, depth), 4));
    each(/(?<![\w-])v[1-4]\.(?:local|public)\.[\w-]{20,}(?:\.[\w-]+)?/g, (m, a, b) => add(a, b, () => this.hide(m[0], 'PASETO token', at), 4));
    if (/gh[porsu]_|github_pat_|sk-ant-|glpat-|[sr]k_(?:live|test)_|xox[baprs]-/.test(s)) each(RUN_IN, (m, a, b) => add(a, b, () => this.hide(m[0], SECRETS.find(([re]) => re.test(m[0]))?.[1] || 'secret', at), 4));
    if (s.length >= 15) each(ANY_SECRET, (m, a, b) => { const what = SECRETS.find(([re]) => re.test(m[0]))?.[1]; if (!/publishable/.test(what)) add(a, b, () => this.hide(m[0], what || 'secret', at), 4); });
    if (/bearer|basic/i.test(s)) each(/(?<![\w-])(Bearer|Basic)\s+([\w.~+/-]{8,}=*)/gi, (m, a, b) => { const c = m[2], basic = /^basic$/i.test(m[1]); if (basic ? (tryText(b64ToBytes(c) || new Uint8Array()) || '').includes(':') : /\d/.test(c) || c.length >= 24) add(a, b, () => this.auth(m[0], at), 4); });
    for (const d of customSecrets()) each(/[^\s"'<>,;=()[\]{}]+/g, (m, a, b) => { if (d.re.test(m[0])) add(a, b, () => this.hide(m[0], d.name, at), 4); });
    if (this.opts.personal) {
      each(/(?<![\w.+-])[\w.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/g, (m, a, b) => add(a, b, () => this.hide(m[0], 'email', at), 4));
      each(/(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\w)/g, (m, a, b) => { if (m[0].split('.').every((x) => +x < 256) && !/^(127\.|0\.0\.0\.0)/.test(m[0])) add(a, b, () => this.hide(m[0], 'ip address', at), 4); });
      each(/(?<![\w.-])\d(?:[ -]?\d){12,18}(?![\w-])/g, (m, a, b) => { const d = m[0].replace(/\D/g, ''); if (/^[3-6]/.test(d) && luhn(d)) add(a, b, () => this.hide(m[0], 'card number', at), 4); });
    }
    if (on('percent') && has('%')) each(/[\w.~!*()+%/-]{6,}/g, (m, a, b) => { if (/%[0-9a-f]{2}/i.test(m[0])) add(a, b, async () => {
      let d; try { d = decodeURIComponent(m[0]); } catch { d = null; }
      const c = d === null ? null : await this.clean(d, at, depth + 1);
      return c !== null && c !== d ? encodeURIComponent(c) : this.sweep(m[0], at, depth + 1, ['percent']);
    }, 6); });
    if (on('blob')) each(/(?<![\w+/-])(?:0x)?[A-Za-z0-9+/_-]{12,}={0,2}(?![\w+/-])/g, (m, a, b) => add(a, b, () => this.blob(m[0], at, depth), 7));
    out.sort((x, y) => x.a - y.a || y.b - x.b || x.rank - y.rank);
    // A long word that runs into a value known by its name, as in -pSECRET, must not hide that value.
    const named = out.filter((x) => x.rank === 2); let i = 0;
    return named.length ? out.filter((x) => { if (x.rank !== 7) return true; while (i < named.length && named[i].b <= x.a) i++; return !(i < named.length && named[i].a > x.a && named[i].a < x.b); }) : out;
  }
  /** Tables: a name with its value in the next cell, or a column title with values below it. */
  tables(s, apart) {
    for (const d of ['\t', '|', '│', ',', ';']) {
      if (!s.includes(d)) continue;
      const comma = d === ',' || d === ';', text = ([a, b]) => s.slice(a, b);
      let columns = null, last = -2; // titles of the table being read, and its latest row
      const lines = []; for (const m of s.matchAll(/[^\r\n]+|\r?\n(?=\r?\n)/g)) lines.push([m.index, m[0]]);
      for (let n = 0; n < lines.length; n++) {
        const [at, line] = lines[n];
        if (RULE.test(line) && line.trim() && !(d === '\t' && line.includes('\t'))) { if (last === n - 1) last = n; continue; }
        if (!line.includes(d)) { columns = null; continue; }
        const top = last !== n - 1; last = n; // titles are only ever on top
        const names = NAME_IN.test(line); if (!names && !columns) continue;
        const row = cells(line, at, d);
        if (columns && row.length <= columns[0]) columns = null;
        if (columns) for (const c of columns) if (row[c] && (ANY_WORD.test(text(columns.head[c])) || looks(text(row[c])))) apart(text(columns.head[c]), text(row[c]), row[c][0], text(columns.head[c]));
        if (!names) continue;
        const own = row.map((c) => isName(text(c)));
        if (!own.includes(true)) continue;
        // Titles: every cell reads like one, and the next row has as many cells but no name in the same place.
        let k = n + 1; while (k < lines.length && RULE.test(lines[k][1]) && lines[k][1].trim()) k++;
        const next = lines[k]?.[1].includes(d) ? cells(lines[k][1], lines[k][0], d) : null, first = own.indexOf(true), filled = row.filter((c) => c[1] > c[0]);
        const titles = top && next && next.length === row.length && !(next[first] && isName(text(next[first]))) && filled.length > 1
          && filled.every((c) => { const t = text(c); return /^[A-Za-z_#][\w .()/#-]{0,40}$/.test(t) && !looks(t.replace(/[ ()/#]/g, '')) || isName(t); })
          && (k > n + 1 || filled.length > 2 || filled[0] !== row[first] || LABEL.test(text(filled[1])) || isName(text(filled[1])))
          && (!comma || !/[,;]\s|\s[,;]|[,;]$/.test(line));
        if (titles) { if (!columns) { columns = own.flatMap((x, i) => (x ? [i] : [])); columns.head = row; } continue; }
        if (comma && (row.length !== 2 || /\s/.test(line.trim()))) continue;
        own.forEach((x, i) => {
          if (!x) return;
          const name = text(row[i]); if (d === '|' && filled.length === row.length && /^[a-z]\w* /.test(name)) return; // cat password | base64
          for (let j = i + 1; j < row.length && !own[j]; j++) {
            const v = text(row[j]); if (!v) continue;
            const near = filled[filled.indexOf(row[i]) + 1] === row[j], prose = /\s/.test(v) && (/\s/.test(name) || /(?:^|\s)(?:the|a|an|your|to|for|of|is|used|with|in|on|by)(?:\s|$)/i.test(v));
            if (near && !comma && ANY_WORD.test(name) ? !prose && !LABEL.test(v) && (/pass|pwd/i.test(name) || !/\s/.test(v)) : looks(v) && !/\s/.test(v)) apart(name, v, row[j][0], name);
          }
        });
      }
    }
  }
  /** Where known secrets appear in s. Looks each position up by its first six characters, so thousands of secrets cost no more than one. */
  seen(s) {
    const out = [];
    if (this.index.size) for (let i = 0; i + 6 <= s.length; i++) {
      if (!this.starts.has(s.charCodeAt(i))) continue;
      const by = this.index.get(s.slice(i, i + 6)); if (!by) continue;
      for (const [n, set] of by) { const v = s.slice(i, i + n); if (set.has(v)) { out.push([i, v]); i += n - 1; break; } }
    }
    return out;
  }
  async sweep(s, at, depth, without = []) {
    if (s.length < 4 || depth > DEEP * 3) return s;
    if (s.length < 12 && !this.opts.personal && !customSecrets().length && !/[=:<%{[\t|\n]/.test(s) && !this.seen(s).length) return s; // too short to hold anything
    let out = '', end = 0;
    for (const { a, b, go } of this.spots(s, at, depth, without)) {
      if (b <= end) continue;
      if (a < end) { out += await this.sweep(s.slice(end, b), at, depth + 1, without); end = b; continue; }
      if (depth === 0) { this.pos = a; if (this.opts.tick && performance.now() - this.last > 50) { await this.opts.tick(a / s.length); this.last = performance.now(); } }
      out += s.slice(end, a) + await go(); end = b;
    }
    return out + s.slice(end);
  }
  async clean(s, at, depth) {
    if (depth > DEEP * 2) return this.hide(s, 'deeply nested data', at); // too many layers to look through, so none of it is kept
    const t = s.trim();
    if (/^[{["]/.test(t)) { try { JSON.parse(t); const i = s.indexOf(t); return s.slice(0, i) + await this.json(t, at, depth, depth ? null : i) + s.slice(i + t.length); } catch { /* not JSON */ } }
    // Base64 broken over several lines
    const flat = t.replace(/\s+/g, '');
    if (/\n/.test(t) && flat.length >= 32 && /^[A-Za-z0-9+/_-]+={0,2}$/.test(flat) && !/[^\S\r\n]/.test(t)) {
      const b = b64ToBytes(flat), was = this.pos;
      if (b && (sniff(b) || tryText(b) !== null)) { if (!depth) this.pos = 0; const c = await this.blob(flat, at, depth); this.pos = was; if (c !== flat) return PLACEHOLDER.test(c) ? s.replace(t, c) : s.replace(t, c.match(new RegExp(`.{1,${t.search(/\s/)}}`, 'g')).join('\n')); }
    }
    return this.sweep(s, at, depth);
  }
}

/** Mask secrets in a string or in bytes.
 *  opts: { personal: also mask email, IPv4 and card numbers; strict: also mask long values that cannot be identified }.
 *  Returns { value, found: [{ name, what, count, where, paths, positions }], unchecked, notes }. */
export async function redact(input, opts = {}) {
  const r = new Redactor(opts); let value, before = -1;
  // A secret found late may have appeared earlier without its name beside it, so go again until nothing new turns up.
  for (let i = 0; i < 5 && r.known.size !== before; i++) {
    before = r.known.size; r.reset();
    value = typeof input === 'string' ? await r.clean(input, [], 0) : await r.bytes(input, [], 0);
  }
  if (value === null) throw new Error('This file holds a secret and cannot be rebuilt without it. Do not share it.');
  if (typeof value === 'string') for (const [a, v] of r.seen(value).reverse()) value = value.slice(0, a) + r.names.get(v) + value.slice(a + v.length);
  // The names of keys, cookies and parameters can be secrets themselves, so the report is masked like the text.
  const mask = (s) => { s = String(s); if (r.names.has(s)) return r.names.get(s); for (const [a, v] of r.seen(s).reverse()) s = s.slice(0, a) + r.names.get(v) + s.slice(a + v.length); return s; };
  const found = [...r.found.values()].map((f) => ({ ...f, where: mask(f.where), paths: [...f.paths].map(mask) })), unchecked = [...r.unchecked.values()].map((u) => ({ ...u, where: mask(u.where) })), notes = [];
  if (found.some((f) => f.what === 'signature')) notes.push('Tokens lost their signature, so nobody can use them. Their claims can still be read.');
  if (unchecked.length) notes.push(`${plural(unchecked.length, 'value')} could not be identified and ${unchecked.length === 1 ? 'was' : 'were'} left as is. Check ${unchecked.length === 1 ? 'it' : 'them'} before you share this.`);
  const result = { value, found, unchecked, notes };
  // For scan(): replaces the values masked here in any other text. Not enumerable, so it stays out of the JSON output.
  return Object.defineProperties(result, { secrets: { value: [...r.names.keys()] }, mask: { value: mask } });
}
