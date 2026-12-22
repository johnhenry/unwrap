// Unwrap core: paste anything, peel the layers. No DOM, no network.
// analyze(input) -> tree of nodes:
//   { kind, label, confidence, summary, fields:[{k,v,tone}], warnings:[], json?, text?,
//     hex?, image?, color?, alts:[{kind,label}], children:[node], via?, input? }

const MAX_DEPTH = 7;
const td = new TextDecoder('utf-8', { fatal: true });
const te = new TextEncoder();

// ---------- small helpers ----------
const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
const num = (n) => Number(n).toLocaleString('en-US');

function rel(ms, now) {
  const d = ms - now, a = Math.abs(d);
  if (a < 5000) return 'just now';
  const units = [['year', 31557600e3], ['month', 2629800e3], ['day', 864e5], ['hour', 36e5], ['minute', 6e4], ['second', 1e3]];
  for (const [u, size] of units) {
    if (a >= size) {
      const n = Math.floor(a / size);
      // show one decimal of the next unit down for small counts of big units
      return d < 0 ? `${plural(n, u)} ago` : `in ${plural(n, u)}`;
    }
  }
  return 'just now';
}

function localStr(ms) {
  try {
    return new Date(ms).toLocaleString(undefined, { dateStyle: 'full', timeStyle: 'long' });
  } catch { return new Date(ms).toString(); }
}

function timeFields(ms, now) {
  const d = new Date(ms);
  return [
    { k: 'UTC', v: d.toISOString() },
    { k: 'Local', v: localStr(ms) },
    { k: 'Relative', v: rel(ms, now) },
    { k: 'Unix seconds', v: String(Math.floor(ms / 1000)) },
    { k: 'Unix milliseconds', v: String(Math.round(ms)) },
  ];
}
const validMs = (ms) => Number.isFinite(ms) && ms > -62e12 && ms < 2.6e14;
const plausibleMs = (ms) => ms >= 946684800000 && ms <= 4102444800000; // 2000..2100

function b64ToBytes(str) {
  let s = str.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
  if (!s.length || s.length % 4 === 1 || !/^[A-Za-z0-9+/]*$/.test(s)) return null;
  s += '='.repeat((4 - (s.length % 4)) % 4);
  try {
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch { return null; }
}
function bytesToHex(b, sep = '') {
  let s = '';
  for (let i = 0; i < b.length; i++) s += (i && sep ? sep : '') + b[i].toString(16).padStart(2, '0');
  return s;
}
function tryText(bytes) {
  let s;
  try { s = td.decode(bytes); } catch { return null; }
  if (!s.length) return null;
  let bad = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if ((c < 32 && c !== 9 && c !== 10 && c !== 13) || c === 0x7f || c === 0xfffd) bad++;
  }
  return bad / s.length > 0.02 ? null : s;
}
function entropy(b) {
  const f = new Array(256).fill(0);
  for (const x of b) f[x]++;
  let h = 0;
  for (const c of f) if (c) { const p = c / b.length; h -= p * Math.log2(p); }
  return h;
}
function hexdump(b, max = 384) {
  const n = Math.min(b.length, max), lines = [];
  for (let o = 0; o < n; o += 16) {
    const row = b.subarray(o, Math.min(o + 16, n));
    const hex = Array.from(row, (x) => x.toString(16).padStart(2, '0'));
    const asc = Array.from(row, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : '.')).join('');
    lines.push(`${o.toString(16).padStart(6, '0')}  ${hex.slice(0, 8).join(' ').padEnd(23)}  ${hex.slice(8).join(' ').padEnd(23)}  ${asc}`);
  }
  if (b.length > n) lines.push(`… ${num(b.length - n)} more bytes`);
  return lines.join('\n');
}
const humanBytes = (n) => {
  if (n < 1024) return plural(n, 'byte');
  const u = ['KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
  return `${n.toFixed(n < 10 ? 2 : 1)} ${u[i]}`;
};
const mask = (s) => (s.length <= 12 ? s.slice(0, 4) + '…' : `${s.slice(0, 8)}…${s.slice(-4)}`);
const short = (s, n = 60) => (s.length > n ? s.slice(0, n - 1) + '…' : s);

// ---------- re-wrapping helpers ----------
// A child is { label, input, seal }. seal(newInput, opts) returns the parent's new input.
const toBytes = (x) => (typeof x === 'string' ? te.encode(x) : x);
const splice = (s, a, b, f = String) => (v) => s.slice(0, a) + f(v) + s.slice(b);
const shellQuote = (v) => `'${v.replace(/'/g, "'\\''")}'`;
const JSON_TOKEN = /"(?:\\.|[^"\\])*"|-?\d[\d.eE+-]*|true|false|null|[{}[\],:]/g;
/** Strip whitespace without parsing, so long numbers and duplicate keys survive. */
const minifyJson = (s) => (s.match(JSON_TOKEN) || []).join('');
function prettyJson(s) {
  const t = s.match(JSON_TOKEN) || [];
  let out = '', d = 0;
  const nl = () => '\n' + '  '.repeat(d);
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (c === '{' || c === '[') { if (t[i + 1] === (c === '{' ? '}' : ']')) { out += c + t[++i]; } else { d++; out += c + nl(); } }
    else if (c === '}' || c === ']') { d--; out += nl() + c; }
    else if (c === ',') out += c + nl();
    else if (c === ':') out += ': ';
    else out += c;
  }
  return out;
}
/** Span [start, end] of the value at a path in valid JSON text. Duplicate keys: the last one, as JSON.parse does. */
function jsonSpan(s, path) {
  const toks = [...s.matchAll(JSON_TOKEN)].map((m) => ({ v: m[0], a: m.index, b: m.index + m[0].length }));
  const skip = (i) => { // index just past the value that starts at token i
    let d = 0;
    do { const v = toks[i++].v; if (v === '{' || v === '[') d++; else if (v === '}' || v === ']') d--; } while (d);
    return i;
  };
  let i = 0;
  for (const key of path) {
    const open = toks[i].v; let found = -1, n = 0;
    i++;
    while (toks[i] && toks[i].v !== '}' && toks[i].v !== ']') {
      if (toks[i].v === ',') { i++; continue; }
      let hit;
      if (open === '{') { hit = JSON.parse(toks[i].v) === key; i += 2; } else hit = n++ === key;
      if (hit) found = i;
      i = skip(i);
    }
    if (found < 0) return null;
    i = found;
  }
  return [toks[i].a, toks[skip(i) - 1].b];
}
/** Replace one string or number inside JSON text, leaving every other byte alone. */
function jsonSplice(s, path, v) {
  const [a, b] = jsonSpan(s, path);
  const isNum = s[a] !== '"';
  if (isNum && !/^-?\d+(\.\d+)?$/.test(v.trim())) throw new Error('This value is a number in the JSON; enter a number.');
  return s.slice(0, a) + (isNum ? v.trim() : JSON.stringify(v)) + s.slice(b);
}
function checkJson(t) { try { return JSON.parse(t); } catch (e) { throw new Error(`Not valid JSON: ${e.message}`); } }
/** The spans of name=value pairs in a query string that starts at `from` in s. */
function querySpans(s, from, to) {
  const out = []; let at = from;
  for (const seg of s.slice(from, to).split('&')) {
    if (seg) { const eq = seg.indexOf('='); out.push([eq < 0 ? at + seg.length : at + eq + 1, at + seg.length, eq < 0]); }
    at += seg.length + 1;
  }
  return out;
}
const sealQuery = (s, [a, b, bare]) => splice(s, a, b, (v) => (bare ? '=' : '') + encodeURIComponent(v));

// ---------- detectors (sync). Each returns a node, or null. ----------
const D = [], B = [];
/** Add a text detector: (text, ctx) => node | null. */
const det = (fn) => D.push(fn);
/** Add a detector for bytes that are not text: async (bytes, ctx, magic) => node | null. */
const detBytes = (fn) => B.push(fn);

// --- secrets by prefix
const SECRETS = [
  [/^sk-ant-api\d\d-[\w-]{20,}$/, 'Anthropic API key'],
  [/^sk-ant-oat\d\d-[\w-]{20,}$/, 'Anthropic OAuth token'],
  [/^sk-ant-[\w-]{20,}$/, 'Anthropic key'],
  [/^sk-(proj|svcacct|admin)-[\w-]{20,}$/, 'OpenAI API key'],
  [/^sk-[A-Za-z0-9]{32,}$/, 'OpenAI-style API key'],
  [/^ghp_[A-Za-z0-9]{36,}$/, 'GitHub personal access token (classic)'],
  [/^github_pat_[A-Za-z0-9_]{40,}$/, 'GitHub fine-grained personal access token'],
  [/^gho_[A-Za-z0-9]{36,}$/, 'GitHub OAuth token'],
  [/^ghs_[A-Za-z0-9]{36,}$/, 'GitHub App installation token'],
  [/^ghu_[A-Za-z0-9]{36,}$/, 'GitHub App user token'],
  [/^ghr_[A-Za-z0-9]{36,}$/, 'GitHub refresh token'],
  [/^glpat-[\w-]{20,}$/, 'GitLab personal access token'],
  [/^AKIA[0-9A-Z]{16}$/, 'AWS access key ID'],
  [/^ASIA[0-9A-Z]{16}$/, 'AWS temporary access key ID'],
  [/^xox[baprs]-[\w-]{10,}$/, 'Slack token'],
  [/^(sk|rk)_live_[A-Za-z0-9]{16,}$/, 'Stripe live secret key'],
  [/^(sk|rk)_test_[A-Za-z0-9]{16,}$/, 'Stripe test secret key'],
  [/^pk_(live|test)_[A-Za-z0-9]{16,}$/, 'Stripe publishable key'],
  [/^npm_[A-Za-z0-9]{36}$/, 'npm access token'],
  [/^AIza[\w-]{35}$/, 'Google API key'],
  [/^hf_[A-Za-z0-9]{30,}$/, 'Hugging Face token'],
  [/^SG\.[\w-]{16,}\.[\w-]{16,}$/, 'SendGrid API key'],
  [/^dop_v1_[a-f0-9]{64}$/, 'DigitalOcean token'],
  [/^shp(at|ss|ca)_[a-f0-9]{32}$/, 'Shopify token'],
  [/^pypi-[\w-]{40,}$/, 'PyPI API token'],
  [/^dp\.(st|pt|ct|sa)\.[\w.-]{20,}$/, 'Doppler token'],
];
det((s) => {
  if (s.length > 400 || /\s/.test(s)) return null;
  const hit = SECRETS.find(([re]) => re.test(s));
  if (!hit) return null;
  const pub = /publishable|access key ID/.test(hit[1]);
  return {
    kind: 'secret', label: hit[1], confidence: 0.92,
    summary: `${mask(s)} · ${s.length} characters`,
    fields: [{ k: 'Type', v: hit[1] }, { k: 'Length', v: `${s.length} characters` }, { k: 'Masked', v: mask(s) }],
    warnings: [pub
      ? 'This identifier is not secret by itself, but it pairs with one that is.'
      : 'This is a live credential format. Treat it as secret; if it has been pasted anywhere shared, rotate it.'],
  };
});

// --- JWT / JWE
det((s, ctx) => {
  if (!/^[A-Za-z0-9_-]{4,}(\.[A-Za-z0-9_-]*){2,4}$/.test(s)) return null;
  const parts = s.split('.');
  if (parts.length !== 3 && parts.length !== 5) return null;
  const textPart = (p) => { try { return td.decode(b64ToBytes(p)); } catch { return ''; } };
  const jsonPart = (p) => {
    const b = b64ToBytes(p);
    if (!b) return null;
    try { const o = JSON.parse(td.decode(b)); return o && typeof o === 'object' && !Array.isArray(o) ? o : null; } catch { return null; }
  };
  const header = jsonPart(parts[0]);
  if (!header || !('alg' in header || 'typ' in header || 'enc' in header)) return null;
  if (parts.length === 5) {
    return {
      kind: 'jwe', label: 'Encrypted JWT (JWE)', confidence: 0.95,
      summary: `${header.alg || '?'} / ${header.enc || '?'} · payload is encrypted`,
      fields: [{ k: 'Key algorithm', v: String(header.alg ?? '—') }, { k: 'Content encryption', v: String(header.enc ?? '—') }],
      json: { header }, warnings: ['The payload is encrypted and cannot be read without the key.'],
    };
  }
  const payload = jsonPart(parts[1]);
  const headText = textPart(parts[0]), bodyText = textPart(parts[1]);
  const seg = (t) => bytesToB64(te.encode(t)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const reseal = async (h, p, opts = {}) => {
    if (h === headText && p === bodyText) return s;
    const alg = checkJson(h).alg, signing = `${h === headText ? parts[0] : seg(h)}.${p === bodyText ? parts[1] : seg(p)}`;
    if (opts.sign) { const sg = await opts.sign(signing, alg); opts.notes?.push(`Signed the token again with your key (${alg}).`); return `${signing}.${sg}`; }
    opts.notes?.push('The token is now unsigned: its old signature no longer matched, so it was removed. Servers will reject it until you sign it with a key.');
    return `${signing}.`;
  };
  const sig = b64ToBytes(parts[2]) || new Uint8Array();
  const f = [{ k: 'Algorithm', v: String(header.alg ?? '—') }];
  if (header.typ) f.push({ k: 'Type', v: String(header.typ) });
  if (header.kid) f.push({ k: 'Key ID', v: String(header.kid) });
  const warnings = [];
  let status = 'no expiry';
  if (payload) {
    for (const [c, name] of [['iss', 'Issuer'], ['sub', 'Subject'], ['aud', 'Audience'], ['jti', 'Token ID'], ['scope', 'Scope']]) {
      if (payload[c] !== undefined) f.push({ k: name, v: typeof payload[c] === 'string' ? payload[c] : JSON.stringify(payload[c]) });
    }
    for (const [c, name] of [['iat', 'Issued'], ['nbf', 'Not before'], ['exp', 'Expires'], ['auth_time', 'Authenticated']]) {
      const v = payload[c];
      if (typeof v === 'number' && validMs(v * 1000)) {
        const row = { k: name, v: `${new Date(v * 1000).toISOString()} (${rel(v * 1000, ctx.now)})` };
        if (c === 'exp') {
          const expired = v * 1000 < ctx.now;
          row.tone = expired ? 'bad' : 'good';
          status = expired ? `expired ${rel(v * 1000, ctx.now)}` : `expires ${rel(v * 1000, ctx.now)}`;
          if (expired) warnings.push(`Expired ${rel(v * 1000, ctx.now)}.`);
        }
        if (c === 'nbf' && v * 1000 > ctx.now) { row.tone = 'warn'; warnings.push(`Not valid until ${rel(v * 1000, ctx.now)}.`); }
        f.push(row);
      }
    }
    if (typeof payload.iat === 'number' && typeof payload.exp === 'number') {
      f.push({ k: 'Lifetime', v: duration((payload.exp - payload.iat) * 1000) });
    }
  } else warnings.push('The payload is not JSON.');
  if (String(header.alg).toLowerCase() === 'none') warnings.push('alg is "none": this token is unsigned and anyone can forge it.');
  f.push({ k: 'Signature', v: sig.length ? `${plural(sig.length, 'byte')}, not verified here` : 'absent' });
  return {
    kind: 'jwt', label: 'JSON Web Token', confidence: 0.97,
    summary: `${header.alg ?? '?'} · ${status}`,
    fields: f, json: { header, payload: payload ?? parts[1] }, warnings, signed: true,
    jsonText: payload ? prettyJson(`{"header":${headText},"payload":${bodyText}}`) : undefined,
    edit: payload ? {
      format: 'json', text: prettyJson(`{"header":${headText},"payload":${bodyText}}`),
      seal: async (t, opts) => {
        const o = checkJson(t);
        if (!o?.header || !o?.payload) throw new Error('Keep both "header" and "payload".');
        const part = (k, old) => { const [a, b] = jsonSpan(t, [k]); const m = minifyJson(t.slice(a, b)); return m === minifyJson(old) ? old : m; };
        return reseal(part('header', headText), part('payload', bodyText), opts);
      },
    } : undefined,
    children: payload ? jsonChildren(payload, ctx, new Set(['iat', 'nbf', 'exp', 'auth_time']), (path) => (v, opts) => reseal(headText, jsonSplice(bodyText, path, v), opts)) : [],
  };
});

function duration(ms) {
  const s = Math.round(Math.abs(ms) / 1000);
  const parts = [[86400, 'd'], [3600, 'h'], [60, 'm'], [1, 's']];
  let r = s, out = [];
  for (const [size, u] of parts) { const n = Math.floor(r / size); if (n) out.push(n + u); r -= n * size; }
  return out.slice(0, 2).join(' ') || '0s';
}

// --- PEM
det((s) => {
  if (!s.startsWith('-----BEGIN ')) return null;
  const re = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;
  const blocks = [...s.matchAll(re)];
  if (!blocks.length) return null;
  const children = [], fields = [], warnings = [];
  for (const [, type, body] of blocks) {
    const bytes = b64ToBytes(body.replace(/^[A-Za-z-]+:.*$/gm, ''));
    fields.push({ k: type, v: bytes ? humanBytes(bytes.length) : 'not valid base64' });
    if (/PRIVATE KEY/.test(type)) warnings.push(`Contains a ${type}. Never share this.`);
    else if (bytes) children.push({ label: type.toLowerCase(), input: bytes });
  }
  return {
    kind: 'pem', label: 'PEM', confidence: 0.98,
    summary: blocks.length === 1 ? blocks[0][1] : `${blocks.length} blocks: ${[...new Set(blocks.map((b) => b[1]))].join(', ')}`,
    fields, warnings, children,
  };
});

// --- curl command
function shellSplit(s) {
  const out = []; let cur = '', q = null, has = false;
  s = s.replace(/\\\r?\n/g, (m) => ' '.repeat(m.length)); // same length, so spans still fit the original
  let from = 0;
  const end = (at) => out.push({ v: cur, a: from, b: at });
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (!q && !cur && !has && !/\s/.test(c)) from = i;
    if (q === "'") { if (c === "'") q = null; else cur += c; }
    else if (q === '"') { if (c === '"') q = null; else if (c === '\\' && '"\\$`'.includes(s[i + 1])) cur += s[++i]; else cur += c; }
    else if (c === "'" || c === '"') { q = c; has = true; }
    else if (c === '\\' && i + 1 < s.length) { cur += s[++i]; has = true; }
    else if (/\s/.test(c)) { if (cur || has) end(i); cur = ''; has = false; }
    else if (c === '$' && s[i + 1] === "'") { // $'...'
      i += 2; has = true;
      while (i < s.length && s[i] !== "'") { if (s[i] === '\\') { i++; cur += ({ n: '\n', t: '\t', r: '\r' })[s[i]] ?? s[i]; } else cur += s[i]; i++; }
    } else cur += c;
  }
  if (cur || has) end(s.length);
  return out;
}
det((s) => {
  if (!/^curl\s/.test(s)) return null;
  const args = shellSplit(s).slice(1), a = args.map((t) => t.v);
  const arg = (i, pre = '') => (args[i] ? splice(s, args[i].a, args[i].b, (v) => shellQuote(pre + v)) : undefined);
  let urlAt = -1; const headAt = [], dataAt = [];
  let method = null, url = null; const headers = [], data = [], flags = []; let user = null;
  const takes = new Set(['-o', '--output', '-A', '--user-agent', '-e', '--referer', '-b', '--cookie', '-x', '--proxy', '--connect-timeout', '-m', '--max-time', '--retry', '-w', '--write-out', '-F', '--form', '--cacert', '--cert', '--key', '-c', '--cookie-jar', '--resolve', '-T', '--upload-file']);
  for (let i = 0; i < a.length; i++) {
    const t = a[i];
    if (t === '-X' || t === '--request') method = a[++i];
    else if (/^-X.+/.test(t)) method = t.slice(2);
    else if (t === '-H' || t === '--header') { headers.push(a[++i] ?? ''); headAt.push([i, 0]); }
    else if (/^(-d|--data(-raw|-binary|-ascii|-urlencode)?|--json)$/.test(t)) { data.push(a[++i] ?? ''); dataAt.push(i); if (t === '--json') { headers.push('Content-Type: application/json'); headAt.push([-1, 0]); } }
    else if (t === '-u' || t === '--user') user = a[++i];
    else if (t === '--url') { url = a[++i]; urlAt = i; }
    else if (t === '-b' || t === '--cookie') { headers.push('Cookie: ' + (a[++i] ?? '')); headAt.push([i, 1]); }
    else if (takes.has(t)) flags.push(`${t} ${a[++i] ?? ''}`);
    else if (t.startsWith('-')) flags.push(t);
    else if (!url) { url = t; urlAt = i; }
  }
  if (!url) return null;
  method = method || (data.length ? 'POST' : 'GET');
  const fields = [{ k: 'Method', v: method }, { k: 'URL', v: url }];
  const children = [{ label: 'URL', input: url, seal: arg(urlAt) }];
  for (const [n, h] of headers.entries()) {
    const m = h.match(/^([^:]+):\s*(.*)$/);
    if (!m) continue;
    fields.push({ k: m[1], v: m[2] });
    if (/^(authorization|cookie|x-api-key|proxy-authorization)$/i.test(m[1])) {
      const cookie = /^cookie$/i.test(m[1]), [at, bare] = headAt[n];
      children.push({ label: m[1], input: cookie ? m[2] : h, seal: arg(at, cookie && !bare ? `${m[1]}: ` : '') });
    }
  }
  if (user) { fields.push({ k: 'Basic auth user', v: user.split(':')[0] }); }
  data.forEach((d, i) => { fields.push({ k: data.length > 1 ? `Body ${i + 1}` : 'Body', v: short(d, 200) }); children.push({ label: 'body', input: d, seal: arg(dataAt[i]) }); });
  if (flags.length) fields.push({ k: 'Other flags', v: flags.join('  ') });
  const warnings = [];
  if (flags.some((x) => x === '-k' || x === '--insecure')) warnings.push('-k / --insecure disables TLS certificate checks.');
  let host = url; try { host = new URL(/^[a-z]+:\/\//i.test(url) ? url : 'http://' + url).host; } catch {}
  return { kind: 'curl', label: 'curl command', confidence: 0.95, summary: `${method} ${host} · ${plural(headers.length, 'header')}${data.length ? ' · with body' : ''}`, fields, children, warnings };
});

// --- Authorization values
det((s) => {
  const m = s.match(/^(?:(?:proxy-)?authorization:\s*)?(Bearer|Basic|Token|Digest)\s+(\S.*)$/i);
  if (!m || /\n/.test(s)) return null;
  const scheme = m[1][0].toUpperCase() + m[1].slice(1).toLowerCase();
  if (scheme === 'Basic') {
    const b = b64ToBytes(m[2]); const t = b && tryText(b);
    if (!t || !t.includes(':')) return null;
    const i = t.indexOf(':');
    return {
      kind: 'auth', label: 'HTTP Basic credentials', confidence: 0.93, summary: `user "${t.slice(0, i)}"`,
      fields: [{ k: 'Username', v: t.slice(0, i) }, { k: 'Password', v: t.slice(i + 1) }],
      edit: { format: 'text', text: t, seal: (v) => s.slice(0, s.length - m[2].length) + bytesToB64(te.encode(v)) },
      warnings: ['Basic auth is only base64; the password is readable by anyone who sees this header.'],
    };
  }
  if (scheme === 'Digest') return null;
  if (/\s/.test(m[2])) return null;
  return { kind: 'auth', label: `${scheme} token`, confidence: 0.9, summary: `${scheme} credential, ${m[2].length} characters`, fields: [], children: [{ label: 'token', input: m[2], seal: splice(s, s.length - m[2].length, s.length) }] };
});

// --- HTTP message / header block
det((s) => {
  if (!s.includes('\n')) return null;
  const lines = s.split(/\r?\n/);
  let i = 0, start = null;
  if (/^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+(\s+HTTP\/[\d.]+)?$/.test(lines[0]) || /^HTTP\/[\d.]+\s+\d{3}/.test(lines[0])) { start = lines[0]; i = 1; }
  const heads = [], starts = [];
  { let at = 0; for (const l of lines) { starts.push(at); at += l.length; at += s[at] === '\r' ? 2 : 1; } }
  for (; i < lines.length; i++) {
    if (lines[i] === '') break;
    const m = lines[i].match(/^([A-Za-z0-9!#$%&'*+.^_`|~-]+):\s?(.*)$/);
    if (!m) return null;
    const lineEnd = starts[i] + lines[i].length;
    heads.push([m[1], m[2], starts[i], lineEnd - m[2].length, lineEnd]);
  }
  if (heads.length < 2 && !(start && heads.length)) return null;
  if (!start && !heads.some(([k]) => /^(host|content-type|accept|user-agent|authorization|cookie|set-cookie|content-length|cache-control|date|server|location|x-[\w-]+)$/i.test(k))) return null;
  const bodyFrom = i + 1 < lines.length ? starts[i + 1] : s.length;
  const body = s.slice(bodyFrom).trim(), bodyAt = body ? s.indexOf(body, bodyFrom) : -1;
  const fields = []; const children = [];
  if (start) fields.push({ k: 'Start line', v: start });
  for (const [k, v, lineAt, valueAt, lineEnd] of heads) {
    fields.push({ k, v });
    if (/^(authorization|proxy-authorization)$/i.test(k)) children.push({ label: k, input: `${k}: ${v}`, seal: splice(s, lineAt, lineEnd) });
    else if (/^(cookie|set-cookie|location|x-amzn-trace-id|traceparent|date|last-modified|expires|x-api-key)$/i.test(k)) children.push({ label: k, input: v, seal: splice(s, valueAt, lineEnd) });
  }
  if (body) children.push({ label: 'body', input: body, seal: (v) => {
    const head = s.slice(0, bodyAt).replace(/^(content-length:\s*)\d+/im, (_, k) => k + te.encode(v + s.slice(bodyAt + body.length)).length);
    return head + v + s.slice(bodyAt + body.length);
  } });
  return { kind: 'http', label: 'HTTP message', confidence: 0.85, summary: `${start ? short(start, 50) + ' · ' : ''}${plural(heads.length, 'header')}${body ? ' · body' : ''}`, fields, children };
});

// --- data: URI
det((s) => {
  const m = s.match(/^data:([^,;]*)((?:;[^,;]+)*),([\s\S]*)$/i);
  if (!m) return null;
  const isB64 = /;base64/i.test(m[2]);
  const mime = m[1] || 'text/plain';
  let input;
  if (isB64) input = b64ToBytes(m[3]); else { try { input = decodeURIComponent(m[3]); } catch { input = m[3]; } }
  if (input == null) return null;
  return {
    kind: 'datauri', label: 'data: URI', confidence: 0.97, summary: `${mime} · ${isB64 ? 'base64' : 'percent-encoded'} · ${humanBytes(typeof input === 'string' ? te.encode(input).length : input.length)}`,
    fields: [{ k: 'Media type', v: mime }, { k: 'Encoding', v: isB64 ? 'base64' : 'percent-encoding' }],
    children: [{ label: 'payload', input, mime, seal: splice(s, s.length - m[3].length, s.length, (v) => (isB64 ? bytesToB64(toBytes(v)) : encodeURIComponent(typeof v === 'string' ? v : new TextDecoder().decode(v)))) }],
  };
});

// --- URL
const TRACKERS = /^(utm_\w+|fbclid|gclid|gclsrc|dclid|msclkid|mc_cid|mc_eid|igshid|_hsenc|_hsmi|yclid|twclid|ttclid|li_fat_id|si|ref_src|ref_url|vero_id|oly_anon_id|oly_enc_id|_ga|_gl|wbraid|gbraid|srsltid)$/i;
/** How sure we are that text holding spaces is one URL: another &name= after the space settles it. Without one it may be
 *  a sentence that starts with a link, so it is only offered as another reading. */
function spacedUrl(s) {
  if (/[^\S ]/.test(s) || s.length > 4000 || (s.match(/:\/\//g) || []).length > 1) return 0;
  const at = s.indexOf(' ');
  return s.slice(0, at).includes('?') && /&[\w.[\]%-]+=/.test(s.slice(at)) ? 0.9 : 0.15;
}
det((s) => {
  const spaced = s.includes(' ') || /\s/.test(s), sure = spaced ? spacedUrl(s) : 0.94;
  if (!sure || !/^[a-z][a-z0-9+.-]*:\/\/\S/i.test(s)) return null;
  let u; try { u = new URL(s); } catch { return null; }
  const fields = [{ k: 'Scheme', v: u.protocol.replace(':', '') }, { k: 'Host', v: u.hostname }];
  if (u.port) fields.push({ k: 'Port', v: u.port });
  if (u.username) fields.push({ k: 'Username', v: decodeURIComponent(u.username) });
  if (u.password) fields.push({ k: 'Password', v: decodeURIComponent(u.password), tone: 'warn' });
  let path = u.pathname; try { path = decodeURIComponent(u.pathname); } catch {}
  if (path && path !== '/') fields.push({ k: 'Path', v: path });
  const children = [], warnings = [];
  const params = [...u.searchParams];
  const hashAt = s.indexOf('#') < 0 ? s.length : s.indexOf('#'), qAt = s.slice(0, hashAt).indexOf('?');
  const spans = qAt < 0 ? [] : querySpans(s, qAt + 1, hashAt);
  let tracked = 0;
  for (const [n, [k, v]] of params.entries()) {
    const t = TRACKERS.test(k);
    if (t) tracked++;
    fields.push({ k: `?${k}`, v: v === '' ? '(empty)' : v, tone: t ? 'warn' : undefined, note: t ? 'tracking' : undefined });
    if (v.length >= 8 && !t) children.push({ label: `?${k}`, input: v, seal: spans[n] && sealQuery(s, spans[n]) });
  }
  if (u.hash.length > 1) {
    let h = u.hash.slice(1); try { h = decodeURIComponent(h); } catch {}
    fields.push({ k: 'Fragment', v: h });
    if (h.length >= 8) children.push({ label: 'fragment', input: h, seal: splice(s, hashAt + 1, s.length, (v) => encodeURI(v).replace(/#/g, '%23')) });
  }
  let segAt = s.match(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i)[0].length;
  for (const seg of s.slice(segAt, qAt < 0 ? hashAt : qAt).split('/')) {
    if (seg.length >= 16) { let d = seg; try { d = decodeURIComponent(seg); } catch {} children.push({ label: 'path segment', input: d, seal: splice(s, segAt, segAt + seg.length, encodeURIComponent) }); }
    segAt += seg.length + 1;
  }
  if (tracked) {
    const c = new URL(u.href);
    for (const [k] of params) if (TRACKERS.test(k)) c.searchParams.delete(k);
    fields.push({ k: 'Without tracking', v: c.href, tone: 'good' });
  }
  if (spaced) {
    fields.push({ k: 'Encoded', v: u.href, tone: 'good' });
    warnings.push('This URL holds unescaped spaces. Many programs cut it off at the first one, so use the encoded form.');
  }
  if (u.password) warnings.push('This URL embeds a password.');
  if (/[^\x00-\x7f]/.test(s) || u.hostname.startsWith('xn--') || u.hostname.includes('.xn--')) warnings.push(`Internationalised host; the real name on the wire is ${u.hostname}.`);
  if (u.protocol === 'http:' && !/^(localhost|127\.|\[::1\])/.test(u.host)) warnings.push('Plain http: traffic to this URL is not encrypted.');
  return {
    kind: 'url', label: 'URL', confidence: sure,
    summary: `${u.host}${params.length ? ` · ${plural(params.length, 'parameter')}` : ''}${tracked ? ` · ${tracked} tracking` : ''}`,
    fields, children, warnings,
  };
});

// --- JSON (and JSON Lines)
function jsonChildren(root, ctx, skip = new Set(), sealAt = () => undefined) {
  const out = [];
  const walk = (v, path, key, keys) => {
    if (out.length >= 14) return;
    if (typeof v === 'string') {
      if (v.length >= 8 && v.length < 2e5 && !skip.has(key) && quickKind(v, ctx)) out.push({ label: path, input: v, seal: sealAt(keys) });
    } else if (typeof v === 'number') {
      if (!skip.has(key) && /(time|date|_at|At|stamp|^exp|^iat|^nbf|^ts|expires|created|updated|modified)$/.test(String(key)) && tsFromNumber(String(v))) out.push({ label: path, input: String(v), seal: sealAt(keys) });
    } else if (Array.isArray(v)) v.slice(0, 50).forEach((x, i) => walk(x, `${path}[${i}]`, key, [...keys, i]));
    else if (v && typeof v === 'object') for (const k of Object.keys(v)) walk(v[k], /^[A-Za-z_$][\w$]*$/.test(k) ? `${path}.${k}` : `${path}[${JSON.stringify(k)}]`, k, [...keys, k]);
  };
  walk(root, '$', '', []);
  return out;
}
function jsonStats(v) {
  let keys = 0, depth = 0, nodes = 0;
  const walk = (x, d) => {
    nodes++; if (d > depth) depth = d;
    if (Array.isArray(x)) x.forEach((y) => walk(y, d + 1));
    else if (x && typeof x === 'object') for (const k in x) { keys++; walk(x[k], d + 1); }
  };
  walk(v, 0);
  return { keys, depth, nodes };
}
det((s, ctx) => {
  const c = s[0];
  if (c !== '{' && c !== '[' && c !== '"') return null;
  let v;
  try { v = JSON.parse(s); } catch {
    // JSON Lines?
    const lines = s.split(/\r?\n/).filter((l) => l.trim());
    if (c === '{' && lines.length > 1) {
      try {
        const rows = lines.map((l) => JSON.parse(l));
        return { kind: 'jsonl', label: 'JSON Lines', confidence: 0.9, summary: `${plural(rows.length, 'record')}`, fields: [{ k: 'Records', v: num(rows.length) }, { k: 'Keys in first record', v: Object.keys(rows[0] || {}).join(', ') || '—' }], json: rows.slice(0, 200), children: jsonChildren(rows.slice(0, 20), ctx, undefined, ([row, ...path]) => (v) => {
          let n = -1;
          return s.replace(/[^\r\n]+/g, (l) => (l.trim() && ++n === row ? jsonSplice(l, path, v) : l));
        }) };
      } catch {}
    }
    return null;
  }
  if (typeof v === 'string') {
    return { kind: 'jsonstring', label: 'JSON string literal', confidence: 0.85, summary: `${plural(v.length, 'character')} after unescaping`, fields: [], children: [{ label: 'unescaped', input: v, seal: (n) => JSON.stringify(n) }] };
  }
  if (v === null || typeof v !== 'object') return null;
  const st = jsonStats(v);
  const top = Array.isArray(v) ? `array of ${plural(v.length, 'item')}` : `object with ${plural(Object.keys(v).length, 'key')}`;
  return {
    kind: 'json', label: 'JSON', confidence: 0.93, summary: `${top} · depth ${st.depth}`,
    fields: [{ k: 'Top level', v: top }, { k: 'Total keys', v: num(st.keys) }, { k: 'Max depth', v: String(st.depth) }, { k: 'Minified size', v: humanBytes(te.encode(JSON.stringify(v)).length) }],
    json: v, jsonText: prettyJson(s),
    edit: { format: 'json', text: s.includes('\n') ? s : prettyJson(s), seal: (t) => { checkJson(t); return s.includes('\n') ? t : minifyJson(t) === minifyJson(s) ? s : minifyJson(t); } },
    children: jsonChildren(v, ctx, undefined, (path) => (n) => jsonSplice(s, path, n)),
  };
});

// --- UUID / ULID
det((s, ctx) => {
  const m = s.match(/^(?:urn:uuid:)?\{?([0-9a-f]{8})-?([0-9a-f]{4})-?([0-9a-f]{4})-?([0-9a-f]{4})-?([0-9a-f]{12})\}?$/i);
  if (!m) return null;
  const dashed = s.includes('-');
  const hex = m.slice(1).join('').toLowerCase();
  const ver = parseInt(hex[12], 16), vr = parseInt(hex[16], 16);
  const variant = vr < 8 ? 'NCS (reserved)' : vr < 12 ? 'RFC 9562' : vr < 14 ? 'Microsoft (reserved)' : 'future (reserved)';
  const canon = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  const names = { 1: 'time + node (Gregorian)', 2: 'DCE security', 3: 'name-based, MD5', 4: 'random', 5: 'name-based, SHA-1', 6: 'reordered time', 7: 'Unix time + random', 8: 'custom' };
  const fields = [{ k: 'Canonical', v: canon }];
  let ms = null, summary;
  if (/^0{32}$/.test(hex)) summary = 'nil UUID';
  else if (/^f{32}$/.test(hex)) summary = 'max UUID';
  else if (vr >= 8 && vr < 12 && names[ver]) {
    fields.push({ k: 'Version', v: `${ver} — ${names[ver]}` });
    if (ver === 1 || ver === 6) {
      const t = ver === 1
        ? BigInt('0x' + hex.slice(13, 16) + hex.slice(8, 12) + hex.slice(0, 8))
        : BigInt('0x' + hex.slice(0, 12) + hex.slice(13, 16));
      ms = Number((t - 0x01b21dd213814000n) / 10000n);
      fields.push({ k: 'Node', v: hex.slice(20).match(/../g).join(':') + (parseInt(hex[21], 16) & 1 ? ' (random, not a MAC)' : ' (MAC address)') });
    } else if (ver === 7) ms = parseInt(hex.slice(0, 12), 16);
    summary = `version ${ver} · ${names[ver]}`;
  } else summary = 'non-standard variant';
  fields.push({ k: 'Variant', v: variant });
  if (ms != null && validMs(ms)) { fields.push({ k: 'Embedded time', v: `${new Date(ms).toISOString()} (${rel(ms, ctx.now)})` }); summary += ` · created ${rel(ms, ctx.now)}`; }
  return { kind: 'uuid', label: 'UUID', confidence: dashed ? 0.96 : 0.5, summary, fields };
});
det((s, ctx) => {
  if (!/^[0-7][0-9A-HJKMNP-TV-Z]{25}$/i.test(s)) return null;
  const A = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
  let ms = 0;
  for (const ch of s.slice(0, 10).toUpperCase()) ms = ms * 32 + A.indexOf(ch);
  if (!plausibleMs(ms)) return null;
  return { kind: 'ulid', label: 'ULID', confidence: 0.8, summary: `created ${rel(ms, ctx.now)}`, fields: [{ k: 'Embedded time', v: `${new Date(ms).toISOString()} (${rel(ms, ctx.now)})` }, { k: 'Random part', v: s.slice(10) }] };
});

// --- timestamps
function tsFromNumber(s) {
  const m = s.match(/^(\d{9,19})(\.\d+)?$/);
  if (!m) return null;
  const n = Number(s), L = m[1].length;
  const tries = [];
  if (L <= 10) tries.push(['seconds', n * 1000]);
  if (L >= 12 && L <= 13 && !m[2]) tries.push(['milliseconds', n]);
  if (L >= 15 && L <= 16 && !m[2]) tries.push(['microseconds', n / 1e3]);
  if (L >= 18 && L <= 19 && !m[2]) tries.push(['nanoseconds', n / 1e6]);
  for (const [unit, ms] of tries) if (plausibleMs(ms)) return { unit, ms };
  return null;
}
det((s, ctx) => {
  const t = tsFromNumber(s);
  if (!t) return null;
  return { kind: 'timestamp', label: 'Unix timestamp', confidence: t.unit === 'nanoseconds' ? 0.55 : 0.8, summary: `${new Date(t.ms).toISOString()} · ${rel(t.ms, ctx.now)}`, fields: [{ k: 'Unit', v: t.unit }, ...timeFields(t.ms, ctx.now)] };
});
det((s, ctx) => {
  if (!/^\d{17,19}$/.test(s)) return null;
  const id = BigInt(s), fields = [];
  for (const [name, epoch] of [['Discord', 1420070400000], ['Twitter / X', 1288834974657]]) {
    const ms = Number(id >> 22n) + epoch;
    if (ms > epoch + 864e5 && ms < ctx.now + 864e5) fields.push({ k: `If ${name}`, v: `${new Date(ms).toISOString()} (${rel(ms, ctx.now)})` });
  }
  if (!fields.length) return null;
  fields.push({ k: 'Worker / sequence bits', v: `${Number((id >> 12n) & 0x3ffn)} / ${Number(id & 0xfffn)}` });
  return { kind: 'snowflake', label: 'Snowflake ID', confidence: 0.6, summary: 'time-ordered 64-bit ID', fields };
});
det((s, ctx) => {
  if (s.length > 48 || s.length < 8) return null;
  const iso = /^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?\s?(Z|[+-]\d{2}:?\d{2})?)?$/.test(s);
  const rfc = /^(Mon|Tue|Wed|Thu|Fri|Sat|Sun),? \d{1,2} (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} \d{2}:\d{2}(:\d{2})? ?(GMT|UTC|[+-]\d{4}|[A-Z]{2,4})?$/.test(s)
    || /^(Mon|Tue|Wed|Thu|Fri|Sat|Sun) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +\d{1,2} (\d{4} )?\d{2}:\d{2}:\d{2}( \w+)?( \d{4})?( \(.*\))?$/.test(s);
  if (!iso && !rfc) return null;
  const ms = Date.parse(iso ? s.replace(' ', 'T').replace(/\s/g, '') : s);
  if (!validMs(ms)) return null;
  const notes = [];
  if (iso && !/(Z|[+-]\d{2}:?\d{2})$/.test(s)) notes.push(s.length === 10 ? 'Date only: read as midnight UTC.' : 'No zone given: read as your local time.');
  const d = new Date(ms);
  const day = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'][d.getUTCDay()];
  return { kind: 'date', label: iso ? 'ISO 8601 date' : 'Date string', confidence: 0.88, summary: `${rel(ms, ctx.now)} · ${day} (UTC)`, fields: timeFields(ms, ctx.now), warnings: notes };
});

// --- colour
function parseColor(s) {
  let m;
  if ((m = s.match(/^#([0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})$/i))) {
    let h = m[1]; if (h.length <= 4) h = [...h].map((c) => c + c).join('');
    return { r: parseInt(h.slice(0, 2), 16), g: parseInt(h.slice(2, 4), 16), b: parseInt(h.slice(4, 6), 16), a: h.length === 8 ? parseInt(h.slice(6), 16) / 255 : 1 };
  }
  if ((m = s.match(/^rgba?\(\s*([\d.]+%?)[\s,]+([\d.]+%?)[\s,]+([\d.]+%?)(?:\s*[,/]\s*([\d.]+%?))?\s*\)$/i))) {
    const ch = (x) => (x.endsWith('%') ? parseFloat(x) * 2.55 : parseFloat(x));
    const a = m[4] ? (m[4].endsWith('%') ? parseFloat(m[4]) / 100 : parseFloat(m[4])) : 1;
    const c = { r: ch(m[1]), g: ch(m[2]), b: ch(m[3]), a };
    return [c.r, c.g, c.b].every((x) => x >= 0 && x <= 255) ? c : null;
  }
  if ((m = s.match(/^hsla?\(\s*([\d.]+)(?:deg)?[\s,]+([\d.]+)%[\s,]+([\d.]+)%(?:\s*[,/]\s*([\d.]+%?))?\s*\)$/i))) {
    const h = (parseFloat(m[1]) % 360) / 360, sat = parseFloat(m[2]) / 100, l = parseFloat(m[3]) / 100;
    const a = m[4] ? (m[4].endsWith('%') ? parseFloat(m[4]) / 100 : parseFloat(m[4])) : 1;
    const q = l < 0.5 ? l * (1 + sat) : l + sat - l * sat, p = 2 * l - q;
    const f = (t) => { t = (t + 1) % 1; return t < 1 / 6 ? p + (q - p) * 6 * t : t < 1 / 2 ? q : t < 2 / 3 ? p + (q - p) * (2 / 3 - t) * 6 : p; };
    return { r: f(h + 1 / 3) * 255, g: f(h) * 255, b: f(h - 1 / 3) * 255, a };
  }
  return null;
}
function colorNode(c, confidence) {
  const R = Math.round(c.r), G = Math.round(c.g), B = Math.round(c.b);
  const hex = '#' + [R, G, B].map((x) => x.toString(16).padStart(2, '0')).join('') + (c.a < 1 ? Math.round(c.a * 255).toString(16).padStart(2, '0') : '');
  const [r, g, b] = [R / 255, G / 255, B / 255];
  const mx = Math.max(r, g, b), mn = Math.min(r, g, b), l = (mx + mn) / 2, dd = mx - mn;
  let h = 0, sat = 0;
  if (dd) { sat = dd / (1 - Math.abs(2 * l - 1)); h = mx === r ? ((g - b) / dd) % 6 : mx === g ? (b - r) / dd + 2 : (r - g) / dd + 4; h = (h * 60 + 360) % 360; }
  const lin = (x) => (x <= 0.04045 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4);
  const [lr, lg, lb] = [lin(r), lin(g), lin(b)];
  const Y = 0.2126 * lr + 0.7152 * lg + 0.0722 * lb;
  const l_ = Math.cbrt(0.4122214708 * lr + 0.5363325363 * lg + 0.0514459929 * lb), m_ = Math.cbrt(0.2119034982 * lr + 0.6806995451 * lg + 0.1073969566 * lb), s_ = Math.cbrt(0.0883024619 * lr + 0.2817188376 * lg + 0.6299787005 * lb);
  const OL = 0.2104542553 * l_ + 0.793617785 * m_ - 0.0040720468 * s_, Oa = 1.9779984951 * l_ - 2.428592205 * m_ + 0.4505937099 * s_, Ob = 0.0259040371 * l_ + 0.7827717662 * m_ - 0.808675766 * s_;
  const C = Math.hypot(Oa, Ob), H = (Math.atan2(Ob, Oa) * 180 / Math.PI + 360) % 360;
  const cw = 1.05 / (Y + 0.05), cb = (Y + 0.05) / 0.05;
  const grade = (x) => (x >= 7 ? 'AAA' : x >= 4.5 ? 'AA' : x >= 3 ? 'AA large text only' : 'fails');
  const alpha = c.a < 1 ? ` / ${+c.a.toFixed(2)}` : '';
  return {
    kind: 'color', label: 'Colour', confidence, summary: `${hex} · ${cw > cb ? 'white' : 'black'} text reads best on it`, color: `rgb(${R} ${G} ${B}${alpha})`,
    fields: [
      { k: 'Hex', v: hex }, { k: 'RGB', v: `rgb(${R} ${G} ${B}${alpha})` },
      { k: 'HSL', v: `hsl(${Math.round(h)} ${Math.round(sat * 100)}% ${Math.round(l * 100)}%${alpha})` },
      { k: 'OKLCH', v: `oklch(${(OL * 100).toFixed(1)}% ${C.toFixed(3)} ${C < 0.002 ? 0 : H.toFixed(1)}${alpha})` },
      { k: 'Contrast with white', v: `${cw.toFixed(2)}:1 — ${grade(cw)}`, tone: cw >= 4.5 ? 'good' : cw >= 3 ? 'warn' : 'bad' },
      { k: 'Contrast with black', v: `${cb.toFixed(2)}:1 — ${grade(cb)}`, tone: cb >= 4.5 ? 'good' : cb >= 3 ? 'warn' : 'bad' },
    ],
  };
}
det((s) => {
  if (s.length > 40) return null;
  const c = parseColor(s);
  if (c) return colorNode(c, 0.9);
  if (/^[0-9a-f]{6}$/i.test(s) && /[a-f]/i.test(s)) return colorNode(parseColor('#' + s), /\d/.test(s) ? 0.45 : 0.15);
  return null;
});

// --- cron
const MON = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'];
const DOW = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'];
function cronField(str, min, max, names, base = 0) {
  const set = new Set(); let any = false, step = null;
  for (const item of str.toLowerCase().split(',')) {
    const m = item.match(/^(\*|\?|[a-z0-9]+)(?:-([a-z0-9]+))?(?:\/(\d+))?$/);
    if (!m) return null;
    const val = (x) => { const i = names ? names.indexOf(x) : -1; return i >= 0 ? i + base : /^\d+$/.test(x) ? +x : NaN; };
    let lo, hi; const st = m[3] ? +m[3] : 1;
    if (!st) return null;
    if (m[1] === '*' || m[1] === '?') { lo = min; hi = max; if (!m[3] && !m[2]) any = true; else if (str.split(',').length === 1) step = st; }
    else { lo = val(m[1]); hi = m[2] ? val(m[2]) : m[3] ? max : lo; }
    if (Number.isNaN(lo) || Number.isNaN(hi) || lo < min || hi > max || lo > hi) return null;
    for (let v = lo; v <= hi; v += st) set.add(v);
  }
  return { any, step, set, list: [...set].sort((a, b) => a - b) };
}
function runs(list, name = String) {
  const out = []; let i = 0;
  while (i < list.length) {
    let j = i;
    while (j + 1 < list.length && list[j + 1] === list[j] + 1) j++;
    out.push(j - i >= 2 ? `${name(list[i])}–${name(list[j])}` : j > i ? `${name(list[i])}, ${name(list[j])}` : name(list[i]));
    i = j + 1;
  }
  return out.join(', ');
}
const p2 = (n) => String(n).padStart(2, '0');
function parseCron(s) {
  const macros = { '@yearly': '0 0 1 1 *', '@annually': '0 0 1 1 *', '@monthly': '0 0 1 * *', '@weekly': '0 0 * * 0', '@daily': '0 0 * * *', '@midnight': '0 0 * * *', '@hourly': '0 * * * *' };
  const expr = macros[s.toLowerCase()] || s;
  let t = expr.trim().split(/\s+/);
  let sec = null;
  if (t.length === 6) { sec = cronField(t[0], 0, 59); if (!sec) return null; t = t.slice(1); }
  if (t.length !== 5) return null;
  const min = cronField(t[0], 0, 59), hour = cronField(t[1], 0, 23), dom = cronField(t[2], 1, 31), mon = cronField(t[3], 1, 12, MON, 1), dow = cronField(t[4], 0, 7, DOW);
  if (!min || !hour || !dom || !mon || !dow) return null;
  if (dow.set.has(7)) { dow.set.delete(7); dow.set.add(0); dow.list = [...dow.set].sort((a, b) => a - b); }
  return { sec, min, hour, dom, mon, dow, raw: t };
}
function describeCron(c) {
  const { min, hour, dom, mon, dow } = c;
  let time;
  const one = (f) => f.list.length === 1;
  if (min.any && hour.any) time = 'Every minute';
  else if (min.step && hour.any) time = `Every ${min.step} minutes`;
  else if (one(min) && one(hour)) time = `At ${p2(hour.list[0])}:${p2(min.list[0])}`;
  else if (one(min) && hour.any) time = min.list[0] === 0 ? 'Every hour, on the hour' : `Every hour at minute ${min.list[0]}`;
  else if (one(min) && hour.step) time = `Every ${hour.step} hours at minute ${min.list[0]}`;
  else if (one(min) && hour.list.length <= 6) time = 'At ' + hour.list.map((h) => `${p2(h)}:${p2(min.list[0])}`).join(', ');
  else {
    const m = min.any ? 'Every minute' : min.step ? `Every ${min.step} minutes` : `At minute ${runs(min.list)}`;
    const h = hour.any ? '' : hour.step ? ` of every ${hour.step === 2 ? 'other' : hour.step + 'th'} hour` : ` during hour${one(hour) ? '' : 's'} ${runs(hour.list, p2)}`;
    time = m + h;
  }
  const cap = (x) => x[0].toUpperCase() + x.slice(1);
  const parts = [];
  const d = dom.any ? null : dom.step ? `every ${dom.step} days of the month` : `day ${runs(dom.list)} of the month`;
  const w = dow.any ? null : runs(dow.list, (i) => cap(DOW[i]));
  if (d && w) parts.push(`on ${d} or on ${w}`); else if (d) parts.push(`on ${d}`); else if (w) parts.push(`on ${w}`);
  if (!mon.any) parts.push(`in ${runs(mon.list, (i) => cap(MON[i - 1]))}`);
  if (!d && !w && !/^Every/.test(time)) parts.unshift('every day');
  return [time, ...parts].join(' ');
}
function nextCron(c, from, count = 5) {
  const out = []; const d = new Date(from); d.setSeconds(0, 0); d.setMinutes(d.getMinutes() + 1);
  for (let guard = 0; guard < 200000 && out.length < count; guard++) {
    if (!c.mon.set.has(d.getMonth() + 1)) { d.setMonth(d.getMonth() + 1, 1); d.setHours(0, 0, 0, 0); continue; }
    const domOk = c.dom.set.has(d.getDate()), dowOk = c.dow.set.has(d.getDay());
    const dayOk = c.dom.any && c.dow.any ? true : c.dom.any ? dowOk : c.dow.any ? domOk : domOk || dowOk;
    if (!dayOk) { d.setDate(d.getDate() + 1); d.setHours(0, 0, 0, 0); continue; }
    if (!c.hour.set.has(d.getHours())) { d.setHours(d.getHours() + 1, 0, 0, 0); continue; }
    if (!c.min.set.has(d.getMinutes())) { d.setMinutes(d.getMinutes() + 1); continue; }
    out.push(d.getTime()); d.setMinutes(d.getMinutes() + 1);
  }
  return out;
}
det((s, ctx) => {
  if (s.length > 120 || /\n/.test(s)) return null;
  if (s.toLowerCase() === '@reboot') return { kind: 'cron', label: 'Cron schedule', confidence: 0.9, summary: 'Once, at startup', fields: [] };
  if (!/^@\w+$/.test(s) && !/^(\S+\s+){4,5}\S+$/.test(s)) return null;
  const c = parseCron(s);
  if (!c) return null;
  const desc = describeCron(c);
  const next = nextCron(c, ctx.now);
  const fields = [{ k: 'Meaning', v: desc + (c.sec ? ` (seconds field: ${c.sec.any ? 'every second' : runs(c.sec.list)})` : '') }];
  next.forEach((t, i) => fields.push({ k: i ? `then` : 'Next run', v: `${localStr(t)} (${rel(t, ctx.now)})` }));
  if (next.length >= 2) {
    const gaps = next.slice(1).map((t, i) => t - next[i]);
    if (gaps.every((g) => g === gaps[0])) fields.push({ k: 'Interval', v: duration(gaps[0]) });
  }
  const warnings = [];
  if (!c.dom.any && !c.dow.any) warnings.push('Day-of-month and day-of-week are both set: cron runs when either matches, not both.');
  if (!next.length) warnings.push('This schedule never fires (for example, 31 February).');
  const strong = /[*\/@]/.test(s) || /[a-z]{3}/i.test(s);
  return { kind: 'cron', label: 'Cron schedule', confidence: strong ? 0.88 : 0.4, summary: desc, fields, warnings };
});

// --- IP addresses
det((s) => {
  const m = s.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?(?::(\d{1,5}))?$/);
  if (!m) return null;
  const o = m.slice(1, 5).map(Number);
  if (o.some((x) => x > 255) || (m[5] && +m[5] > 32)) return null;
  const n = ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0;
  const ip = (x) => [x >>> 24, (x >>> 16) & 255, (x >>> 8) & 255, x & 255].join('.');
  const inNet = (base, bits) => (n >>> (32 - bits)) === (base >>> (32 - bits));
  const A = (a, b, c, d) => ((a << 24) | (b << 16) | (c << 8) | d) >>> 0;
  const kinds = [[A(10, 0, 0, 0), 8, 'private (RFC 1918)'], [A(172, 16, 0, 0), 12, 'private (RFC 1918)'], [A(192, 168, 0, 0), 16, 'private (RFC 1918)'], [A(127, 0, 0, 0), 8, 'loopback'], [A(169, 254, 0, 0), 16, 'link-local'], [A(100, 64, 0, 0), 10, 'carrier-grade NAT (also Tailscale)'], [A(224, 0, 0, 0), 4, 'multicast'], [A(240, 0, 0, 0), 4, 'reserved'], [A(0, 0, 0, 0), 8, '"this network"'], [A(192, 0, 2, 0), 24, 'documentation'], [A(198, 51, 100, 0), 24, 'documentation'], [A(203, 0, 113, 0), 24, 'documentation'], [A(198, 18, 0, 0), 15, 'benchmarking']];
  const kind = (kinds.find(([b, bits]) => inNet(b, bits)) || [0, 0, 'public'])[2];
  const fields = [{ k: 'Scope', v: kind }, { k: 'As integer', v: String(n) }, { k: 'As hex', v: '0x' + n.toString(16).padStart(8, '0') }];
  let summary = kind;
  if (m[6]) fields.push({ k: 'Port', v: m[6] });
  if (m[5]) {
    const bits = +m[5], mk = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    const net = (n & mk) >>> 0, bc = (net | ~mk) >>> 0, count = 2 ** (32 - bits);
    fields.push({ k: 'Netmask', v: ip(mk) }, { k: 'Network', v: `${ip(net)}/${bits}` }, { k: 'Broadcast', v: ip(bc) }, { k: 'Usable hosts', v: bits >= 31 ? num(count) : `${num(count - 2)} (${ip(net + 1)} – ${ip(bc - 1)})` }, { k: 'Total addresses', v: num(count) });
    summary = `${num(count)} addresses · ${kind}`;
    if (net !== n) fields.push({ k: 'Note', v: `${ip(n)} is a host inside this block, not its network address`, tone: 'warn' });
  }
  return { kind: 'ip', label: m[5] ? 'IPv4 CIDR block' : 'IPv4 address', confidence: 0.9, summary, fields };
});
det((s) => {
  const m = s.match(/^\[?([0-9a-f:.]+)\]?(?:\/(\d{1,3}))?$/i);
  if (!m || !m[1].includes(':') || (m[1].match(/:/g) || []).length < 2) return null;
  let canon; try { canon = new URL(`http://[${m[1]}]/`).hostname.slice(1, -1); } catch { return null; }
  const [head, tail] = canon.split('::');
  const h = head ? head.split(':') : [], t = tail !== undefined ? (tail ? tail.split(':') : []) : null;
  const groups = t === null ? h : [...h, ...new Array(8 - h.length - t.length).fill('0'), ...t];
  const full = groups.map((g) => g.padStart(4, '0')).join(':');
  const first = parseInt(groups[0], 16);
  const kind = canon === '::1' ? 'loopback' : canon === '::' ? 'unspecified' : (first & 0xffc0) === 0xfe80 ? 'link-local' : (first & 0xfe00) === 0xfc00 ? 'unique local (private)' : (first & 0xff00) === 0xff00 ? 'multicast' : full.startsWith('0000:0000:0000:0000:0000:ffff:') ? 'IPv4-mapped' : full.startsWith('2001:0db8:') ? 'documentation' : 'global unicast';
  const fields = [{ k: 'Compressed', v: canon }, { k: 'Expanded', v: full }, { k: 'Scope', v: kind }];
  if (kind === 'IPv4-mapped') fields.push({ k: 'IPv4', v: `${parseInt(groups[6], 16) >> 8}.${parseInt(groups[6], 16) & 255}.${parseInt(groups[7], 16) >> 8}.${parseInt(groups[7], 16) & 255}` });
  if (m[2]) fields.push({ k: 'Prefix', v: `/${m[2]} — 2^${128 - +m[2]} addresses` });
  return { kind: 'ip', label: 'IPv6 address', confidence: 0.88, summary: kind, fields };
});

// --- cookies, query strings, percent-encoding, escapes, entities
det((s) => {
  if (/\n/.test(s) || !/^[^=;\s]+=[^;]*(;\s*[^=;\s]+(=[^;]*)?)+;?$/.test(s)) return null;
  const pairs = [...s.matchAll(/[^;\s][^;]*/g)].map((m) => { const p = m[0], i = p.indexOf('='); return i < 0 ? [p, ''] : [p.slice(0, i), p.slice(i + 1), m.index + i + 1, m.index + p.length]; });
  const attrs = /^(path|domain|expires|max-age|secure|httponly|samesite|priority|partitioned)$/i;
  const isSet = pairs.slice(1).some(([k]) => attrs.test(k));
  const fields = [], children = [], warnings = [];
  pairs.forEach(([k, v, a, b], i) => {
    let dv = v; try { dv = decodeURIComponent(v); } catch {}
    const seal = a === undefined ? undefined : splice(s, a, b, (n) => (dv !== v || /[;,\s]/.test(n) && !/^expires$/i.test(k) ? encodeURIComponent(n) : n));
    fields.push({ k, v: dv || '(flag)' });
    if (!(isSet && i > 0 && attrs.test(k)) && dv.length >= 8) children.push({ label: k, input: dv, seal });
    else if (/^expires$/i.test(k)) children.push({ label: k, input: dv, seal });
  });
  if (isSet) {
    const has = (n) => pairs.some(([k]) => k.toLowerCase() === n);
    if (!has('secure')) warnings.push('No Secure attribute: sent over plain http too.');
    if (!has('httponly')) warnings.push('No HttpOnly attribute: readable from page scripts.');
    if (!has('samesite')) warnings.push('No SameSite attribute: browsers default to Lax.');
  }
  return { kind: 'cookie', label: isSet ? 'Set-Cookie value' : 'Cookie header', confidence: 0.72, summary: isSet ? `sets "${pairs[0][0]}"` : plural(pairs.length, 'cookie'), fields, children, warnings };
});
det((s) => {
  const q = s.replace(/^\?/, '');
  if (/\s/.test(q) || !/^[^=&]+=[^&]*(&[^=&]+(=[^&]*)?)+$/.test(q)) return null;
  const sp = [...new URLSearchParams(q)];
  const spans = querySpans(s, s.length - q.length, s.length);
  const fields = sp.map(([k, v]) => ({ k, v: v || '(empty)' }));
  return { kind: 'query', label: 'Query string', confidence: 0.75, summary: plural(sp.length, 'parameter'), fields, children: sp.map(([k, v], i) => ({ label: k, input: v, i })).filter((c) => c.input.length >= 8).map(({ label, input, i }) => ({ label, input, seal: spans[i] && sealQuery(s, spans[i]) })) };
});
det((s) => {
  const n = (s.match(/%[0-9a-f]{2}/gi) || []).length;
  if (!n) return null;
  let d; try { d = decodeURIComponent(s.replace(/\+/g, n * 3 > s.length / 4 ? ' ' : '+')); } catch { return null; }
  if (d === s) return null;
  return { kind: 'percent', label: 'Percent-encoded text', confidence: Math.min(0.7, 0.35 + n * 0.08), summary: `${plural(n, 'escape')} decoded`, fields: [], children: [{ label: 'decoded', input: d, seal: (v) => {
    const e = /[:/?#&=]/.test(s) ? encodeURI(v) : encodeURIComponent(v);
    return s.includes('+') && !s.includes('%20') && !d.includes('+') ? e.replace(/%20/g, '+') : e;
  } }] };
});
det((s) => {
  const re = /\\(u\{[0-9a-f]{1,6}\}|u[0-9a-f]{4}|x[0-9a-f]{2}|[nrt"'\\\/])/gi;
  const n = (s.match(re) || []).length;
  if (n < 1 || (n < 2 && !/\\u|\\x/i.test(s))) return null;
  const d = s.replace(re, (_, e) => {
    const c = e[0].toLowerCase();
    if (c === 'u') return String.fromCodePoint(parseInt(e.replace(/[u{}]/gi, ''), 16) || 0xfffd);
    if (c === 'x') return String.fromCharCode(parseInt(e.slice(1), 16));
    return ({ n: '\n', r: '\r', t: '\t' })[c] ?? e;
  });
  return { kind: 'escaped', label: 'Backslash-escaped text', confidence: Math.min(0.6, 0.3 + n * 0.05), summary: `${plural(n, 'escape sequence')}`, fields: [], children: [{ label: 'unescaped', input: d, seal: (v) => v.replace(/[\\\n\r\t]|[^\x20-\x7e]/g, (c) => ({ '\\': '\\\\', '\n': '\\n', '\r': '\\r', '\t': '\\t' })[c] ?? '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0')).replace(/"/g, s.includes('\\"') ? '\\"' : '"') }] };
});
det((s) => {
  const ENT = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: '\u00a0', copy: '©', reg: '®', hellip: '…', mdash: '—', ndash: '–', lsquo: '‘', rsquo: '’', ldquo: '“', rdquo: '”', trade: '™', euro: '€', pound: '£', deg: '°', times: '×' };
  const re = /&(#x[0-9a-f]+|#\d+|[a-z]+);/gi;
  let n = 0;
  const d = s.replace(re, (all, e) => {
    let r;
    if (e[0] === '#') { const cp = e[1].toLowerCase() === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10); r = cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : null; }
    else r = ENT[e.toLowerCase()] ?? null;
    if (r == null) return all;
    n++; return r;
  });
  if (!n) return null;
  return { kind: 'entities', label: 'HTML-escaped text', confidence: Math.min(0.6, 0.3 + n * 0.06), summary: `${plural(n, 'entity', )} decoded`.replace('entitys', 'entities'), fields: [], children: [{ label: 'decoded', input: d, seal: (v) => v.replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' })[c]).replace(/"/g, /&quot;|&#34;/.test(s) ? '&quot;' : '"') }] };
});

// --- SVG markup
det((s) => {
  if (!/^(<\?xml[^>]*\?>\s*)?(<!--[\s\S]*?-->\s*)?(<!DOCTYPE[^>]*>\s*)?<svg[\s>]/i.test(s) || !/<\/svg>\s*$/i.test(s)) return null;
  const vb = s.match(/viewBox\s*=\s*["']([^"']+)["']/i);
  const fields = [{ k: 'Size', v: humanBytes(te.encode(s).length) }, { k: 'Elements', v: num((s.match(/<[a-zA-Z]/g) || []).length) }];
  if (vb) fields.push({ k: 'viewBox', v: vb[1] });
  const warnings = /<script|\son\w+\s*=|javascript:/i.test(s) ? ['Contains script or event handlers. Shown here as an inert image.'] : [];
  return { kind: 'svg', label: 'SVG image', confidence: 0.9, summary: vb ? `viewBox ${vb[1]}` : 'vector image', fields, warnings, image: { mime: 'image/svg+xml', bytes: te.encode(s) } };
});

// --- hex
det((s) => {
  const m = s.match(/^(?:0x)?((?:[0-9a-f]{2}(?:\r\n|[\s:,-])?)+)$/i);
  if (!m) return null;
  const sep = /[\s:,-]/.test(m[1]);
  const hex = m[1].replace(/[\s:,-]/g, '');
  if (hex.length % 2 || hex.length < (sep ? 4 : 8)) return null;
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
  const digest = { 16: 'MD5 or 128-bit value', 20: 'SHA-1 digest or git object ID', 28: 'SHA-224 digest', 32: 'SHA-256 digest or 256-bit key', 48: 'SHA-384 digest', 64: 'SHA-512 digest' }[bytes.length];
  const onlyDigits = /^\d+$/.test(hex);
  const isMac = bytes.length === 6 && /^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i.test(s);
  const text = tryText(bytes);
  const fields = [{ k: 'Length', v: `${plural(bytes.length, 'byte')} (${bytes.length * 8} bits)` }];
  if (digest && !sep && !text) fields.push({ k: 'Likely', v: digest });
  if (isMac) fields.push({ k: 'Likely', v: `MAC address${bytes[0] & 2 ? ', locally administered (randomised)' : ', vendor-assigned'}` });
  fields.push({ k: 'Base64', v: bytesToB64(bytes) });
  const showChild = text || !(digest || isMac);
  return {
    kind: 'hex', label: 'Hex bytes', confidence: onlyDigits ? 0.15 : sep ? 0.7 : 0.62,
    summary: isMac ? 'MAC address' : digest && !text ? `${bytes.length * 8}-bit value · ${digest}` : plural(bytes.length, 'byte'),
    fields, children: showChild ? [{ label: 'bytes', input: bytes, seal: (v) => {
      const gap = sep ? m[1].match(/[\s:,-]/)[0] : '', h = bytesToHex(toBytes(v), gap);
      return (/^0x/i.test(s) ? s.slice(0, 2) : '') + (/[A-F]/.test(hex) ? h.toUpperCase() : h);
    } }] : [],
  };
});
function bytesToB64(b) {
  let s = '';
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
  return btoa(s);
}

// --- base64
det((s) => {
  const compact = s.replace(/\s+/g, '');
  if (compact.length < 8 || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(compact)) return null;
  const bytes = b64ToBytes(compact);
  if (!bytes || !bytes.length) return null;
  const url = /[-_]/.test(compact), padded = compact.endsWith('=');
  const text = tryText(bytes);
  const magic = sniff(bytes);
  const diverse = /[a-z]/.test(compact) && /[A-Z]/.test(compact) && /\d/.test(compact);
  let confidence;
  if (magic) confidence = 0.86;
  else if (text) confidence = compact.length >= 16 ? 0.78 : (padded || diverse ? 0.6 : 0.3);
  else confidence = compact.length >= 20 && (diverse || padded) ? 0.5 : 0.1;
  if (/^\d+$/.test(compact) || /^[0-9a-f]+$/i.test(compact)) confidence = Math.min(confidence, 0.25);
  if (/^[A-Za-z]+$/.test(compact) && !padded && !text) confidence = 0.05;
  return {
    kind: 'base64', label: url ? 'Base64 (URL-safe)' : 'Base64', confidence,
    summary: `${plural(bytes.length, 'byte')}${magic ? ' · ' + magic : text ? ' of text' : ' of binary'}`,
    fields: [{ k: 'Decoded length', v: plural(bytes.length, 'byte') }, ...(text ? [] : [{ k: 'Hex', v: short(bytesToHex(bytes), 96) }])],
    children: [{ label: 'decoded', input: bytes, seal: (v) => {
      let o = bytesToB64(toBytes(v));
      const line = s.search(/\s/);
      if (url || (!padded && !/[+/]/.test(compact))) o = o.replace(/\+/g, '-').replace(/\//g, '_');
      if (!padded && compact.length % 4) o = o.replace(/=+$/, '');
      return line > 0 ? o.match(new RegExp(`.{1,${line}}`, 'g')).join('\n') : o;
    } }],
  };
});

// --- plain numbers
det((s) => {
  let n = null, src = 'decimal';
  if (/^-?\d{1,15}$/.test(s)) n = Number(s);
  else if (/^0x[0-9a-f]{1,13}$/i.test(s)) { n = parseInt(s, 16); src = 'hex'; }
  else if (/^0b[01]{1,52}$/i.test(s)) { n = parseInt(s.slice(2), 2); src = 'binary'; }
  else if (/^0o[0-7]{1,17}$/i.test(s)) { n = parseInt(s.slice(2), 8); src = 'octal'; }
  if (n === null || !Number.isSafeInteger(n)) return null;
  const a = Math.abs(n);
  const fields = [{ k: 'Decimal', v: num(n) }, { k: 'Hex', v: (n < 0 ? '-' : '') + '0x' + a.toString(16) }, { k: 'Binary', v: (n < 0 ? '-' : '') + '0b' + a.toString(2) }, { k: 'Octal', v: (n < 0 ? '-' : '') + '0o' + a.toString(8) }];
  if (a >= 1024) fields.push({ k: 'As a byte count', v: humanBytes(a) });
  if (a >= 60 && a < 1e9) fields.push({ k: 'As seconds', v: duration(a * 1000) });
  if (a >= 1000 && a < 1e12 && src === 'decimal') fields.push({ k: 'As milliseconds', v: duration(a) });
  if (a >= 32 && a <= 0x10ffff && src !== 'decimal') { try { fields.push({ k: 'As a code point', v: `${String.fromCodePoint(a)}  U+${a.toString(16).toUpperCase().padStart(4, '0')}` }); } catch {} }
  if (/^[0-7]{3,4}$/.test(s)) {
    const perm = [...s.slice(-3)].map((d) => ((+d & 4 ? 'r' : '-') + (+d & 2 ? 'w' : '-') + (+d & 1 ? 'x' : '-'))).join('');
    fields.push({ k: 'As a file mode', v: perm });
  }
  if (a >= 100 && a <= 599 && src === 'decimal' && HTTP[a]) fields.push({ k: 'As an HTTP status', v: HTTP[a] });
  return { kind: 'number', label: src === 'decimal' ? 'Integer' : `Integer (${src})`, confidence: src === 'decimal' ? 0.3 : 0.8, summary: src === 'decimal' ? `0x${a.toString(16)} in hex` : `${num(n)} in decimal`, fields };
});
const HTTP = { 200: 'OK', 201: 'Created', 202: 'Accepted', 204: 'No Content', 206: 'Partial Content', 301: 'Moved Permanently', 302: 'Found', 303: 'See Other', 304: 'Not Modified', 307: 'Temporary Redirect', 308: 'Permanent Redirect', 400: 'Bad Request', 401: 'Unauthorized (not authenticated)', 403: 'Forbidden (authenticated, not allowed)', 404: 'Not Found', 405: 'Method Not Allowed', 408: 'Request Timeout', 409: 'Conflict', 410: 'Gone', 413: 'Content Too Large', 415: 'Unsupported Media Type', 418: "I'm a teapot", 422: 'Unprocessable Content', 425: 'Too Early', 429: 'Too Many Requests', 431: 'Request Header Fields Too Large', 451: 'Unavailable For Legal Reasons', 500: 'Internal Server Error', 501: 'Not Implemented', 502: 'Bad Gateway', 503: 'Service Unavailable', 504: 'Gateway Timeout', 529: 'Overloaded (non-standard)' };

// --- text fallback (always matches)
const INVISIBLE = { 0x200b: 'ZERO WIDTH SPACE', 0x200c: 'ZERO WIDTH NON-JOINER', 0x200d: 'ZERO WIDTH JOINER', 0x2060: 'WORD JOINER', 0xfeff: 'BYTE ORDER MARK', 0x00a0: 'NO-BREAK SPACE', 0x00ad: 'SOFT HYPHEN', 0x202a: 'LEFT-TO-RIGHT EMBEDDING', 0x202b: 'RIGHT-TO-LEFT EMBEDDING', 0x202d: 'LEFT-TO-RIGHT OVERRIDE', 0x202e: 'RIGHT-TO-LEFT OVERRIDE', 0x2066: 'LEFT-TO-RIGHT ISOLATE', 0x2067: 'RIGHT-TO-LEFT ISOLATE', 0x2068: 'FIRST STRONG ISOLATE', 0x2069: 'POP DIRECTIONAL ISOLATE', 0x202f: 'NARROW NO-BREAK SPACE', 0x2028: 'LINE SEPARATOR', 0x3000: 'IDEOGRAPHIC SPACE', 0x180e: 'MONGOLIAN VOWEL SEPARATOR' };
const EMBED = [
  ['JWT', /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g],
  ['URL', /\bhttps?:\/\/[^\s"'<>)\]}]+/g],
  ['UUID', /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi],
  ['secret', /\b(?:sk-ant-[\w-]{20,}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{40,}|AKIA[0-9A-Z]{16}|xox[baprs]-[\w-]{10,}|npm_[A-Za-z0-9]{36}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})\b/g],
  ['SSH key', /\bssh-(?:ed25519|rsa) AAAA[A-Za-z0-9+/]{40,}={0,2}/g],
  ['date', /\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})\b/g],
  ['timestamp', /(?<![\w.])1[5-9]\d{8}(?:\d{3})?(?![\w.])/g],
  ['IP', /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?(?![\w.])/g],
  ['base64', /(?<![\w+/=-])[A-Za-z0-9+/_-]{40,}={0,2}(?![\w+/=-])/g],
];
function textNode(s, depth) {
  const bytes = te.encode(s).length;
  const cps = [...s];
  const lines = s.split(/\r?\n/).length, words = (s.match(/\S+/g) || []).length;
  const fields = [{ k: 'Characters', v: num(cps.length) }, { k: 'UTF-8 bytes', v: num(bytes) }];
  if (lines > 1) fields.push({ k: 'Lines', v: num(lines) });
  if (words > 1) fields.push({ k: 'Words', v: num(words) });
  const warnings = [];
  const inv = new Map(); const scripts = new Set(); let nonAscii = 0;
  cps.forEach((ch, i) => {
    const cp = ch.codePointAt(0);
    if (cp > 127) nonAscii++;
    if (INVISIBLE[cp] && !(cp === 0xfeff && i === 0 && false)) { const e = inv.get(cp) || []; e.push(i); inv.set(cp, e); }
    if (cp >= 0xe0000 && cp <= 0xe007f) { const e = inv.get(-1) || []; e.push(i); inv.set(-1, e); }
    if (/\p{Script=Latin}/u.test(ch)) scripts.add('Latin'); else if (/\p{Script=Cyrillic}/u.test(ch)) scripts.add('Cyrillic'); else if (/\p{Script=Greek}/u.test(ch)) scripts.add('Greek');
  });
  for (const [cp, pos] of inv) {
    const name = cp === -1 ? 'Unicode TAG characters (hidden text)' : `${INVISIBLE[cp]} (U+${cp.toString(16).toUpperCase().padStart(4, '0')})`;
    warnings.push(`${pos.length}× ${name} at position ${pos.slice(0, 5).map((p) => p + 1).join(', ')}${pos.length > 5 ? '…' : ''}.`);
  }
  if (scripts.size > 1 && words <= 6) warnings.push(`Mixes ${[...scripts].join(' and ')} letters in one short string — a common look-alike trick.`);
  if (/\r\n/.test(s)) fields.push({ k: 'Line endings', v: /[^\r]\n/.test(s) ? 'mixed CRLF and LF' : 'CRLF (Windows)' });
  if (nonAscii && cps.length <= 24) fields.push({ k: 'Code points', v: cps.map((c) => 'U+' + c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')).join(' ') });
  const nfc = s.normalize('NFC');
  if (nfc !== s) fields.push({ k: 'Normalisation', v: 'not NFC — may compare unequal to a visually identical string', tone: 'warn' });
  const children = [];
  if (s.length < 3e5 && depth < 3) {
    const seen = new Set(); const spans = [];
    for (const [name, re] of EMBED) {
      for (const m of s.matchAll(re)) {
        const v = m[0].replace(/[.,;:]+$/, '');
        if (v === s || spans.some(([a, b]) => m.index >= a && m.index < b)) continue;
        if (name === 'IP' && v.split(/[./]/).slice(0, 4).some((x) => +x > 255)) continue;
        spans.push([m.index, m.index + v.length]); // a repeat is not opened twice, but its insides are not something else either
        if (seen.has(v)) continue;
        seen.add(v);
        children.push({ label: `${name} at ${num(m.index + 1)}`, input: v, pos: m.index, seal: splice(s, m.index, m.index + v.length) });
        if (children.length >= 12) break;
      }
      if (children.length >= 12) break;
    }
    children.sort((a, b) => a.pos - b.pos);
  }
  return {
    kind: 'text', label: 'Text', confidence: 0.2,
    summary: `${plural(cps.length, 'character')}${lines > 1 ? ` · ${num(lines)} lines` : ''}${children.length ? ` · ${children.length} recognisable ${children.length === 1 ? 'value' : 'values'} inside` : ''}`,
    fields, warnings, children, text: s,
  };
}

// ---------- several values in one paste ----------
// Whitespace is often part of one value (wrapped base64, spaced hex, cron, JSON), so a paste is split only when
// every piece is a complete value by itself and nothing better explains the whole.
const COMPLETE = new Set(['jwt', 'jwe', 'url', 'json', 'secret', 'datauri', 'curl', 'auth', 'ip', 'date', 'ulid', 'timestamp', 'snowflake', 'sshkey', 'traceparent', 'xray', 'custom']);
const LOOSE_WHOLE = new Set(['hex', 'base64', 'base32', 'url', 'query', 'percent', 'escaped', 'entities', 'number', 'text']);
const HEXISH = /^(?:0x)?(?:[0-9a-f]{2}){8,}$/i, B64ISH = /^[A-Za-z0-9+/_-]{14,}={0,2}$/;
function bestOf(s, ctx) {
  let best = null;
  for (const d of D) { try { const n = d(s, ctx); if (n && (!best || n.confidence > best.confidence)) best = n; } catch { /* no match */ } }
  return best;
}
/** 'value' (clearly complete), 'hex' or 'base64' (complete, unless it is one line of something longer), or null. */
function pieceKind(p, ctx, loose) {
  const n = bestOf(p, ctx);
  if (n && n.confidence >= 0.5 && (COMPLETE.has(n.kind) || (n.kind === 'uuid' && p.includes('-')) || (n.kind === 'cron' && n.confidence > 0.8) || (n.kind === 'color' && /^#|\(/.test(p)))) return 'value';
  if (HEXISH.test(p)) return 'hex';
  if (!B64ISH.test(p)) return null;
  const b = b64ToBytes(p);
  return b && (loose ? /\d|=/.test(p) : p.endsWith('=') || tryText(b) !== null || sniff(b)) ? 'base64' : null;
}
/** Could these be the lines of one long value? Wrapping makes every line the same length, except a shorter last one. */
function looksWrapped(pieces, newline) {
  const n = pieces[0].length, last = pieces.length - 1;
  if (pieces.some((p, i) => (i < last ? p.length !== n || p.endsWith('=') || /^0x/i.test(p) : p.length > n))) return false;
  if (!newline && ![16, 32, 60, 64, 76].includes(n)) return false;
  // Lines that each open as JSON, XML or a known file are separate values, whatever their length.
  return !pieces.every((p) => { const b = HEXISH.test(p) ? Uint8Array.from(p.match(/../g), (h) => parseInt(h, 16)) : b64ToBytes(p); return b && (sniff(b) || /^\s*[{[<]/.test(tryText(b) || '')); });
}
function spansOf(s, sep) {
  const out = []; let at = 0;
  const add = (a, b) => { while (a < b && /\s/.test(s[a])) a++; while (b > a && /\s/.test(s[b - 1])) b--; if (b > a) out.push([a, b]); };
  for (const m of s.matchAll(sep)) { add(at, m.index); at = m.index + m[0].length; if (out.length > 500) return []; }
  add(at, s.length);
  return out;
}
function jsonSpans(s) { // JSON objects or arrays back to back: {…} {…}
  const out = []; let i = 0;
  while (i < s.length) {
    if (/[\s,]/.test(s[i])) { i++; continue; }
    if (!'{['.includes(s[i])) return [];
    let depth = 0, str = false, j = i;
    for (; j < s.length; j++) {
      const c = s[j];
      if (str) { if (c === '\\') j++; else if (c === '"') str = false; } else if (c === '"') str = true;
      else if (c === '{' || c === '[') depth++; else if ((c === '}' || c === ']') && !--depth) break;
    }
    if (j >= s.length) return [];
    try { JSON.parse(s.slice(i, j + 1)); } catch { return []; }
    out.push([i, j + 1]); i = j + 1;
  }
  return out;
}
/** level: 'sure' (the default reading), 'maybe' (worth offering) or 'force' (they asked). */
function several(s, ctx, level) {
  if (s.length > 3e5 || !/[\s,;|]|[}\]][{[]/.test(s)) return null;
  const SEPS = [/\n/g, /[,;|]?\s+|[,;|](?=https?:\/\/)/g, /[,;|\s]+/g];
  let spans = null;
  const js = /^[{[]/.test(s) ? jsonSpans(s) : [];
  if (js.length > 1) spans = js;
  for (const sep of spans ? [] : SEPS) {
    const sp = spansOf(s, sep), pieces = sp.map(([a, b]) => s.slice(a, b));
    if (sp.length < 2) continue;
    // https://x.test/?urls=https://a.test,https://b.test is one URL holding a list
    if (level === 'sure' && sep !== SEPS[0] && pieces.some((p, i) => i < pieces.length - 1 && /^https?:.*https?:\/\//.test(p) && s[sp[i][1]] === ',')) return null;
    const kinds = []; for (const p of pieces) { const k = pieceKind(p, ctx, level !== 'sure'); if (!k) break; kinds.push(k); }
    if (kinds.length < pieces.length) continue;
    if (level === 'sure' && !kinds.includes('value') && looksWrapped(pieces, !/\S[^\S\n]+\S/.test(s))) return null;
    spans = sp; break;
  }
  if (!spans && level === 'force') spans = SEPS.slice(0, 2).map((x) => spansOf(s, x)).find((x) => x.length > 1);
  if (!spans) return null;
  const whole = level === 'force' ? null : bestOf(s, ctx);
  if (whole && !LOOSE_WHOLE.has(whole.kind) && whole.confidence > 0.6 && !(whole.kind === 'curl' && spans.every(([a]) => /^curl\s/.test(s.slice(a))))) return null;
  const shown = spans.slice(0, 50);
  return {
    kind: 'list', label: 'Several values', confidence: 0.99, summary: plural(spans.length, 'value'), truncated: spans.length > shown.length,
    fields: [{ k: 'Values', v: num(spans.length) + (spans.length > shown.length ? `, first ${shown.length} opened` : '') }], warnings: [],
    children: shown.map(([a, b], i) => ({ label: `value ${i + 1}`, input: s.slice(a, b), seal: splice(s, a, b) })),
  };
}

function detectAll(s, ctx, depth) {
  const out = [];
  if (s.length <= 4e6) {
    for (const d of D) {
      try { const n = d(s, ctx); if (n) out.push(n); } catch { /* a detector that throws simply does not match */ }
    }
  }
  out.push(textNode(s, depth));
  out.sort((a, b) => b.confidence - a.confidence);
  for (const n of out) { n.fields ||= []; n.warnings ||= []; n.children ||= []; }
  return out;
}
function quickKind(s, ctx) {
  if (s.length > 2e5) return null;
  const t = s.trim();
  for (const d of D) {
    try { const n = d(t, ctx); if (n && n.confidence >= 0.6 && n.kind !== 'number') return n.kind; } catch {}
  }
  return null;
}

// ---------- bytes ----------
function sniff(b) {
  const at = (sig, o = 0) => sig.every((x, i) => b[o + i] === x);
  if (at([0x1f, 0x8b])) return 'gzip';
  if (b.length > 2 && b[0] === 0x78 && [0x01, 0x5e, 0x9c, 0xda].includes(b[1]) && ((b[0] << 8) | b[1]) % 31 === 0) return 'zlib';
  if (at([0x89, 0x50, 0x4e, 0x47])) return 'PNG image';
  if (at([0xff, 0xd8, 0xff])) return 'JPEG image';
  if (at([0x47, 0x49, 0x46, 0x38])) return 'GIF image';
  if (at([0x52, 0x49, 0x46, 0x46]) && at([0x57, 0x45, 0x42, 0x50], 8)) return 'WebP image';
  if (at([0x25, 0x50, 0x44, 0x46])) return 'PDF document';
  if (at([0x50, 0x4b, 0x03, 0x04])) return 'ZIP archive';
  if (at([0x28, 0xb5, 0x2f, 0xfd])) return 'Zstandard data';
  if (at([0x42, 0x5a, 0x68])) return 'bzip2 data';
  if (at([0x00, 0x61, 0x73, 0x6d])) return 'WebAssembly module';
  if (at([0x53, 0x51, 0x4c, 0x69, 0x74, 0x65])) return 'SQLite database';
  if (at([0x7f, 0x45, 0x4c, 0x46])) return 'ELF binary';
  if (at([0xcf, 0xfa, 0xed, 0xfe]) || at([0xca, 0xfe, 0xba, 0xbe])) return 'Mach-O binary';
  if (b[0] === 0x30 && b.length > 8) { try { const n = der(b, 0); if (n.end === b.length) return 'ASN.1 DER'; } catch {} }
  return null;
}
async function inflate(bytes, format) {
  if (typeof DecompressionStream === 'undefined') throw new Error('no DecompressionStream');
  const ds = new DecompressionStream(format);
  const w = ds.writable.getWriter();
  w.write(bytes).catch(() => {}); w.close().catch(() => {});
  const r = ds.readable.getReader(); const chunks = []; let total = 0;
  for (;;) {
    const { done, value } = await r.read();
    if (done) break;
    total += value.length; if (total > 16e6) { await r.cancel(); throw new Error('too large'); }
    chunks.push(value);
  }
  const out = new Uint8Array(total); let o = 0;
  for (const c of chunks) { out.set(c, o); o += c.length; }
  return out;
}
async function deflate(bytes, format) {
  return new Uint8Array(await new Response(new Blob([bytes]).stream().pipeThrough(new CompressionStream(format))).arrayBuffer());
}
function imageDims(b, kind) {
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  try {
    if (kind === 'PNG image') return [dv.getUint32(16), dv.getUint32(20)];
    if (kind === 'GIF image') return [dv.getUint16(6, true), dv.getUint16(8, true)];
    if (kind === 'JPEG image') {
      let o = 2;
      while (o + 9 < b.length) {
        if (b[o] !== 0xff) { o++; continue; }
        const m = b[o + 1];
        if (m >= 0xc0 && m <= 0xcf && m !== 0xc4 && m !== 0xc8 && m !== 0xcc) return [dv.getUint16(o + 7), dv.getUint16(o + 5)];
        o += 2 + dv.getUint16(o + 2);
      }
    }
  } catch {}
  return null;
}

// ASN.1 DER
function der(b, o, end = b.length, depth = 0) {
  if (o + 2 > end) throw new Error('short');
  const tag = b[o]; let len = b[o + 1], p = o + 2;
  if (len & 0x80) { const n = len & 0x7f; if (!n || n > 4 || p + n > end) throw new Error('len'); len = 0; for (let i = 0; i < n; i++) len = len * 256 + b[p++]; }
  const e = p + len; if (e > end) throw new Error('overrun');
  const node = { tag, start: p, end: e, o };
  if (tag & 0x20 && depth < 24) { node.kids = []; let q = p; while (q < e) { const k = der(b, q, e, depth + 1); node.kids.push(k); q = k.end; } }
  return node;
}
function oid(b, n) {
  const out = []; let v = 0;
  for (let i = n.start; i < n.end; i++) { v = v * 128 + (b[i] & 0x7f); if (!(b[i] & 0x80)) { if (!out.length) { const f = Math.min(2, Math.floor(v / 40)); out.push(f, v - f * 40); } else out.push(v); v = 0; } }
  return out.join('.');
}
const OID = { '2.5.4.3': 'CN', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST', '2.5.4.10': 'O', '2.5.4.11': 'OU', '2.5.4.5': 'serialNumber', '1.2.840.113549.1.9.1': 'emailAddress', '0.9.2342.19200300.100.1.25': 'DC',
  '1.2.840.113549.1.1.1': 'RSA', '1.2.840.113549.1.1.5': 'SHA-1 with RSA', '1.2.840.113549.1.1.11': 'SHA-256 with RSA', '1.2.840.113549.1.1.12': 'SHA-384 with RSA', '1.2.840.113549.1.1.13': 'SHA-512 with RSA', '1.2.840.113549.1.1.10': 'RSA-PSS',
  '1.2.840.10045.2.1': 'EC', '1.2.840.10045.4.3.2': 'ECDSA with SHA-256', '1.2.840.10045.4.3.3': 'ECDSA with SHA-384', '1.2.840.10045.4.3.4': 'ECDSA with SHA-512', '1.3.101.112': 'Ed25519', '1.3.101.113': 'Ed448', '1.3.101.110': 'X25519',
  '1.2.840.10045.3.1.7': 'P-256', '1.3.132.0.34': 'P-384', '1.3.132.0.35': 'P-521', '1.3.132.0.10': 'secp256k1' };
const derStr = (b, n) => { try { return n.tag === 0x1e ? new TextDecoder('utf-16be').decode(b.subarray(n.start, n.end)) : new TextDecoder().decode(b.subarray(n.start, n.end)); } catch { return ''; } };
function derTime(b, n) {
  const s = derStr(b, n); let m;
  if (n.tag === 0x17 && (m = s.match(/^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?Z$/))) return Date.UTC((+m[1] < 50 ? 2000 : 1900) + +m[1], m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0));
  if (n.tag === 0x18 && (m = s.match(/^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?/))) return Date.UTC(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0));
  return NaN;
}
const derName = (b, n) => (n.kids || []).flatMap((set) => (set.kids || []).map((av) => { const id = oid(b, av.kids[0]); return `${OID[id] || id}=${derStr(b, av.kids[1])}`; })).join(', ');
function keyInfo(b, spki) {
  const alg = OID[oid(b, spki.kids[0].kids[0])] || oid(b, spki.kids[0].kids[0]);
  const bits = spki.kids[1];
  if (alg === 'RSA') { try { const k = der(b, bits.start + 1, bits.end); const mod = k.kids[0]; return `RSA ${(mod.end - mod.start - (b[mod.start] === 0 ? 1 : 0)) * 8} bits`; } catch { return 'RSA'; } }
  if (alg === 'EC') { const p = spki.kids[0].kids[1]; return `EC ${p ? OID[oid(b, p)] || oid(b, p) : ''}`.trim(); }
  return alg;
}
function certNode(b, root, ctx) {
  const tbs = root.kids[0]; const k = tbs.kids; let i = 0;
  let version = 1; if (k[0].tag === 0xa0) { version = b[k[0].kids[0].start] + 1; i = 1; }
  const serial = bytesToHex(b.subarray(k[i].start, k[i].end), ':');
  const issuerN = k[i + 2], validity = k[i + 3], subjectN = k[i + 4], spki = k[i + 5];
  const issuer = derName(b, issuerN), subject = derName(b, subjectN);
  const nb = derTime(b, validity.kids[0]), na = derTime(b, validity.kids[1]);
  if (!Number.isFinite(nb) || !Number.isFinite(na)) throw new Error('not a cert');
  const selfSigned = bytesToHex(b.subarray(issuerN.o, issuerN.end)) === bytesToHex(b.subarray(subjectN.o, subjectN.end));
  const sans = []; let ca = false;
  const ext = k.find((x) => x.tag === 0xa3);
  for (const e of ext?.kids?.[0]?.kids || []) {
    const id = oid(b, e.kids[0]); const oct = e.kids[e.kids.length - 1];
    try {
      const inner = der(b, oct.start, oct.end);
      if (id === '2.5.29.17') for (const g of inner.kids || []) { if (g.tag === 0x82 || g.tag === 0x81 || g.tag === 0x86) sans.push(derStr(b, g)); else if (g.tag === 0x87) { const a = b.subarray(g.start, g.end); sans.push(a.length === 4 ? a.join('.') : bytesToHex(a).match(/.{4}/g).join(':')); } }
      if (id === '2.5.29.19') ca = !!(inner.kids?.[0] && inner.kids[0].tag === 0x01 && b[inner.kids[0].start]);
    } catch {}
  }
  const expired = na < ctx.now, early = nb > ctx.now, soon = !expired && na - ctx.now < 30 * 864e5;
  const cn = (subject.match(/CN=([^,]+)/) || [])[1] || subject || '(no subject)';
  const warnings = [];
  if (expired) warnings.push(`Expired ${rel(na, ctx.now)}.`); else if (soon) warnings.push(`Expires ${rel(na, ctx.now)}.`);
  if (early) warnings.push(`Not valid until ${rel(nb, ctx.now)}.`);
  const sig = OID[oid(b, k[i + 1].kids[0])] || oid(b, k[i + 1].kids[0]);
  if (/SHA-1/.test(sig)) warnings.push('Signed with SHA-1, which browsers no longer trust.');
  const node = {
    kind: 'cert', label: 'X.509 certificate', confidence: 0.98,
    summary: `${cn} · ${expired ? 'expired ' + rel(na, ctx.now) : 'expires ' + rel(na, ctx.now)}`,
    fields: [
      { k: 'Subject', v: subject || '(empty)' }, { k: 'Issuer', v: selfSigned ? `${issuer} (self-signed)` : issuer },
      ...(sans.length ? [{ k: 'Valid for', v: sans.join(', ') }] : []),
      { k: 'Not before', v: `${new Date(nb).toISOString()} (${rel(nb, ctx.now)})`, tone: early ? 'warn' : undefined },
      { k: 'Not after', v: `${new Date(na).toISOString()} (${rel(na, ctx.now)})`, tone: expired ? 'bad' : soon ? 'warn' : 'good' },
      { k: 'Validity period', v: plural(Math.round((na - nb) / 864e5), 'day') },
      { k: 'Public key', v: keyInfo(b, spki) }, { k: 'Signature', v: sig },
      { k: 'Certificate authority', v: ca ? 'yes' : 'no' }, { k: 'Serial', v: serial }, { k: 'Version', v: `v${version}` },
    ],
    warnings, children: [],
    cert: {
      cn, subject, issuer, sans, ca, nb, na, selfSigned, sigAlg: sig,
      tbs: b.subarray(tbs.o, tbs.end), spki: b.subarray(spki.o, spki.end), signature: b.subarray(root.kids[2].start + 1, root.kids[2].end),
      subjectRaw: bytesToHex(b.subarray(subjectN.o, subjectN.end)), issuerRaw: bytesToHex(b.subarray(issuerN.o, issuerN.end)), key: keyInfo(b, spki),
    },
    enrich: async (n) => {
      if (!globalThis.crypto?.subtle) return;
      const h = new Uint8Array(await crypto.subtle.digest('SHA-256', b));
      n.fields.push({ k: 'SHA-256 fingerprint', v: bytesToHex(h, ':').toUpperCase() });
    },
  };
  return node;
}
function derOutline(b, n, depth = 0, out = []) {
  if (out.length > 60) return out;
  const T = { 0x01: 'BOOLEAN', 0x02: 'INTEGER', 0x03: 'BIT STRING', 0x04: 'OCTET STRING', 0x05: 'NULL', 0x06: 'OID', 0x0c: 'UTF8String', 0x13: 'PrintableString', 0x16: 'IA5String', 0x17: 'UTCTime', 0x18: 'GeneralizedTime', 0x30: 'SEQUENCE', 0x31: 'SET' };
  const name = T[n.tag] || (n.tag & 0x80 ? `[${n.tag & 0x1f}]` : `tag 0x${n.tag.toString(16)}`);
  let val = '';
  if (n.tag === 0x06) { const id = oid(b, n); val = ` ${id}${OID[id] ? ` (${OID[id]})` : ''}`; }
  else if ([0x0c, 0x13, 0x16, 0x17, 0x18].includes(n.tag)) val = ` "${short(derStr(b, n), 60)}"`;
  else if (n.tag === 0x02 && n.end - n.start <= 8) val = ` ${BigInt('0x' + (bytesToHex(b.subarray(n.start, n.end)) || '0'))}`;
  else if (!n.kids) val = ` (${plural(n.end - n.start, 'byte')})`;
  out.push('  '.repeat(depth) + name + val);
  for (const k of n.kids || []) derOutline(b, k, depth + 1, out);
  return out;
}

async function aBytes(bytes, depth, ctx, hint) {
  const magic = sniff(bytes);
  const size = { k: 'Size', v: humanBytes(bytes.length) };
  const mk = (n) => ({ fields: [], warnings: [], children: [], alts: [], ...n });
  if (magic === 'gzip' || magic === 'zlib') {
    try {
      const out = await inflate(bytes, magic === 'gzip' ? 'gzip' : 'deflate');
      const node = mk({ kind: magic, label: magic === 'gzip' ? 'Gzip' : 'Zlib (deflate)', confidence: 0.97, summary: `${humanBytes(bytes.length)} → ${humanBytes(out.length)} (${(out.length / bytes.length).toFixed(1)}×)`, fields: [{ k: 'Compressed', v: humanBytes(bytes.length) }, { k: 'Uncompressed', v: humanBytes(out.length) }] });
      if (magic === 'gzip' && bytes.length > 10) { const t = (bytes[4] | (bytes[5] << 8) | (bytes[6] << 16) | (bytes[7] << 24)) >>> 0; if (t && plausibleMs(t * 1000)) node.fields.push({ k: 'Compressed at', v: `${new Date(t * 1000).toISOString()} (${rel(t * 1000, ctx.now)})` }); }
      node.children = [{ label: 'inflated', input: out, seal: (v) => deflate(toBytes(v), magic === 'gzip' ? 'gzip' : 'deflate') }];
      await expand(node, depth, ctx);
      return node;
    } catch { /* fall through to binary */ }
  }
  if (magic && /image/.test(magic)) {
    const mime = { 'PNG image': 'image/png', 'JPEG image': 'image/jpeg', 'GIF image': 'image/gif', 'WebP image': 'image/webp' }[magic];
    const dims = imageDims(bytes, magic);
    return mk({ kind: 'image', label: magic, confidence: 0.97, summary: `${dims ? `${dims[0]} × ${dims[1]} px · ` : ''}${humanBytes(bytes.length)}`, fields: [size, ...(dims ? [{ k: 'Dimensions', v: `${dims[0]} × ${dims[1]} px` }] : [])], image: { mime, bytes } });
  }
  if (magic === 'ASN.1 DER') {
    const root = der(bytes, 0);
    try { const n = certNode(bytes, root, ctx); n.alts = []; await expand(n, depth, ctx); return n; } catch {}
    try {
      if (root.kids?.length === 2 && root.kids[0].tag === 0x30 && root.kids[1].tag === 0x03) {
        return mk({ kind: 'pubkey', label: 'Public key', confidence: 0.9, summary: keyInfo(bytes, root), fields: [{ k: 'Algorithm', v: keyInfo(bytes, root) }, size] });
      }
    } catch {}
    return mk({ kind: 'der', label: 'ASN.1 structure', confidence: 0.8, summary: humanBytes(bytes.length), fields: [size], text: derOutline(bytes, root).join('\n') });
  }
  const bom = bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf;
  const text = tryText(bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf ? bytes.subarray(3) : bytes);
  if (text !== null && !magic) {
    if (hint && /svg/.test(hint) && !/^\s*</.test(text)) { /* not svg after all */ }
    const n = await aStr(text, depth, ctx);
    if (n && bom) n.lead = '\ufeff' + n.lead;
    return n;
  }
  for (const f of B) {
    let n = null;
    try { n = await f(bytes, ctx, magic); } catch { /* not this format */ }
    if (n) { n = mk(n); await expand(n, depth, ctx); return n; }
  }
  if (!magic && bytes.length >= 12) {
    try {
      const out = await inflate(bytes, 'deflate-raw');
      if (/^\s*[<{[]/.test(tryText(out) || '')) {
        const n = mk({ kind: 'deflate', label: 'Raw deflate', confidence: 0.9, summary: `${humanBytes(bytes.length)} → ${humanBytes(out.length)}`, fields: [{ k: 'Compressed', v: humanBytes(bytes.length) }, { k: 'Uncompressed', v: humanBytes(out.length) }], children: [{ label: 'inflated', input: out, seal: (v) => deflate(toBytes(v), 'deflate-raw') }] });
        await expand(n, depth, ctx);
        return n;
      }
    } catch { /* not deflate */ }
  }
  const H = entropy(bytes);
  const fields = [size, { k: 'Entropy', v: `${H.toFixed(2)} bits per byte` }];
  let summary = `${humanBytes(bytes.length)}`;
  if (magic) { summary = `${magic} · ${summary}`; fields.unshift({ k: 'Format', v: magic }); }
  else if (bytes.length >= 16 && H > Math.min(7.2, Math.log2(bytes.length) - 0.6)) { summary += ' · looks random'; fields.push({ k: 'Reading', v: 'high entropy: encrypted, compressed, a hash, or random key material' }); }
  if ([16, 24, 32].includes(bytes.length) && !magic) fields.push({ k: 'Could be', v: `a ${bytes.length * 8}-bit key, IV or digest` });
  return mk({ kind: 'binary', label: magic || 'Binary data', confidence: 0.5, summary, fields, hex: hexdump(bytes) });
}

async function expand(node, depth, ctx) {
  if (node.enrich) { try { await node.enrich(node); } catch {} delete node.enrich; }
  const kids = node.children || []; node.children = [];
  for (const k of kids) {
    if (k.kind) { node.children.push(k); continue; } // already a node
    if (depth + 1 > MAX_DEPTH || ctx.budget-- <= 0) { node.truncated = true; break; }
    let child;
    try { child = typeof k.input === 'string' ? await aStr(k.input, depth + 1, ctx) : await aBytes(k.input, depth + 1, ctx, k.mime); } catch { continue; }
    if (!child) continue;
    child.via = k.label; child.parent = node; child.seal = k.seal;
    if (child.input === undefined && typeof k.input !== 'string') child.bytes = k.input;
    node.children.push(child);
  }
}
async function aStr(raw, depth, ctx, as) {
  const s = raw.trim();
  if (!s) return null;
  const cands = detectAll(s, ctx, depth);
  const list = depth > 3 || (as && as !== 'list') ? null : several(s, ctx, 'sure') || (as === 'list' ? several(s, ctx, 'force') : null);
  const node = list || (as && cands.find((c) => c.kind === as)) || cands[0];
  if (list) node.alts = [{ kind: 'whole', label: 'One value' }];
  else node.alts = cands.filter((c) => c !== node && (c.kind !== 'text' || node.confidence < 0.9) && c.confidence >= 0.1 && c.kind !== node.kind).map(({ kind, label }) => ({ kind, label }));
  if (!list && !depth && several(s, ctx, 'maybe')) node.alts.unshift({ kind: 'list', label: 'Several values' });
  node.input = s;
  node.lead = raw.slice(0, raw.length - raw.trimStart().length); node.trail = raw.slice(raw.trimEnd().length);
  await expand(node, depth, ctx);
  return node;
}

/** Analyze a string or Uint8Array. opts: { now, maxNodes, as }. `as` forces how the outside is read: a kind, 'list' (several values) or 'whole' (one value). */
async function analyze(input, opts = {}) {
  const ctx = { now: opts.now ?? Date.now(), budget: opts.maxNodes ?? 120 };
  if (typeof input === 'string') return aStr(input, 0, ctx, opts.as);
  const n = await aBytes(input, 0, ctx);
  if (n && n.input === undefined) n.bytes = input;
  return n;
}

/** How a layer can be edited: { format, text, signed } or null when it, or a layer around it, is read-only. */
function editable(node) {
  const e = node.edit || (typeof node.input === 'string' && node.kind !== 'secret' ? { format: 'text', text: node.input, seal: (t) => t } : null);
  if (!e) return null;
  let signed = false;
  for (let n = node; n; n = n.parent) { if (n.signed && (n !== node || node.edit)) signed = true; if (n.parent && !n.seal) return null; }
  return { ...e, signed };
}
/** Put edited text back into a layer and rebuild every layer around it.
 *  opts.sign(signingInput, alg) re-signs any JWT on the way out. Returns { value, notes }. */
async function rewrap(node, text, opts = {}) {
  const e = editable(node);
  if (!e) throw new Error('This layer cannot be put back together.');
  const o = { ...opts, notes: [] };
  let v = await e.seal(text, o);
  for (let n = node; ; n = n.parent) {
    if (typeof v === 'string') v = (n.lead || '') + v + (n.trail || '');
    if (!n.parent) return { value: v, notes: o.notes };
    v = await n.seal(v, o);
  }
}

// Extra formats, plus formats people define themselves. Importing this module registers them.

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
function decodeMsgpack(b) {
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
function decodeCbor(b) {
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
function decodeProtobuf(b, depth = 0) {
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
function setFormats(list) {
  if (!Array.isArray(list)) throw new Error('Formats must be a JSON list: [ { "name": …, "pattern": … } ]');
  custom = list.map((d, i) => {
    const who = `Format ${i + 1}${d?.name ? ` (${d.name})` : ''}`;
    if (typeof d?.name !== 'string' || typeof d.pattern !== 'string') throw new Error(`${who} needs a "name" and a "pattern".`);
    if (d.link !== undefined && !/^https?:\/\//i.test(d.link)) throw new Error(`${who}: "link" must start with http:// or https://`);
    let re; try { re = new RegExp(d.pattern, 'u'); } catch (e) { throw new Error(`${who}: ${e.message}`); }
    return { ...d, re };
  });
}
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

// Compare two analyzed trees layer by layer.
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

/** Flat list of changes between two JSON values: { path, a, b }. A missing side is undefined. */
function diffJson(a, b, path = '$', out = []) {
  if (same(a, b)) return out;
  const obj = (x) => x && typeof x === 'object';
  if (obj(a) && obj(b) && Array.isArray(a) === Array.isArray(b)) {
    for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) {
      diffJson(Object.hasOwn(a, k) ? a[k] : undefined, Object.hasOwn(b, k) ? b[k] : undefined, Array.isArray(a) ? `${path}[${k}]` : /^[A-Za-z_$][\w$]*$/.test(k) ? `${path}.${k}` : `${path}[${JSON.stringify(k)}]`, out);
    }
  } else out.push({ path, a: a === undefined ? undefined : JSON.stringify(a), b: b === undefined ? undefined : JSON.stringify(b) });
  return out;
}

// Names repeat (two cookies, two values in one log line), so match the nth of each name.
function pair(xs, ys, name) {
  const index = (list) => { const seen = {}, m = new Map(); for (const x of list) { const k = name(x); seen[k] = (seen[k] || 0) + 1; m.set(`${k}\0${seen[k]}`, x); } return m; };
  const A = index(xs), B = index(ys);
  return [...new Set([...A.keys(), ...B.keys()])].map((k) => [A.get(k), B.get(k)]);
}
const place = (n) => (/ at [\d,]+$/.test(n.via || '') ? n.via.replace(/ at [\d,]+$/, '') : n.via || '');

/** Tree of differences: { label, via, status: same|changed|added|removed, changes:[{ name, a, b }], children, count }. */
function compareTrees(a, b) {
  const n = a || b, out = { label: n.label, via: n.via, status: 'same', changes: [], children: [], count: 0 };
  if (!a || !b) return { ...out, status: a ? 'removed' : 'added', summary: n.summary, count: 1 };
  if (a.kind !== b.kind) {
    out.status = 'changed'; out.label = `${a.label} → ${b.label}`;
    out.changes.push({ name: 'Type', a: a.label, b: b.label });
    if (a.input !== undefined || b.input !== undefined) out.changes.push({ name: 'Value', a: a.input ?? a.summary, b: b.input ?? b.summary });
    out.count = 1;
    return out;
  }
  out.children = pair(a.children, b.children, (c) => place(c)).map(([x, y]) => compareTrees(x, y));
  // Report a change where it happened. The layers around it differ too, but only as an echo.
  const echoed = new Set(out.children.filter((c) => c.status === 'changed').map((c) => (c.via || '').toLowerCase()));
  const hasJson = a.json !== undefined && b.json !== undefined;
  if (hasJson) for (const d of diffJson(a.json, b.json)) if (!echoed.has(d.path.replace(a.kind === 'jwt' ? '$.payload' : '$', '$').toLowerCase())) out.changes.push({ name: d.path, a: d.a, b: d.b });
  const wrapper = a.children.length === 1 && b.children.length === 1 && /^(decoded|inflated|bytes|payload|unescaped|token)$/.test(a.children[0].via || '');
  if (!(echoed.size && wrapper) && !(hasJson && (out.changes.length || echoed.size))) {
    for (const [x, y] of pair(a.fields, b.fields, (f) => f.k)) {
      const k = (x || y).k;
      if (x?.v !== y?.v && !echoed.has(k.toLowerCase()) && k !== 'Without tracking') out.changes.push({ name: k, a: x?.v, b: y?.v });
    }
  }
  if (a.kind === 'text' && a.input !== b.input) {
    const rest = (n) => n.children.reduce((s, c) => (c.input ? s.replace(c.input, '\0') : s), n.input);
    if (rest(a) === rest(b)) out.changes = []; else out.changes = [{ name: 'Text', a: a.input, b: b.input }];
  }
  if (!out.changes.length && a.input !== undefined && a.input !== b.input && out.children.every((c) => c.status === 'same')) {
    out.changes.push({ name: 'Written differently', a: a.input, b: b.input });
  }
  out.count = out.changes.length + out.children.reduce((t, c) => t + c.count, 0);
  if (out.count) out.status = 'changed';
  return out;
}

// Checks that need cryptography: token signatures, certificate chains, file hashes. All local, through WebCrypto.

const b64u = (b) => bytesToB64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const CURVE = { ES256: 'P-256', ES384: 'P-384', ES512: 'P-521' };
function algParams(alg) {
  const m = String(alg).match(/^(HS|RS|PS|ES)(256|384|512)$/);
  if (m) {
    const hash = `SHA-${m[2]}`;
    if (m[1] === 'HS') return { hmac: true, imp: { name: 'HMAC', hash }, use: { name: 'HMAC' } };
    if (m[1] === 'RS') return { imp: { name: 'RSASSA-PKCS1-v1_5', hash }, use: { name: 'RSASSA-PKCS1-v1_5' } };
    if (m[1] === 'PS') return { imp: { name: 'RSA-PSS', hash }, use: { name: 'RSA-PSS', saltLength: m[2] / 8 } };
    return { imp: { name: 'ECDSA', namedCurve: CURVE[alg] }, use: { name: 'ECDSA', hash } };
  }
  if (alg === 'EdDSA' || alg === 'Ed25519') return { imp: { name: 'Ed25519' }, use: { name: 'Ed25519' } };
  throw new Error(alg === 'none' ? 'This token uses alg "none", so there is no signature to check.' : `Unwrap cannot check ${alg} signatures.`);
}
async function importKey(text, alg, usage, kid) {
  const p = algParams(alg), t = text.trim();
  if (!t) throw new Error('Enter a key first.');
  const sub = crypto.subtle, fail = (what) => (e) => { throw new Error(`That ${what} does not fit ${alg}${e?.message ? ` (${e.message})` : ''}.`); };
  if (t[0] === '{') {
    let j; try { j = JSON.parse(t); } catch { j = null; }
    if (j) {
      let k = j;
      if (Array.isArray(j.keys)) { k = kid ? j.keys.find((x) => x.kid === kid) : j.keys.length === 1 ? j.keys[0] : null; if (!k) throw new Error(kid ? `That key set has no key with ID "${kid}".` : 'That key set has several keys and the token does not say which one to use.'); }
      if (k.kty) {
        if ((k.kty === 'oct') !== !!p.hmac) throw new Error(`That key type does not fit ${alg}.`);
        const { use, key_ops, alg: _, ...clean } = k; // these can veto a legitimate check
        if (usage === 'verify' && !p.hmac) for (const f of ['d', 'p', 'q', 'dp', 'dq', 'qi']) delete clean[f];
        return sub.importKey('jwk', clean, p.imp, false, [usage]).catch(fail('key'));
      }
    }
  }
  if (t.startsWith('-----BEGIN')) {
    if (p.hmac) throw new Error(`This token is signed with a shared secret (${alg}), not a key pair. A server that accepts a public key here can be fooled into trusting forged tokens.`);
    const type = t.match(/^-----BEGIN ([A-Z0-9 ]+)-----/)?.[1], body = b64ToBytes(t.replace(/-----[^-]+-----[\s\S]*$/, (m) => m.replace(/^-----[^-]+-----/, '').replace(/-----END[\s\S]*$/, '')));
    if (!body) throw new Error('That key is not a readable PEM block.');
    if (usage === 'sign') {
      if (type !== 'PRIVATE KEY') throw new Error(/PRIVATE/.test(type) ? `Convert this ${type.toLowerCase()} first: openssl pkcs8 -topk8 -nocrypt -in key.pem` : 'Signing needs a private key.');
      return sub.importKey('pkcs8', body, p.imp, false, ['sign']).catch(fail('private key'));
    }
    if (type === 'CERTIFICATE') { const c = await analyze(body); if (!c?.cert) throw new Error('That certificate could not be read.'); return sub.importKey('spki', c.cert.spki, p.imp, false, ['verify']).catch(fail('certificate')); }
    if (type !== 'PUBLIC KEY') throw new Error('Checking needs the public key or certificate, not the private key.');
    return sub.importKey('spki', body, p.imp, false, ['verify']).catch(fail('public key'));
  }
  if (!p.hmac) throw new Error(`${alg} needs a PEM key, a certificate, a JWK or a JWKS.`);
  return sub.importKey('raw', toBytes(text), p.imp, false, [usage]);
}
/** { ok, detail } */
async function verifyJwt(token, key) {
  const [h, p, sig] = token.trim().split('.');
  const header = JSON.parse(new TextDecoder().decode(b64ToBytes(h)));
  const { use, hmac } = algParams(header.alg);
  if (!sig) return { ok: false, detail: 'The token has no signature.' };
  const bytes = b64ToBytes(sig), data = toBytes(`${h}.${p}`);
  if (!bytes) return { ok: false, detail: 'The signature is not readable base64.' };
  const check = async (k) => crypto.subtle.verify(use, await importKey(k, header.alg, 'verify', header.kid), bytes, data);
  if (await check(key)) return { ok: true, detail: `Signature is valid (${header.alg}).` };
  // Copied secrets often carry a stray newline, or are themselves base64.
  if (hmac && key.trim()[0] !== '{') {
    if (key !== key.trim() && await check(key.trim())) return { ok: true, detail: `Signature is valid (${header.alg}), ignoring the spaces around your secret.` };
    const raw = b64ToBytes(key.trim());
    if (raw?.length) { const k = await crypto.subtle.importKey('raw', raw, algParams(header.alg).imp, false, ['verify']); if (await crypto.subtle.verify(use, k, bytes, data)) return { ok: true, detail: `Signature is valid (${header.alg}), reading your secret as base64.` }; }
  }
  return { ok: false, detail: 'Signature does not match this key. The token was changed, or it was signed with a different key.' };
}
/** A signer for rewrap(): (signingInput, alg) => base64url signature. */
const signer = (key) => async (input, alg) => b64u(new Uint8Array(await crypto.subtle.sign(algParams(alg).use, await importKey(key, alg, 'sign'), toBytes(input))));

function rawEcdsa(sig, size) { // DER SEQUENCE { r, s } -> r || s
  let o = sig[1] & 0x80 ? 2 + (sig[1] & 0x7f) : 2; const out = new Uint8Array(size * 2);
  for (let i = 0; i < 2; i++) { const n = sig[o + 1]; let v = sig.subarray(o + 2, o + 2 + n); while (v.length > size) v = v.subarray(1); out.set(v, size * (i + 1) - v.length); o += 2 + n; }
  return out;
}
async function signedBy(cert, issuer) {
  const hash = (cert.sigAlg.match(/SHA-\d+/) || [])[0]; let imp, use, sig = cert.signature;
  if (/with RSA$/.test(cert.sigAlg)) { imp = { name: 'RSASSA-PKCS1-v1_5', hash }; use = { name: 'RSASSA-PKCS1-v1_5' }; }
  else if (/^ECDSA/.test(cert.sigAlg)) { const curve = issuer.key.replace('EC ', ''); imp = { name: 'ECDSA', namedCurve: curve }; use = { name: 'ECDSA', hash }; sig = rawEcdsa(sig, { 'P-256': 32, 'P-384': 48, 'P-521': 66 }[curve]); }
  else if (cert.sigAlg === 'Ed25519') imp = use = { name: 'Ed25519' };
  else throw new Error(`cannot check ${cert.sigAlg} signatures`);
  return crypto.subtle.verify(use, await crypto.subtle.importKey('spki', issuer.spki, imp, false, ['verify']), sig, cert.tbs);
}
const hostFits = (host, san) => { const h = host.toLowerCase(), s = san.toLowerCase(); return h === s || (s.startsWith('*.') && h.split('.').slice(1).join('.') === s.slice(2)); };
/** Check a PEM bundle, leaf first. { ok, steps:[{ ok, detail }] } */
async function verifyChain(pem, { host, now = Date.now() } = {}) {
  const tree = await analyze(pem, { now });
  const certs = (tree?.kind === 'cert' ? [tree] : tree?.children || []).map((c) => c.cert).filter(Boolean);
  if (!certs.length) throw new Error('No certificates found.');
  const steps = [], add = (ok, detail) => steps.push({ ok, detail });
  const leaf = certs[0], names = leaf.sans.length ? leaf.sans : [leaf.cn];
  if (host) { const h = host.trim().replace(/^https?:\/\//i, '').replace(/[:/].*$/, ''); const fits = names.some((s) => hostFits(h, s)); add(fits, fits ? `${h} is covered by ${leaf.cn}.` : `${h} is not covered. The certificate is for ${names.join(', ')}.`); }
  for (const c of certs) if (c.na < now) add(false, `${c.cn} expired ${rel(c.na, now)}.`); else if (c.nb > now) add(false, `${c.cn} is not valid until ${rel(c.nb, now)}.`); else add(true, `${c.cn} is within its dates (expires ${rel(c.na, now)}).`);
  for (const [i, c] of certs.entries()) {
    const up = certs[i + 1] || (c.selfSigned ? c : null);
    if (!up) { add(null, `${c.cn} was issued by ${c.issuer}, which is not in this bundle.`); continue; }
    let ok = false, why = '';
    try { ok = c.issuerRaw === up.subjectRaw && await signedBy(c, up); } catch (e) { why = ` (${e.message})`; }
    if (up === c) add(ok, ok ? `${c.cn} is self-signed, and its signature is valid.` : `${c.cn} has a broken self-signature${why}.`);
    else { add(ok, ok ? `${c.cn} was signed by ${up.cn}.` : `${c.cn} was not signed by ${up.cn}${why}. The order may be wrong.`); if (!up.ca) add(false, `${up.cn} is not a certificate authority, so it may not sign other certificates.`); }
  }
  add(null, 'Whether the top certificate is trusted by your system was not checked.');
  return { ok: steps.every((s) => s.ok !== false), steps };
}

/** Compare data with an expected SHA hash in hex, base64, "sha256:…" or "sha256-…" form. */
async function verifyHash(data, expected) {
  const t = expected.trim(), body = t.replace(/^sha-?(1|256|384|512)[-:=]\s*/i, '').split(/\s/)[0];
  const want = /^[0-9a-f]+$/i.test(body) && [32, 40, 64, 96, 128].includes(body.length) ? Uint8Array.from(body.match(/../g), (h) => parseInt(h, 16)) : b64ToBytes(body);
  const alg = { 20: 'SHA-1', 32: 'SHA-256', 48: 'SHA-384', 64: 'SHA-512' }[want?.length];
  if (!alg) throw new Error(want?.length === 16 ? 'MD5 is not supported. Use a SHA-256 hash if one is offered.' : 'That is not a SHA-1, SHA-256, SHA-384 or SHA-512 hash.');
  const got = bytesToHex(new Uint8Array(await crypto.subtle.digest(alg, toBytes(data))));
  const ok = got === bytesToHex(want);
  return { ok, alg, actual: got, detail: ok ? `${alg} matches.` : `${alg} does not match. This data hashes to ${got}` };
}


// ---------- page ----------
const $ = (id) => document.getElementById(id);
const el = (tag, cls, ...kids) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids); return e; };
const input = $('input'), result = $('result');
let run = 0, timer, fileBytes = null;

function say(msg) { $('status').textContent = msg; clearTimeout(say.t); say.t = setTimeout(() => { $('status').textContent = ''; }, 2500); }
function copyButton(text, what, label = 'Copy') {
  const b = el('button', 'copy', label); b.type = 'button'; b.setAttribute('aria-label', `Copy ${what}`);
  b.onclick = async () => {
    try { await navigator.clipboard.writeText(text); b.textContent = 'Copied'; }
    catch { b.textContent = 'Blocked'; say('The browser blocked copying. Select the text instead.'); }
    setTimeout(() => { b.textContent = label; }, 1200);
  };
  return b;
}
const LIMIT = 60000;
function jsonPre(value, exact) {
  const full = exact ?? JSON.stringify(value, null, 2), s = full.slice(0, LIMIT), pre = el('pre');
  pre.tabIndex = 0;
  const re = /("(?:\\.|[^"\\])*")(\s*:)?|-?\b\d[\d.eE+-]*|\b(?:true|false|null)\b/g;
  let at = 0;
  for (const m of s.matchAll(re)) {
    pre.append(s.slice(at, m.index)); at = m.index + m[0].length;
    if (m[1] && !m[2]) pre.append(m[0]); else pre.append(el('span', m[1] ? 'k' : 'n', m[0]));
  }
  pre.append(s.slice(at) + (full.length > LIMIT ? '\n… cut here; Copy JSON gives all of it' : ''));
  return [pre, el('div', 'row', copyButton(full, 'JSON', 'Copy JSON'))];
}
function longValue(dd, v) {
  if (v.length <= 180) { dd.append(v); return; }
  const text = el("span", "", v.slice(0, 100) + " … " + v.slice(-24)), b = el("button", "more", "Show all " + v.length.toLocaleString() + " characters");
  b.type = "button";
  b.onclick = () => { text.textContent = v; b.remove(); };
  dd.append(text, b);
}
const button = (label, fn, cls = '') => { const b = el('button', cls, label); b.type = 'button'; b.onclick = fn; return b; };
let ids = 0;
function field(label, tag = 'textarea', cls = '') {
  const f = el(tag, cls); f.id = `f${++ids}`; f.spellcheck = false; f.autocomplete = 'off'; if (tag === 'input') f.type = 'text';
  const l = el('label', '', label); l.htmlFor = f.id;
  return [f, l];
}
const MARK = { true: ['good', 'Passed'], false: ['bad', 'Failed'], null: ['', 'Note'] };
const outcome = (steps) => el('ul', 'outcome', ...steps.map((s) => { const [cls, word] = MARK[String(s.ok)]; return el('li', '', el('b', cls, `${word}: `), s.detail); }));
function editPanel(node, e) {
  const [text, textLabel] = field(`Edit ${node.label}`), p = el('div', 'panel', textLabel, text), msg = el('div');
  text.value = e.text; msg.setAttribute('role', 'status');
  let key = null;
  if (e.signed) { let l; [key, l] = field('Key to sign the token again (optional): shared secret, PEM private key or JWK', 'textarea', 'key'); p.append(l, key); }
  p.append(el('div', 'row', button('Wrap it back up', async () => {
    try {
      const before = fileBytes || input.value;
      const { value, notes } = await rewrap(node, text.value, { sign: key?.value.trim() ? signer(key.value) : undefined });
      if (typeof value !== 'string') { msg.replaceChildren(outcome([{ ok: false, detail: 'The rebuilt file is binary, so it cannot be shown here. Use the command line to edit it.' }])); return; }
      sealed = { before, value, notes, what: node.label };
      load(value, true); scrollTo({ top: 0 });
    } catch (err) { msg.replaceChildren(outcome([{ ok: false, detail: err.message }])); }
  }, 'main')), msg);
  return p;
}
function checkPanel(node, depth) {
  const p = el('div', 'panel'), msg = el('div'); msg.setAttribute('role', 'status');
  const attempt = (fn) => async () => { try { msg.replaceChildren(outcome(await fn())); } catch (err) { msg.replaceChildren(outcome([{ ok: false, detail: err.message }])); } };
  if (node.kind === 'jwt') {
    const [key, l] = field('Key: shared secret, PEM public key or certificate, JWK or JWKS', 'textarea', 'key');
    p.append(l, key, el('div', 'row', button('Check the signature', attempt(async () => [await verifyJwt(node.input, key.value)]), 'main')));
  } else if (node.kind === 'pem') {
    const [host, l] = field('Host name it should cover (optional)', 'input');
    p.append(l, host, el('div', 'row', button('Check the certificates', attempt(async () => (await verifyChain(node.input, { host: host.value.trim() || undefined })).steps), 'main')));
  } else {
    const [hash, l] = field('Expected SHA-1, SHA-256, SHA-384 or SHA-512', 'input');
    p.append(l, hash, el('div', 'row', button('Check the hash', attempt(async () => [await verifyHash(depth ? node.bytes ?? node.input : fileBytes || input.value, hash.value)]), 'main')));
  }
  p.append(msg);
  return p;
}
function toggles(box, node, depth) {
  const row = el('div', 'row'), e = editable(node), slot = el('div'); let open = null;
  const toggle = (label, make) => { const b = button(label, () => {
    const was = open === b; for (const x of row.children) if (x.hasAttribute('aria-expanded')) x.setAttribute('aria-expanded', 'false');
    open = was ? null : b; b.setAttribute('aria-expanded', String(!was));
    if (was) slot.replaceChildren(); else { const p = make(); slot.replaceChildren(p); p.querySelector('textarea, input').focus(); }
  }); b.setAttribute('aria-expanded', 'false'); return b; };
  if (e) row.append(toggle('Edit', () => editPanel(node, e)));
  if (node.kind === 'jwt') row.append(toggle('Check signature', () => checkPanel(node, depth)));
  else if (node.kind === 'pem' && node.children.length) row.append(toggle('Check certificates', () => checkPanel(node, depth)));
  else if (!depth || node.bytes) row.append(toggle('Check hash', () => checkPanel(node, depth)));
  if (depth && node.input) row.append(button('Unwrap this on its own', () => { load(node.input); scrollTo({ top: 0 }); }));
  if (row.children.length) box.append(row, slot);
}
function layer(node, depth) {
  const d = el('details', 'layer'); d.open = true;
  const sum = el('summary', '', el('span', 'name', node.label), el('span', 'sum', node.summary || ''));
  if (node.via) sum.append(el('span', 'via', node.via));
  const box = el('div', 'inside');
  if (node.warnings.length) box.append(el('ul', 'warn', ...node.warnings.map((w) => el('li', '', w))));
  if (node.color) { const s = el('div', 'swatch'); s.style.background = node.color; box.append(s); }
  if (node.image) {
    const img = el('img', 'pic'); img.alt = `Decoded ${node.label}`;
    img.src = `data:${node.image.mime};base64,${bytesToB64(node.image.bytes)}`;
    box.append(img);
  }
  if (node.text != null) {
    const cut = node.text.length > LIMIT, pre = el('pre', node.kind === 'text' ? 'wrap' : '', node.text.slice(0, LIMIT) + (cut ? '\n… cut here; Copy text gives all of it' : ''));
    pre.tabIndex = 0;
    box.append(pre, el('div', 'row', copyButton(node.text, 'text', 'Copy text')));
  }
  if (node.json !== undefined) box.append(...jsonPre(node.json, node.jsonText));
  if (node.hex) { const pre = el('pre', '', node.hex); pre.tabIndex = 0; box.append(pre); }
  toggles(box, node, depth);
  if (node.fields.length) {
    box.append(el('dl', '', ...node.fields.map((f) => {
      const dd = el('dd', { good: 'good', warn: 'warned', bad: 'bad' }[f.tone] || '');
      longValue(dd, f.v);
      if (f.note) dd.append(el('span', 'note', f.note));
      return el('div', '', el('dt', '', f.k), dd, copyButton(f.v, f.k));
    })));
  }
  for (const c of node.children) box.append(layer(c, depth + 1));
  if (node.truncated) box.append(el('p', 'small', 'There is more inside than Unwrap opens at once.'));
  d.append(sum, box);
  return d;
}
function deepest(node) {
  let best = [];
  for (const c of node.children) { const p = deepest(c); if (p.length > best.length) best = p; }
  return [node, ...best];
}
let sealed = null; // the last re-wrapped value, so it can be undone or compared
function sealedNote() {
  const s = sealed;
  return el('div', 'sealed', el('h2', '', `${s.what} changed and wrapped back up`), ...s.notes.map((n) => el('p', '', n)),
    el('div', 'row', copyButton(s.value, 'the rebuilt value', 'Copy result'),
      ...(typeof s.before === 'string' ? [button('See what changed', () => { $('second').value = s.value; input.value = s.before; sealed = null; setCompare(true); }), button('Undo', () => load(s.before))] : [])));
}
function setCompare(on) {
  $('other').hidden = !on; $('compare').setAttribute('aria-expanded', String(on));
  $('compare').textContent = on ? 'Stop comparing' : 'Compare with another';
  if (!on) $('second').value = '';
  show();
}
function diffView(d) {
  const rows = [], clip = (v) => (v === undefined ? '(absent)' : v.length > 400 ? `${v.slice(0, 340)} … (${v.length.toLocaleString()} characters)` : v);
  (function go(n, path) {
    if (n.status === 'same') return;
    const here = [...path, n.via ? `${n.label} (${n.via})` : n.label], where = el('span', 'where', here.join(' › '));
    if (n.status !== 'changed') { rows.push(el('div', 'change', where, el('span', 'what', n.status === 'added' ? 'Only in the second value' : 'Only in the first value'))); return; }
    for (const c of n.changes) rows.push(el('div', 'change', where.cloneNode(true), el('span', 'what', c.name),
      el('div', 'side', el('span', 'bad', 'First'), el('span', '', clip(c.a))), el('div', 'side', el('span', 'good', 'Second'), el('span', '', clip(c.b)))));
    n.children.forEach((c) => go(c, here));
  })(d, []);
  const title = d.count ? `${d.count.toLocaleString()} ${d.count === 1 ? 'difference' : 'differences'}` : 'No differences';
  return el('div', 'diff', el('h2', '', title), el('div', '', ...rows));
}
async function show(as) {
  const mine = ++run;
  if (!$('other').hidden) {
    const at = Date.now(), [x, y] = await Promise.all([analyze(fileBytes || input.value, { now: at }), analyze($('second').value, { now: at })]);
    if (mine === run) result.replaceChildren(x && y ? diffView(compareTrees(x, y)) : el('p', 'empty', 'Paste a value in both boxes to see only what differs, layer by layer.'));
    return;
  }
  const tree = await analyze(fileBytes || input.value, { as });
  if (mine !== run) return;
  if (!tree) {
    result.replaceChildren(el('p', 'empty', 'Nothing to unwrap yet. Paste something, drop a file on the page, or pick an example.'));
    return;
  }
  const out = sealed ? [sealedNote()] : [];
  const route = el('ol', 'route', ...deepest(tree).map((n) => el('li', '', n.label)));
  route.setAttribute('aria-label', 'Deepest path through the layers');
  out.push(route);
  if (tree.alts?.length && !fileBytes) {
    out.push(el('div', 'readas', el('span', 'cap', 'Not right? Read it as'), ...tree.alts.map((a) => {
      const b = el('button', '', a.label); b.type = 'button'; b.onclick = () => show(a.kind); return b;
    })));
  }
  out.push(layer(tree, 0));
  result.replaceChildren(...out);
}
function load(text, keep) { clearTimeout(timer); fileBytes = null; if (!keep) sealed = null; input.value = text; input.scrollTop = 0; show(); }
async function openFile(f) {
  if (!f) return;
  if (f.size > 8e6) { say('That file is over 8 MB. Try a smaller one.'); return; }
  clearTimeout(timer);
  let bytes;
  try { bytes = new Uint8Array(await f.arrayBuffer()); } catch { say('That file could not be read.'); return; }
  let text = null; try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch {}
  if (text !== null && !text.includes('\0')) load(text);
  else { fileBytes = bytes; sealed = null; input.value = ''; show(); }
  say(`Opened ${f.name}`);
}

const typed = () => { clearTimeout(timer); timer = setTimeout(show, 120); };
input.addEventListener('input', () => { fileBytes = null; sealed = null; typed(); });
$('second').addEventListener('input', typed);
$('compare').onclick = () => { setCompare($('other').hidden); if (!$('other').hidden) $('second').focus(); };

const EXAMPLE = '[\n  {\n    "name": "Order ID",\n    "pattern": "^ord_(?<region>[a-z]{2})_(?<time>\\\\d{10})$",\n    "link": "https://admin.example.test/orders/{0}"\n  }\n]';
const STORE = 'unwrap-formats';
let stored = null; try { stored = localStorage.getItem(STORE); } catch { /* storage is off */ }
$('formats').value = stored ?? EXAMPLE;
function useFormats(text) { let list; try { list = text.trim() ? JSON.parse(text) : []; } catch (e) { throw new Error(`Not valid JSON: ${e.message}`); } setFormats(list); return list.length; }
if (stored) try { useFormats(stored); } catch { /* shown again when they save */ }
$('save-formats').onclick = () => {
  const st = $('formats-status');
  try {
    const n = useFormats($('formats').value); let kept = true;
    try { localStorage.setItem(STORE, $('formats').value); } catch { kept = false; }
    st.className = 'small'; st.textContent = `Using ${n} ${n === 1 ? 'format' : 'formats'}${kept ? '' : ' until you close this page'}.`; show();
  } catch (e) { st.className = 'small bad'; st.textContent = e.message; }
};
$('clear').onclick = () => { load(''); input.focus(); };
$('pick').onclick = () => $('file').click();
$('file').onchange = (e) => { openFile(e.target.files[0]); e.target.value = ''; };
addEventListener('paste', (e) => {
  if (e.target.closest?.('textarea, input')) return;
  const f = e.clipboardData.files[0], t = e.clipboardData.getData('text');
  if (t) load(t); else if (f) openFile(f);
});
addEventListener('dragover', (e) => { e.preventDefault(); document.body.classList.add('dragging'); });
addEventListener('dragleave', (e) => { if (!e.relatedTarget) document.body.classList.remove('dragging'); });
addEventListener('drop', (e) => {
  e.preventDefault(); document.body.classList.remove('dragging');
  const f = e.dataTransfer.files[0], t = e.dataTransfer.getData('text');
  if (f) openFile(f); else if (t) load(t);
});

// ---------- examples (all invented; the token is signed with nothing real) ----------
const enc = (s) => new TextEncoder().encode(s);
const b64url = (b) => bytesToB64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const now = Math.floor(Date.now() / 1000);
const sampleJwt = [
  b64url(enc('{"alg":"HS256","typ":"JWT"}')),
  b64url(enc(JSON.stringify({ iss: 'https://auth.example.test', sub: 'user_4821', scope: 'read:orders', iat: now - 600, exp: now + 3000 }))),
  b64url(enc('example-signature-not-valid-0000')),
].join('.');
async function oauthSample() {
  const body = enc(JSON.stringify({ return_to: '/orders/118', token: sampleJwt, trace: '0193e7a0-5b7c-7cc3-98c4-dc0c0c07398f' }));
  let packed = body;
  try { packed = new Uint8Array(await new Response(new Blob([body]).stream().pipeThrough(new CompressionStream('gzip'))).arrayBuffer()); } catch {}
  return `https://app.example.test/callback?state=${b64url(packed)}&utm_source=newsletter`;
}
const SAMPLES = [
  ['Login callback URL', oauthSample],
  ['Certificate', () => "-----BEGIN CERTIFICATE-----\nMIIBvDCCAWOgAwIBAgIUPgXvvyZCTJ+gZk2ctfJvjBfRulswCgYIKoZIzj0EAwIw\nLTEVMBMGA1UEAwwMZXhhbXBsZS50ZXN0MRQwEgYDVQQKDAtVbndyYXAgRGVtbzAe\nFw0yNjEyMjIwOTQwNDVaFw0yOTAzMjYwOTQwNDVaMC0xFTATBgNVBAMMDGV4YW1w\nbGUudGVzdDEUMBIGA1UECgwLVW53cmFwIERlbW8wWTATBgcqhkjOPQIBBggqhkjO\nPQMBBwNCAAQB6i3u040qlIlWgWbHSSID8+x7AcRvL/7rQE8ccoYP+GT7DtGI+s0M\nOC06JhCgK5iSD9xepHBQVTWtO/La+BMxo2EwXzAdBgNVHQ4EFgQUIib0FdyODgXC\nTwBoX9A6kOCuN1cwDwYDVR0TAQH/BAUwAwEB/zAtBgNVHREEJjAkggxleGFtcGxl\nLnRlc3SCDiouZXhhbXBsZS50ZXN0hwR/AAABMAoGCCqGSM49BAMCA0cAMEQCIDSl\nUtOoyEC0FYn8KVHiG8yyZF69btkdlx8Dr6gvt+YjAiA++X3T4J5+cpF4tMSvnJ3G\n4k4TPdwx80t0gP0DKZ/SUQ==\n-----END CERTIFICATE-----\n"],
  ['Log line', () => `${new Date((now - 5400) * 1000).toISOString()} WARN refresh failed ip=10.0.0.12 req=f47ac10b-58cc-4372-a567-0e02b2c3d479 token=${sampleJwt}`],
  ['curl command', () => `curl -X POST 'https://api.example.test/v1/orders?limit=10' \\\n  -H 'Authorization: Bearer ${sampleJwt}' \\\n  -H 'Content-Type: application/json' \\\n  -d '{"sku":"A-118","ship_after":"2027-01-04T09:00:00Z"}'`],
  ['Cron line', () => '30 9 * * 1-5'],
  ['Hidden characters', () => 'pay\u200bpal.example.test'],
  ['SAML request', async () => `https://idp.example.test/sso?SAMLRequest=${encodeURIComponent(bytesToB64(await deflate(enc('<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_8e8dc5f69a98cc4c" Version="2.0" IssueInstant="' + new Date((now - 120) * 1000).toISOString() + '" Destination="https://idp.example.test/sso" AssertionConsumerServiceURL="https://app.example.test/acs"><saml:Issuer>https://app.example.test</saml:Issuer></samlp:AuthnRequest>'), 'deflate-raw')))}`],
  ['Stack trace', () => "TypeError: Cannot read properties of undefined (reading 'total')\n    at format (/srv/shop/node_modules/money/index.js:41:17)\n    at renderOrder (/srv/shop/src/orders.js:118:9)\n    at async handler (/srv/shop/src/server.js:27:5)"],
  ['Colour', () => '#14683f'],
];
for (const [name, make] of SAMPLES) {
  const b = el('button', '', name); b.type = 'button'; b.onclick = async () => load(await make());
  $('samples').append(b);
}
// The service worker leaves the selection in session storage, which is memory only and never reaches disk.
async function takeSelection() {
  const { selection } = await chrome.storage.session.get('selection');
  if (selection === undefined) return false;
  await chrome.storage.session.remove('selection');
  if (!$('other').hidden) setCompare(false);
  load(selection); scrollTo({ top: 0 });
  return true;
}
chrome.storage.session.onChanged.addListener((c) => { if (c.selection?.newValue !== undefined) takeSelection(); });
if (!await takeSelection()) show();

