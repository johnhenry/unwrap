// Lists what a whole log or HAR file holds: exposed secrets, tokens and their state, IDs, addresses and the time it covers.
import { analyze, num, plural, secretsAnywhere } from './core.mjs';
import { redact } from './redact.mjs';

const FIND = [
  ['token', /(?<![\w-])eyJ[\w-]{6,}(?:\.[\w-]*){2}(?:(?:\.[\w-]*){2})?/g],
  ['token', /(?<![\w-])v[1-4]\.(?:local|public)\.[\w-]{20,}(?:\.[\w-]+)?/g],
  ['cert', /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g],
  ['link', /\b(?:https?|otpauth):\/\/[^\s"'<>\\]+/g],
  ['UUID', /(?<![\w-])[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}(?![\w-])/gi],
  ['Trace ID', /(?<![\w-])00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}(?![\w-])/g],
  ['Date', /(?<![\w-])\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?/g],
  ['Unix time', /(?<![\w.-])1[5-9]\d{8}(?:\d{3})?(?![\w.-])/g],
  ['IP address', /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\w)/g],
  ['packed', /(?<![\w+/-])[A-Za-z0-9+/_-]{24,}={0,2}(?![\w+/-])/g],
];
const TOKENS = { jwt: 'JSON Web Token', jwe: 1, paseto: 1, cert: 1, saml: 1, otpauth: 1 };
const IDS = { uuid: 'UUID', traceparent: 'Trace ID', ip: 'IP address' };
const OPEN_AT_MOST = 4000;

/** The requests of a HAR file, or null when this is not one. */
export function harRequests(text) {
  if (!/^\s*\{/.test(text) || !/"entries"\s*:/.test(text)) return null;
  let h; try { h = JSON.parse(text); } catch { return null; }
  if (!Array.isArray(h?.log?.entries)) return null;
  const head = (list) => (list || []).map((x) => `${x.name}: ${x.value}`).join('\n');
  return h.log.entries.map((e, i) => {
    const q = e.request || {}, a = e.response || {}; let where = q.url || '';
    try { const u = new URL(q.url); where = u.host + u.pathname; } catch { /* as written */ }
    return { n: i + 1, method: q.method || '?', status: a.status || 0, where, at: e.startedDateTime,
      text: [q.url, head(q.headers), q.postData?.text, head(a.headers), a.content?.text].filter(Boolean).join('\n') };
  });
}

/** opts: { now, personal }. Returns { kind, size, attention, tokens, ids, times, unopened }. */
export async function scan(text, opts = {}) {
  const now = opts.now ?? Date.now(), har = harRequests(text), units = har || [{ text }];
  const starts = [0]; if (!har) for (let i = text.indexOf('\n'); i >= 0; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
  const lineOf = (pos) => { let a = 0, b = starts.length - 1; while (a < b) { const m = (a + b + 1) >> 1; if (starts[m] <= pos) a = m; else b = m - 1; } return a + 1; };
  const spots = (list) => [...new Set(list)].sort((a, b) => a - b);

  const safe = await redact(text, { personal: opts.personal, tick: opts.tick }), attention = [];
  // Nothing listed may hold a secret: not a path, not a claim, not an ID that is also somebody's password.
  const mask = safe.mask, shown = har && harRequests(safe.value), buried = new Set();
  for (const [kind, re] of FIND) if (/^(UUID|Trace ID|IP address)$/.test(kind)) for (const v of safe.secrets) for (const m of v.matchAll(re)) buried.add(m[0]);
  const inHar = (path) => { const m = path.match(/^\$\.log\.entries\[(\d+)\]/); return m ? +m[1] + 1 : null; };
  for (const f of safe.found) {
    const at = spots(har ? f.paths.map(inHar).filter(Boolean) : f.positions.map(lineOf));
    if (f.what === 'signature') continue; // tokens are listed below, with their state
    attention.push({ level: 'secret', what: f.what, name: f.name, detail: mask(har ? f.where.replace(/^\$\.log\.entries\[\d+\]\.?/, '') : f.where === f.what ? '' : f.where), count: f.count, at });
  }

  const opened = new Map(), tokens = new Map(), ids = new Map(), secret = secretsAnywhere(); let first = Infinity, last = -Infinity, unopened = 0;
  const id = (kind, value, at) => { let g = ids.get(kind); if (!g) ids.set(kind, g = new Map()); let x = g.get(value); if (!x) { if (g.size >= 2e5) return; g.set(value, x = { value, count: 0, at: [] }); } x.count++; if (x.at.length < 20 && x.at.at(-1) !== at) x.at.push(at); };
  const time = (ms) => { if (ms > 946684800000 && ms < 4102444800000) { first = Math.min(first, ms); last = Math.max(last, ms); } };
  for (const [i, unit] of units.entries()) {
    const t = unit.text; if (unit.at) time(Date.parse(unit.at));
    const taken = new Uint8Array(t.length);
    for (const [kind, re] of FIND) {
      for (const m of t.matchAll(re)) {
        const a = m.index, v = kind === 'link' ? m[0].replace(/[.,;:)\]}]+$/, '') : m[0], at = har ? i + 1 : lineOf(a);
        if (taken[a]) continue;
        // IDs inside a link still count, so only the link's packed values are looked at through it
        if (kind !== 'link') taken.fill(1, a, a + v.length);
        if (kind === 'Date') { if (!har) time(Date.parse(v.replace(',', '.').replace(' ', 'T'))); continue; }
        if (kind === 'Unix time') { if (!har) time(+v * (v.length === 10 ? 1000 : 1)); continue; }
        if (kind === 'IP address' && v.split('.').some((x) => +x > 255)) continue;
        if (/^(UUID|Trace ID|IP address)$/.test(kind)) { id(kind, v, at); continue; }
        if (kind === 'link' && !/^otpauth/.test(v) && !/[?#]/.test(v)) continue;
        if (kind === 'packed' && (/^[0-9a-f]+$/i.test(v) ? v.length % 2 : v.length % 4 === 1) || v.match(secret)?.[0] === v) continue;
        let inside = opened.get(v);
        if (!inside) {
          if (opened.size >= OPEN_AT_MOST) { unopened++; continue; }
          inside = [];
          const tree = await analyze(v, { now, maxNodes: 40 });
          (function walk(n, path) {
            if (!n) return;
            if (n.kind in TOKENS) inside.push({ key: n.input ?? v, kind: n.kind, label: n.label, summary: n.summary, path: path.join(' › '), who: n.fields.find((f) => /^(Subject|User|Account)$/.test(f.k))?.v, issues: n.warnings.filter((w) => /^Expired|^Not valid until|unsigned|not signed|private key/i.test(w)) });
            else if (n.kind in IDS && path.length) inside.push({ id: IDS[n.kind], value: n.input });
            n.children.forEach((c) => walk(c, [...path, n.label + (c.via && c.via !== 'decoded' && c.via !== 'inflated' ? ` ${c.via}` : '')]));
          })(tree, []);
          opened.set(v, inside);
        }
        for (const x of inside) {
          if (x.id) { if (kind === 'packed') id(x.id, x.value, at); continue; }
          let k = tokens.get(x.key); if (!k) tokens.set(x.key, k = { ...x, key: undefined, count: 0, at: [] });
          k.count++; if (k.at.length < 1e5 && k.at.at(-1) !== at) k.at.push(at);
        }
      }
    }
  }
  const list = [...tokens.values()].map(({ key, ...x }) => ({ ...x, summary: mask(x.summary), path: mask(x.path), who: x.who && mask(x.who), issues: x.issues.map(mask), at: spots(x.at) }));
  // A signed token that has not expired still works for whoever reads the file.
  for (const x of list) if (x.kind === 'jwt' && !x.issues.some((w) => /^Expired|unsigned|not signed/i.test(w))) attention.push({ level: 'secret', what: `${x.label}, not expired`, detail: [x.who, x.path && `inside ${x.path}`].filter(Boolean).join(' '), count: x.count, at: x.at });
  return {
    kind: har ? 'har' : 'text', size: har ? har.length : starts.length - (text.endsWith('\n') ? 1 : 0), unit: har ? 'request' : 'line',
    requests: shown?.map(({ text: _, ...r }) => ({ ...r, method: mask(r.method), where: mask(r.where), at: r.at && mask(r.at) })),
    attention: [...attention, ...list.flatMap((x) => x.issues.map((w) => ({ level: 'problem', what: x.label, detail: [x.who, w].filter(Boolean).join(': '), count: x.count, at: x.at })))],
    tokens: list, unopened, unchecked: safe.unchecked.length,
    ids: [...ids].flatMap(([kind, g]) => { const all = [...g.values()].filter((x) => !buried.has(x.value) && mask(x.value) === x.value).sort((a, b) => b.count - a.count); return !all.length ? [] : { kind, distinct: all.length, total: all.reduce((n, x) => n + x.count, 0), top: all.slice(0, 5).map((x) => ({ ...x, at: spots(x.at) })) }; }),
    times: last >= first ? { first: new Date(first).toISOString(), last: new Date(last).toISOString() } : null,
  };
}
/** "lines 3, 9 and 41 more" */
export function places(at, unit, max = 3) {
  if (!at.length) return '';
  const shown = at.slice(0, max).map(num).join(', '), more = at.length - max;
  return `${unit}${at.length > 1 ? 's' : ''} ${shown}${more > 0 ? ` and ${num(more)} more` : ''}`;
}
export const scanTitle = (r) => `${r.kind === 'har' ? 'HAR file' : 'Text'} · ${num(r.size)} ${plural(r.size, r.unit).split(' ').pop()}`;
