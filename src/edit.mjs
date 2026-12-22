// Change one value by its path, wherever it is buried, and rebuild everything around it.
import { editable, rewrap, jsonSpan } from './core.mjs';

function parsePath(p) { // $.a.b[0]["odd key"] -> ['a','b',0,'odd key']
  const keys = []; let rest = p.slice(1);
  while (rest) {
    const m = rest.match(/^\.([A-Za-z_$][\w$-]*)/) || rest.match(/^\[(\d+)\]/) || rest.match(/^\[("(?:\\.|[^"\\])*")\]/);
    if (!m) throw new Error(`Cannot read the path "${p}". Write it like $.user.name, $.items[0] or $["odd key"].`);
    keys.push(m[0][0] === '.' ? m[1] : m[1][0] === '"' ? JSON.parse(m[1]) : +m[1]); rest = rest.slice(m[0].length);
  }
  return keys;
}
function literal(old, v) { // keep strings as strings; otherwise accept any JSON value
  if (old[0] === '"') return JSON.stringify(v);
  try { JSON.parse(v); return v.trim(); } catch { return JSON.stringify(v); }
}
/** opts: { in: kind, sign }. Returns { value, notes, layer }. */
export async function setValue(tree, path, value, opts = {}) {
  const nodes = [], hits = [];
  (function walk(n) { nodes.push(n); n.children.forEach(walk); })(tree);
  const inside = (n) => !opts.in || n?.kind === opts.in;
  for (const n of nodes) if (n.via === path && inside(n.parent) && editable(n) && n.kind !== 'auth') hits.push({ layer: n.parent, go: () => rewrap(n, value, opts) });
  if (!hits.length && path[0] === '$') {
    const keys = parsePath(path);
    for (const n of nodes) {
      const e = inside(n) && editable(n);
      if (!e || e.format !== 'json') continue;
      for (const k of n.kind === 'jwt' ? [['payload', ...keys], keys] : [keys]) {
        let span = null; try { span = jsonSpan(e.text, k); } catch { /* path runs through a plain value */ }
        if (!span) continue;
        const old = e.text.slice(...span);
        hits.push({ layer: n, go: () => rewrap(n, e.text.slice(0, span[0]) + literal(old, value) + e.text.slice(span[1]), opts) });
        break;
      }
    }
  } else if (!hits.length && path[0] === '?') {
    for (const n of nodes) {
      if (!['url', 'query'].includes(n.kind) || !inside(n) || !editable(n)) continue;
      const at = n.kind === 'url' ? n.input.indexOf('?') + 1 : 0, end = n.input.includes('#') ? n.input.indexOf('#') : n.input.length;
      if (n.kind === 'url' && !at) continue;
      let hit = false;
      const q = n.input.slice(at, end).split('&').map((s) => { const k = s.split('=')[0]; let d = k; try { d = decodeURIComponent(k); } catch { /* keep */ } if (hit || d !== path.slice(1)) return s; hit = true; return `${k}=${encodeURIComponent(value)}`; }).join('&');
      if (hit) hits.push({ layer: n, go: () => rewrap(n, n.input.slice(0, at) + q + n.input.slice(end), opts) });
    }
  }
  if (!hits.length) throw new Error(`Found no "${path}" that can be changed${opts.in ? ` in a ${opts.in} layer` : ''}.`);
  if (hits.length > 1) throw new Error(`"${path}" appears in ${hits.length} layers (${hits.map((h) => h.layer.kind).join(', ')}). Say which one to change by its kind.`);
  return { ...await hits[0].go(), layer: hits[0].layer.label };
}
