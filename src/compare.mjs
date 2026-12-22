// Compare two analyzed trees layer by layer.
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

/** Flat list of changes between two JSON values: { path, a, b }. A missing side is undefined. */
export function diffJson(a, b, path = '$', out = []) {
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
export function compareTrees(a, b) {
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
