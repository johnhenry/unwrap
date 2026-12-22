// Plain-text and JSON views of a decoded tree, shared by the command line and the MCP server.
import { bytesToB64, num, plural } from './core.mjs';
import { places, scanTitle } from './scan.mjs';

// Decoded data can hold terminal control codes or invisible and reversing characters. Show them, never emit them.
export const safe = (s) => String(s).replace(/\r\n/g, '\n').replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]|[\u{e0000}-\u{e007f}]/gu, (c) => `\\u{${c.codePointAt(0).toString(16)}}`).replace(/\t/g, '    ');

const CODES = { bold: [1, 22], dim: [2, 22], red: [31, 39], green: [32, 39], yellow: [33, 39], cyan: [36, 39] };
export const painter = (on) => (style, s) => (on && s ? s.split('\n').map((l) => `\x1b[${CODES[style][0]}m${l}\x1b[${CODES[style][1]}m`).join('\n') : s);

function wrap(s, width) {
  if (!width) return s.split('\n');
  return s.split('\n').flatMap((l) => (l.length <= width ? [l] : l.match(new RegExp(`.{1,${width}}`, 'gsu'))));
}
/** opts: { color, width, full } */
export function renderTree(tree, { color = false, width = 0, full = false } = {}) {
  const c = painter(color), lines = [], room = (pre) => (width ? Math.max(24, width - pre.length) : 0);
  const cutLines = (l, max) => (full || l.length <= max ? l : [...l.slice(0, max), `… ${l.length - max} more lines (--full shows them)`]);
  const draw = (n, pre, last, top) => {
    const head = top ? '' : pre + (last ? '└─ ' : '├─ '), body = top ? '' : pre + (last ? '   ' : '│  ');
    lines.push(c('dim', head) + c('bold', c('green', safe(n.label))) + (n.summary ? `  ${safe(n.summary)}` : '') + (n.via ? c('dim', `  [${safe(n.via)}]`) : ''));
    const guide = body + (n.children.length ? '│  ' : '   ');
    const put = (text, style) => { for (const l of wrap(text, room(guide))) lines.push(c('dim', guide) + (style ? c(style, l) : l)); };
    for (const w of n.warnings) put(`! ${safe(w)}`, 'yellow');
    const w = Math.min(24, Math.max(0, ...n.fields.map((f) => safe(f.k).length)));
    for (const f of n.fields) {
      let v = safe(f.v);
      if (!full && v.length > 180) v = `${v.slice(0, 120)} … ${v.slice(-24)} (${f.v.length} characters)`;
      const rows = wrap(v, width ? Math.max(20, room(guide) - w - 2) : 0), tone = { good: 'green', warn: 'yellow', bad: 'red' }[f.tone];
      rows.forEach((r, i) => lines.push(c('dim', guide + (i ? '' : safe(f.k)).padEnd(w) + '  ') + (tone ? c(tone, r) : r)));
    }
    const json = n.jsonText ?? (n.json !== undefined ? JSON.stringify(n.json, null, 2) : null);
    if (json) cutLines(safe(json).split('\n'), 40).forEach((l) => put(l, 'cyan'));
    if (n.text != null && (n.parent || n.kind !== 'text')) cutLines(safe(n.text).split('\n'), 40).forEach((l) => put(l));
    if (n.hex) cutLines(n.hex.split('\n'), 8).forEach((l) => put(l, 'dim'));
    if (n.truncated) put('(more inside than is opened at once)', 'dim');
    n.children.forEach((k, i) => draw(k, body, i === n.children.length - 1));
  };
  draw(tree, '', true, true);
  return lines.join('\n');
}
export function toPlain(n) {
  const o = { kind: n.kind, label: n.label };
  if (n.via) o.from = n.via;
  if (n.summary) o.summary = n.summary;
  o.fields = n.fields.map((f) => ({ name: f.k, value: f.v, ...(f.tone ? { status: { good: 'good', warn: 'warning', bad: 'bad' }[f.tone] } : {}) }));
  if (n.warnings.length) o.warnings = n.warnings;
  if (n.json !== undefined) o.json = n.json;
  if (n.text != null) o.text = n.text;
  if (n.input !== undefined && n.input !== n.text) o.input = n.input;
  if (n.bytes) o.base64 = bytesToB64(n.bytes);
  if (n.alts?.length) o.alternatives = n.alts.map((a) => a.kind);
  if (n.children.length) o.children = n.children.map(toPlain);
  return o;
}
export function renderDiff(d, { color = false, full = false } = {}) {
  const c = painter(color), out = [], cut = (s) => (s === undefined ? '(absent)' : !full && s.length > 300 ? `${safe(s.slice(0, 260))} … (${s.length} characters)` : safe(s));
  if (!d.count) return 'No differences.';
  (function go(n, depth) {
    if (n.status === 'same') return;
    const pad = '  '.repeat(depth), mark = { added: '+ ', removed: '- ', changed: '' }[n.status];
    out.push(pad + c(n.status === 'added' ? 'green' : n.status === 'removed' ? 'red' : 'bold', `${mark}${safe(n.label)}${n.via ? ` [${safe(n.via)}]` : ''}${n.summary ? `  ${safe(n.summary)}` : ''}`));
    for (const x of n.changes) out.push(`${pad}  ${safe(x.name)}`, pad + c('red', `    - ${cut(x.a)}`), pad + c('green', `    + ${cut(x.b)}`));
    n.children.forEach((k) => go(k, depth + 1));
  })(d, 0);
  return out.join('\n');
}
/** What redact() masked and what it was unsure about. */
export function renderRedaction(r, { color = false } = {}) {
  const c = painter(color), out = [];
  if (!r.found.length) out.push('Nothing to mask was found. Read it through before you share it.');
  else {
    out.push(c('bold', `Masked ${plural(r.found.reduce((n, f) => n + f.count, 0), 'value')}`));
    for (const f of r.found) out.push(`  ${safe(f.what)}${f.count > 1 ? ` (${num(f.count)} times)` : ''}  ${c('dim', safe([f.name, f.where].filter(Boolean).join('  in ')))}`);
  }
  for (const n of r.notes) out.push(c('yellow', `! ${safe(n)}`));
  for (const u of r.unchecked.slice(0, 8)) out.push(`  ${safe(u.start)}… (${num(u.length)} characters), ${safe(u.why)}${u.where ? c('dim', `  in ${safe(u.where)}`) : ''}`);
  if (r.unchecked.length > 8) out.push(`  … ${num(r.unchecked.length - 8)} more`);
  return out.join('\n');
}
export function renderScan(r, { color = false, full = false } = {}) {
  const c = painter(color), out = [c('bold', scanTitle(r)) + (r.times ? `  ${r.times.first} to ${r.times.last}` : '')], cap = full ? Infinity : 30;
  const req = (at) => (r.requests && at.length ? `${r.requests[at[0] - 1].method} ${safe(r.requests[at[0] - 1].where).slice(0, 80)}` : '');
  const more = (n) => n > cap && out.push(`  … ${num(n - cap)} more (--full shows them)`);
  out.push('', c('bold', r.attention.length ? `Needs attention: ${num(r.attention.length)}` : 'Nothing needs attention'));
  for (const a of r.attention.slice(0, cap)) out.push(`  ${c(a.level === 'secret' ? 'red' : 'yellow', a.level === 'secret' ? 'secret ' : 'problem')}  ${safe(a.what)}${a.detail ? `  ${safe(a.detail)}` : ''}${a.count > 1 ? `  ×${num(a.count)}` : ''}${c('dim', `  ${places(a.at, r.unit)}${req(a.at) ? `  ${req(a.at)}` : ''}`)}`);
  more(r.attention.length);
  if (r.tokens.length) { out.push('', c('bold', `Tokens and certificates: ${num(r.tokens.length)}`)); for (const t of r.tokens.slice(0, cap)) out.push(`  ${safe(t.label)}  ${safe(t.summary)}${t.who ? `  ${safe(t.who)}` : ''}${t.path ? c('dim', `  inside ${safe(t.path)}`) : ''}${c('dim', `  ${places(t.at, r.unit)}`)}`); more(r.tokens.length); }
  for (const g of r.ids) { out.push('', c('bold', `${g.kind}: ${num(g.distinct)} different, ${num(g.total)} in all`)); for (const x of g.top) out.push(`  ${safe(x.value)}  ×${num(x.count)}${c('dim', `  first on ${places(x.at.slice(0, 1), r.unit)}`)}`); }
  if (r.unopened) out.push('', `! ${num(r.unopened)} packed values were not opened, because there are so many.`);
  if (r.unchecked) out.push('', c('dim', `${plural(r.unchecked, 'long value')} could not be identified.`));
  return out.join('\n');
}
