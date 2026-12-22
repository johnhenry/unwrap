// Plain-text and JSON views of a decoded tree, shared by the command line and the MCP server.
import { bytesToB64 } from './core.mjs';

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
