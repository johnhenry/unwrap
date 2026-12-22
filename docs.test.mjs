// The documentation is run: every js block must work and print what its "// →" comments say.
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import * as lib from './src/index.mjs';
import * as render from './src/render.mjs';

const run = promisify(execFile), root = import.meta.dirname;
const read = (f) => readFileSync(`${root}/${f}`, 'utf8');
const pages = ['README.md', 'examples/README.md', ...readdirSync(`${root}/docs`).filter((f) => f.endsWith('.md')).map((f) => `docs/${f}`)];

test('every js example prints what it says', { concurrency: true }, async (t) => {
  const blocks = pages.flatMap((page) => [...read(page).matchAll(/```js\n([\s\S]*?)```/g)].map((m) => ({ page, code: m[1], line: read(page).slice(0, m.index).split('\n').length })));
  assert.ok(blocks.length > 10);
  await Promise.all(blocks.map((b) => t.test(`${b.page}:${b.line}`, async () => {
    const { stdout } = await run(process.execPath, ['--input-type=module', '-e', b.code], { cwd: root });
    assert.equal(stdout.trimEnd(), [...b.code.matchAll(/\/\/ → (.*)/g)].map((m) => m[1]).join('\n'));
  })));
});

test('every example runs', async () => {
  const files = readdirSync(`${root}/examples`).filter((f) => f.endsWith('.mjs')), index = read('examples/README.md');
  for (const f of files) assert.ok(index.includes(`(./${f})`), `${f} is missing from examples/README.md`);
  await Promise.all(files.map((f) => run(process.execPath, [`examples/${f}`], { cwd: root })));
});

test('links between pages lead somewhere', () => {
  const slug = (h) => h.toLowerCase().replace(/[`*]/g, '').replace(/[^\w\s-]/g, '').trim().replace(/\s/g, '-');
  for (const page of pages) {
    for (const [, target] of read(page).matchAll(/\]\((?!https?:)([^)]+)\)/g)) {
      const [path, anchor] = target.split('#'), file = path ? new URL(path, `file:///${page}`).pathname.slice(1) : page;
      assert.ok(existsSync(`${root}/${file}`), `${page}: ${target}`);
      if (anchor) assert.ok([...read(file).matchAll(/^#+ (.*)$/gm)].some((m) => slug(m[1]) === anchor), `${page}: ${target}`);
    }
  }
});

test('types, reference and code name the same things', () => {
  const names = (text) => [...text.matchAll(/^export function (\w+)/gm)].map((m) => m[1]).sort();
  assert.deepEqual(names(read('src/index.d.mts')), Object.keys(lib).sort());
  assert.deepEqual(names(read('src/render.d.mts')), Object.keys(render).sort());
  const docs = pages.map(read).join('\n');
  for (const n of [...Object.keys(lib), ...Object.keys(render)]) assert.ok(docs.includes(n), `${n} is not documented`);
});

test('every kind is typed and documented', () => {
  const src = ['core', 'formats', 'schema'].map((f) => read(`src/${f}.mjs`)).join('\n'), api = read('docs/api.md'), types = read('src/index.d.mts');
  const kinds = new Set([...src.matchAll(/\bkind: '([a-z0-9]+)'/g), ...src.matchAll(/\bpacked\('([a-z]+)'/g)].map((m) => m[1]).concat('gzip', 'zlib', 'html', 'xml'));
  kinds.delete('whole'); // only a value for `as`
  for (const k of kinds) { assert.ok(api.includes(`\`${k}\``), `${k} is missing from docs/api.md`); assert.ok(types.includes(`'${k}'`), `${k} is missing from the types`); }
  for (const [, k] of types.split('export interface')[0].matchAll(/'([a-z0-9]+)'/g)) assert.ok(kinds.has(k), `${k} is typed but never returned`);
});

test('what the documentation promises', async () => {
  const tree = await lib.analyze('{"count":1,"name":"a"}');
  assert.equal((await lib.setValue(tree, '$.count', '42')).value, '{"count":42,"name":"a"}');
  assert.equal((await lib.setValue(tree, '$.name', '42')).value, '{"count":1,"name":"42"}');
  const sources = readdirSync(`${root}/src`).filter((f) => f.endsWith('.mjs')).map((f) => read(`src/${f}`)).join('\n');
  assert.doesNotMatch(sources, /\bfetch\(|XMLHttpRequest|WebSocket|sendBeacon|EventSource/); // no requests
  for (const f of ['extension/panel.html', 'extension/requests.html']) assert.doesNotMatch(read(f), /<(?:link|script|img)[^>]+https?:/);
});

test('every command line option is documented', () => {
  const help = read('bin/unwrap.mjs').split('const HELP')[1].split('`;')[0], page = read('docs/command-line.md');
  for (const [o] of help.matchAll(/--[a-z][a-z-]+/g)) assert.ok(page.includes(o), `${o} is not documented`);
});
