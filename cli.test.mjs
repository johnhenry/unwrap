import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { writeFileSync, mkdtempSync } from 'node:fs';
import { createHmac, createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const dir = mkdtempSync(join(tmpdir(), 'unwrap-cli-'));
const run = (args, input = '', env = {}) => { const r = spawnSync(process.execPath, ['bin/unwrap.mjs', ...args], { input, env: { ...process.env, XDG_CONFIG_HOME: dir, UNWRAP_KEY: '', NO_COLOR: '', FORCE_COLOR: '', ...env } }); return { code: r.status, out: r.stdout.toString(), err: r.stderr.toString(), raw: r.stdout }; };
const u = (x) => Buffer.from(x).toString('base64url');
const jwt = (p, k = 'sec') => { const m = `${u('{"alg":"HS256"}')}.${u(JSON.stringify(p))}`; return `${m}.${createHmac('sha256', k).update(m).digest('base64url')}`; };
const url = (p) => `https://a.example.test/cb?page=1&state=${gzipSync(JSON.stringify(p)).toString('base64url')}`;

test('decode from arguments, pipe and file', () => {
  assert.match(run(['30 9 * * 1-5']).out, /At 09:30 on Mon–Fri/);
  assert.match(run(['30', '9', '*', '*', '1-5']).out, /Cron/);
  const v = url({ t: jwt({ sub: 'x' }) });
  assert.match(run([], v).out, /└─ JSON Web Token/);
  writeFileSync(join(dir, 'v'), v); assert.equal(run(['-f', join(dir, 'v'), '--pick', 'jwt']).out.trim(), jwt({ sub: 'x' }));
  assert.equal(JSON.parse(run(['--json'], v).out).children[0].children[0].children[0].kind, 'json');
  assert.equal(run(['--pick', 'gzip'], gzipSync('hello')).code, 0);
  assert.match(run(['--as', 'number', '1766390400']).out, /^Integer/);
});
test('errors and exit codes', () => {
  assert.equal(run([]).code, 1); assert.equal(run(['--nope']).code, 2);
  assert.match(run(['-----BEGIN X-----']).err, /put -- before it/);
  assert.equal(run(['--', '-----BEGIN X-----']).code, 0);
  assert.equal(run(['-f', '/no/such']).code, 2);
  assert.match(run(['--pick', 'zip', 'hello there']).err, /Found: text/);
  assert.equal(run(['--as', 'uuid', 'hello']).code, 1);
  assert.match(run(['--', 'diff']).out, /^Text/);
});
test('decoded control codes never reach the terminal', () => {
  const evil = Buffer.from('{"a":"x","b":"\u001b]0;owned\u0007\u202e"}'.replace(/\u001b/, '\\u001b').replace(/\u0007/, '\\u0007')).toString('base64');
  for (const s of [evil, `hello \u001b[31mred\u001b[0m and some more plain words to follow along here ${'x '.repeat(80)}`]) { const o = run([], s).out; assert.ok(!/[\x1b\x07\u202e]/.test(o), o); }
  assert.ok(run([], 'hello', { FORCE_COLOR: '1' }).out.includes('\x1b['));
});
test('diff', () => {
  const r = run(['diff', url({ t: jwt({ sub: 'x' }) }), url({ t: jwt({ sub: 'y' }) })]);
  assert.equal(r.code, 1); assert.match(r.out, /\$\.payload\.sub\n.*- "x"\n.*\+ "y"/);
  assert.equal(run(['diff', '#fff', '#fff']).code, 0);
});
test('set and verify', () => {
  const v = url({ t: jwt({ sub: 'x', n: 1 }), to: 'a', page: 'p' });
  const plain = run(['set', '$.to', 'b'], v); assert.equal(plain.code, 0); assert.match(run(['--pick', 'json'], plain.out).out, /"to": "b"/);
  const bad = run(['set', '$.sub', 'z'], v); assert.match(bad.err, /unsigned/);
  const good = run(['set', '$.sub', 'z'], v, { UNWRAP_KEY: 'sec' });
  assert.equal(run(['--pick', 'jwt'], good.out).out.trim(), jwt({ sub: 'z', n: 1 }));
  assert.equal(run(['verify'], good.out, { UNWRAP_KEY: 'sec' }).code, 0); assert.equal(run(['verify'], good.out, { UNWRAP_KEY: 'no' }).code, 1); assert.equal(run(['verify'], good.out).code, 2);
  assert.match(run(['set', '?page', '2'], v).out, /\?page=2&state=/);
  assert.match(run(['set', '$.nope', '2'], v).err, /Found no/);
  assert.match(run(['set', '$.sub', 'q', JSON.stringify({ sub: 'a', t: jwt({ sub: 'b' }) })]).err, /2 layers \(json, jwt\)/);
  assert.match(run(['set', '--in', 'json', '$.sub', 'q', JSON.stringify({ sub: 'a', t: jwt({ sub: 'b' }) })]).out, /^\{"sub":"q"/);
  assert.equal(run(['verify', '-f', 'src/sample-cert.pem', '--host', 'x.example.test']).code, 0);
  assert.equal(run(['verify', '--hash', createHash('sha256').update('hi\n').digest('hex')], 'hi\n').code, 0);
});
test('custom formats file', () => {
  writeFileSync(join(dir, 'f.json'), '[{"name":"Order","pattern":"^ord_\\\\d+$"}]');
  assert.match(run(['--formats', join(dir, 'f.json'), 'ord_12']).out, /^Order/);
  writeFileSync(join(dir, 'g.json'), '[{}]'); assert.match(run(['--formats', join(dir, 'g.json'), 'x']).err, /needs a "name"/);
});
test('mcp: old and new handshakes', () => {
  const ask = (...m) => run(['mcp'], m.map((x) => (typeof x === 'string' ? x : JSON.stringify({ jsonrpc: '2.0', ...x }))).join('\n') + '\n').out.trim().split('\n').map((l) => JSON.parse(l));
  const old = ask({ id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } }, { method: 'notifications/initialized' }, { id: 2, method: 'tools/list' }, { id: 3, method: 'tools/call', params: { name: 'unwrap', arguments: { input: '@daily' } } }, { id: 4, method: 'tools/call', params: { name: 'unwrap' } }, { id: 5, method: 'nope' }, 'junk');
  assert.equal(old.length, 6); assert.equal(old[0].result.protocolVersion, '2025-06-18'); assert.equal(old[1].result.tools.length, 5); assert.equal(old[1].result.resultType, undefined);
  assert.match(old[2].result.content[0].text, /Cron/); assert.equal(old[3].result.isError, true); assert.equal(old[4].error.code, -32601); assert.equal(old[5].error.code, -32700);
  const meta = (v) => ({ _meta: { 'io.modelcontextprotocol/protocolVersion': v } });
  const now = ask({ id: 1, method: 'server/discover', params: meta('2026-07-28') }, { id: 2, method: 'tools/list', params: meta('2026-07-28') }, { id: 3, method: 'tools/list', params: meta('1900-01-01') }, { id: 4, method: 'tools/call', params: { ...meta('2026-07-28'), name: 'set_value', arguments: { input: '{"a":1}', path: '$.a', value: '2' } } });
  assert.deepEqual(now[0].result.supportedVersions, ['2026-07-28']); assert.equal(now[1].result.resultType, 'complete'); assert.equal(now[2].error.code, -32022); assert.equal(now[3].result.content[0].text, '{"a":2}');
});
test('mcp: scan lists personal data only when asked', () => {
  const lines = [true, false, undefined].map((personal, id) => JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name: 'scan', arguments: { input: 'mail to a@example.test\n', personal } } }));
  const [on, off, unset] = run(['mcp'], lines.join('\n') + '\n').out.trim().split('\n').map((l) => JSON.parse(l).result.content[0].text);
  assert.match(on, /email/i); assert.equal(off, unset); assert.match(off, /Nothing needs attention/);
});
test('split and whole', () => {
  assert.match(run([], 'https://a.example.test/\nhttps://b.example.test/').out, /^Several values  2 values/);
  assert.match(run(['--split', 'red', 'shoes']).out, /^Several values/); assert.equal(run(['--split', 'red']).code, 1);
  assert.match(run(['--whole'], '{"a":1} {"b":2}').out, /^Text/); assert.equal(run(['--whole', '--split', 'x']).code, 2);
  assert.equal(run(['set', 'value 2', '#000', '#fff #123456']).out.trim(), '#fff #000');
});
test('redact, scan and schemas', () => {
  const secret = 'hunter2-Zebra!', packed = u(gzipSync(`{"password":"${secret}"}`));
  let r = run(['redact'], `state=${packed}\n`); assert.equal(r.code, 0); assert.ok(r.out.startsWith('state=') && r.out.endsWith('\n')); assert.match(r.err, /Masked 1 value\n  password  REDACTED-PASSWORD-1  in base64 › gzip/);
  assert.ok(!run([], r.out).out.includes(secret)); assert.equal(JSON.parse(run(['redact', '--json', `password=${secret}`]).out).value, 'password=REDACTED-PASSWORD-1');
  assert.equal(run(['redact', '--personal', 'to a@example.test']).out, 'to REDACTED-EMAIL-1'); assert.equal(run(['redact'], '').code, 1);
  const log = join(dir, 'a.log'); writeFileSync(log, `2026-12-22T09:00:00Z ok\n2026-12-22T09:00:01Z password=${secret}\n`);
  r = run(['scan', log]); assert.equal(r.code, 1); assert.match(r.out, /secret   password  line 2/); assert.ok(!r.out.includes(secret));
  assert.equal(run(['scan'], 'all quiet\n').code, 0); assert.equal(run(['scan', '/no/such']).code, 2); assert.equal(JSON.parse(run(['scan', '--json', log, log]).out).length, 2);
  const proto = join(dir, 'a.proto'); writeFileSync(proto, 'syntax="proto3"; message User { string name = 1; int32 age = 2; }');
  assert.match(run(['--proto', proto, Buffer.from('0a03626f621007', 'hex').toString('base64')]).out, /Protocol Buffers: User[\s\S]*"name": "bob"/);
  assert.equal(run(['--proto', proto, '--message', 'X', 'a']).code, 2); assert.equal(run(['--message', 'X', 'a']).code, 2);
});
