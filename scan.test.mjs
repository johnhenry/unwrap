import test from 'node:test';
import assert from 'node:assert/strict';
import { gzipSync } from 'node:zlib';
import { scan, places } from './src/index.mjs';
const now = Date.UTC(2026, 11, 22, 12), u = (x) => Buffer.from(x).toString('base64url');
const jwt = (p) => `${u('{"alg":"HS256"}')}.${u(JSON.stringify(p))}.${u('0123456789abcdef0123456789abcdef')}`;
const old = jwt({ sub: 'user_1', exp: now / 1000 - 3600 }), live = jwt({ sub: 'user_2', exp: now / 1000 + 3600 }), PW = 'hunter2-Zebra!', ID = 'f47ac10b-58cc-4372-a567-0e02b2c3d479';
test('a log: secrets, token state, ids, times', async () => {
  const s = [`2026-12-22T08:00:00Z start ip=203.0.113.9 req=${ID}`, `2026-12-22T09:00:00Z auth token=${old}`, `2026-12-22T09:10:00Z auth token=${old}`, `2026-12-22T10:00:00Z ok ${u(gzipSync(JSON.stringify({ t: live, req: ID })))}`, `2026-12-22T11:00:00Z db password=${PW} req=${ID}`].join('\n') + '\n';
  const r = await scan(s, { now });
  assert.equal(r.size, 5); assert.deepEqual(r.times, { first: '2026-12-22T08:00:00.000Z', last: '2026-12-22T11:00:00.000Z' });
  const pw = r.attention.find((x) => x.level === 'secret'); assert.equal(pw.what, 'password'); assert.deepEqual(pw.at, [5]);
  const ex = r.attention.find((x) => x.level === 'problem'); assert.match(ex.detail, /^user_1: Expired 1 hour ago\./); assert.deepEqual(ex.at, [2, 3]);
  assert.equal(r.tokens.length, 2); assert.match(r.tokens[1].path, /Base64.*Gzip.*JSON/); assert.match(r.tokens[1].summary, /expires in/);
  const id = r.ids.find((x) => x.kind === 'UUID'); assert.equal(id.distinct, 1); assert.deepEqual(id.top[0].at, [1, 4, 5]);
  assert.ok(!JSON.stringify(r).includes(PW)); assert.ok(!JSON.stringify(r).includes(old));
  assert.equal(places([1, 2, 3, 4, 5], 'line'), 'lines 1, 2, 3 and 2 more');
});
test('a HAR file reports by request', async () => {
  const e = (url, headers, body) => ({ startedDateTime: '2026-12-22T09:00:00Z', request: { method: 'GET', url, headers }, response: { status: 200, headers: [], content: { text: body } } });
  const har = JSON.stringify({ log: { entries: [e('https://a.example.test/one', [{ name: 'Cookie', value: `sid=${PW}` }], ''), e('https://a.example.test/two?x=1', [{ name: 'Authorization', value: `Bearer ${old}` }], `{"id":"${ID}"}`)] } });
  const r = await scan(har, { now });
  assert.equal(r.kind, 'har'); assert.equal(r.requests[1].where, 'a.example.test/two');
  assert.deepEqual(r.attention.find((x) => x.level === 'secret').at, [1]); assert.match(r.attention.find((x) => x.level === 'secret').detail, /request\.headers/);
  assert.deepEqual(r.attention.find((x) => x.level === 'problem').at, [2]); assert.deepEqual(r.ids[0].top[0].at, [2]);
});
test('a large log is quick', async () => {
  const s = Array.from({ length: 5000 }, (_, i) => `2026-12-22T09:30:00Z INFO ip=10.0.${i % 200}.4 req=${ID.slice(0, -4)}${String(i).padStart(4, '0')} t=${i % 9 ? '-' : jwt({ sub: `u${i}`, exp: 1 })}`).join('\n'), t = Date.now(), r = await scan(s, { now });
  assert.equal(r.ids.find((x) => x.kind === 'UUID').distinct, 5000); assert.ok(Date.now() - t < 20000, `${Date.now() - t} ms`);
});
