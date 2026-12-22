import test from 'node:test';
import assert from 'node:assert/strict';
import { redact, scan, parseProto, setSchemas } from './src/index.mjs';
import { renderScan, renderRedaction } from './src/render.mjs';
const u = (x) => Buffer.from(x).toString('base64url');
const jwt = (p) => `${u('{"alg":"HS256"}')}.${u(JSON.stringify(p))}.${u('0123456789abcdef0123456789abcdef')}`;
const GH = 'ghp_' + 'a1B2'.repeat(9), PW = 'hunter2-Zebra!', ID = '3f2b8c1e-9a4d-4e7b-8c2a-1d5e6f7a8b9c', HEX = '4f1c9a7be2d84c3f9b0a6e5d1c2b3a49';

test('secrets in places where the name sits apart from the value', async () => {
  for (const s of [
    `<password><![CDATA[${PW}]]></password>`, `<add key="ApiKey" value="${PW}" />`, `<input value="${PW}" type="hidden" name="password">`, `{"html":"<add key=\\"password\\" value=\\"${PW}\\"/>"}`,
    `--x\r\nContent-Disposition: form-data; name="password"\r\n\r\n${PW}\r\n--x--`, `curl -ubob:${PW} https://a.example.test`, `machine h.example.test\n  login bob\n  password ${PW}\n`, `ENV API_TOKEN ${PW}`,
    `secret_key_base: ${PW}`, `{"password":{"value":"${PW}"}}`, `password: |\n  ${PW}\nnext: 1`, `a:\n  - password: >-\n      ${PW}\n`,
  ]) { const r = await redact(s); assert.ok(!r.value.includes(PW), `leaked: ${r.value}`); assert.equal((await redact(r.value)).value, r.value); }
});
test('text that only looks like a secret stays as it was', async () => {
  for (const s of ['if (token === null) return;', 'name="password"\n\nType it below', 'sort -u file:///tmp/x', 'docker run -u 1000:1000 x']) assert.equal((await redact(s)).value, s);
});
test('odd input neither crashes nor leaks', async () => {
  await redact('eyJaaaaaaa.eyJaaaaaaa.eyJaaaaaaa'); // a token whose parts are not text
  const deep = `x {"a":${'['.repeat(2e4)}{"password":"${PW}"}${']'.repeat(2e4)}}`;
  assert.ok(!(await redact(deep)).value.includes(PW));
  await scan('['.repeat(1e5) + ']'.repeat(1e5));
  let s = `password=${PW}`; for (let i = 0; i < 25; i++) s = encodeURIComponent(s);
  let v = (await redact(s)).value; for (let i = 0; i < 25; i++) v = decodeURIComponent(v); assert.ok(!v.includes(PW));
});
test('large one-line input is not read over and over', async () => {
  const t = process.cpuUsage();
  for (const s of ['cookie: a='.repeat(1e4), 'authorization: '.repeat(7e3), 'password=${'.repeat(9e3), '-----BEGIN ' + 'PRIVATE KEY '.repeat(8e3)]) await redact(s);
  const used = process.cpuUsage(t), ms = (used.user + used.system) / 1000;
  assert.ok(ms < 20000, `${ms} ms of processor time`);
});
test('a scan never shows a secret, wherever it also turns up', async () => {
  const e = (url, method = 'GET') => ({ request: { method, url, headers: [] }, response: { status: 200, headers: [], content: {} } });
  const har = (...list) => JSON.stringify({ log: { entries: list } });
  for (const [s, secret] of [
    [`password=${ID}\n`, ID], [`Cookie: sessionid=${ID}\n`, ID], [`password=https://a.example.test/reset?u=${ID}\n`, ID], [`token=00-${HEX}-${HEX.slice(0, 16)}-01\n`, HEX],
    [har(e(`https://hooks.slack.com/services/T000/B000/${HEX}`)), HEX], [har(e(`https://a.example.test/bot/${GH}/send`)), GH], [har(e('https://a.example.test/', GH)), GH],
    [`{"${GH}":{"password":"${PW}"}}`, GH], [`token: ${jwt({ sub: GH, exp: 1 })}\n`, GH], [`password=${PW}\n${jwt({ sub: PW, exp: 1 })}\n`, PW],
  ]) { const r = await scan(s); assert.ok(!(renderScan(r, { full: true }) + JSON.stringify(r)).includes(secret), `shown for ${s.slice(0, 80)}`); }
  const r = await redact(`{"${GH}":{"password":"${PW}"}}`); assert.ok(!(renderRedaction(r) + JSON.stringify(r)).includes(GH));
});
test('a token that still works needs attention, and every request is counted', async () => {
  const r = await scan(`Authorization: Bearer ${jwt({ sub: 'user_1', exp: 4e9 })}\n`, { now: Date.UTC(2026, 11, 22) });
  assert.deepEqual(r.attention.map((a) => [a.level, a.what, a.at]), [['secret', 'JSON Web Token, not expired', [1]]]);
  const entries = Array.from({ length: 300 }, () => ({ request: { method: 'GET', url: 'https://a.example.test/', headers: [{ name: 'Authorization', value: `Bearer ${GH}` }] }, response: { status: 200 } }));
  assert.equal((await scan(JSON.stringify({ log: { entries } }))).attention[0].at.length, 300);
});
test('a broken .proto file fails quickly and says why', () => {
  for (const s of ['message A {'.repeat(2e4), `message A {${'oneof o {'.repeat(2e4)}`, '"\\'.repeat(3e4), '/*'.repeat(3e4)]) assert.throws(() => parseProto(s), /Line 1 of the \.proto file/);
});
test('a map entry with a default key keeps it', async () => {
  const { decodeWith } = await import('./src/schema.mjs'), sc = parseProto('message M { map<int32, string> m = 1; }');
  assert.deepEqual(decodeWith(sc, 'M', Uint8Array.from([10, 3, 18, 1, 97])).value, { m: { 0: 'a' } });
  setSchemas([]);
});
