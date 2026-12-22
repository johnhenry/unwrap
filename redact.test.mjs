import test from 'node:test';
import assert from 'node:assert/strict';
import { gzipSync, deflateRawSync, gunzipSync } from 'node:zlib';
import { generateKeyPairSync } from 'node:crypto';
import { redact, setFormats, analyze } from './src/index.mjs';
const u = (x) => Buffer.from(x).toString('base64url'), b = (x) => Buffer.from(x).toString('base64');
const jwt = (p) => `${u('{"alg":"HS256"}')}.${u(JSON.stringify(p))}.${u('0123456789abcdef0123456789abcdef')}`;
const GH = 'ghp_' + 'a1B2'.repeat(9), PW = 'hunter2-Zebra!';
const layers = async (t) => { const out = []; (function w(n) { out.push(n.input ?? '', n.text ?? '', JSON.stringify(n.json ?? ''), ...n.fields.map((f) => f.v)); n.children.forEach(w); })(await analyze(t)); return out.join('\n'); };
const gone = async (s, secret, opts) => { const r = await redact(s, opts); assert.ok(!r.value.includes(secret), `leaked: ${r.value}`); assert.ok(!(await layers(r.value)).includes(secret), 'leaked inside a layer'); assert.ok(r.found.length); return r; };

test('secrets by name, in many notations', async () => {
  for (const s of [`password=${PW}`, `{"password":"${PW}"}`, `x {"a":{"dbPassword": "${PW}"}} y`, `DB_PASSWORD='${PW}'`, `export PGPASSWORD=${PW}`, `client_secret: ${PW}`, `<ns:password>${PW}</ns:password>`, `run --password ${PW} --x`, `mysql --password=${PW}`, `{\\"password\\":\\"${PW}\\"}`, `&quot;password&quot;:&quot;${PW}&quot;`, `curl -u bob:${PW} https://a.example.test`, `postgres://bob:${encodeURIComponent(PW)}@db.example.test/x`, `[{"name":"X-Api-Key","value":"${PW}"}]`, `cookies = {"cookies":[{"value":"${PW}","name":"a"}]}`, `Cookie: theme="dark mode"; sid=${PW}`, `curl -H "Cookie: a=${PW}" https://a.example.test`, `Set-Cookie: s=${PW}; Path=/; Secure`, `a=1&token=${encodeURIComponent(PW)}&b=2`, `{"secrets":{"one":"${PW}"}}`]) await gone(s, PW);
});
test('surrounding text stays byte for byte', async () => {
  assert.equal((await redact(`{ "a" : 1.0,\n "password" : "${PW}", "n":12345678901234567890 }`)).value, '{ "a" : 1.0,\n "password" : "REDACTED-PASSWORD-1", "n":12345678901234567890 }');
  assert.equal((await redact(`Set-Cookie: s=${PW}; Path=/; Secure`)).value, 'Set-Cookie: s=REDACTED-COOKIE-1; Path=/; Secure');
  for (const s of ['the quick brown fox', 'invalid token: expired', 'max_tokens: 4096', '{"usage":{"total_tokens":1500}}', 'password: ${DB_PASSWORD}', 'token_type=bearer', 'https://a.example.test/docs?page=2#top', 'src/components/very/long/path/index.js', '2026-12-22T09:30:00Z GET /a 200', 'the Bearer authentication scheme', '30 9 * * 1-5'])
    { const r = await redact(s); assert.equal(r.value, s); assert.equal(r.found.length, 0, s); }
});
test('secrets inside layers', async () => {
  const inner = JSON.stringify({ user: 'bob', token: GH });
  for (const s of [b(inner), u(gzipSync(inner)), Buffer.from(inner).toString('hex'), b(deflateRawSync(inner)), b(b(b(inner))), `https://a.example.test/cb?x=1&state=${u(gzipSync(inner))}#t`, `data:text/plain;base64,${b(inner)}`, `log data=${b(inner)} end`, encodeURIComponent(inner), encodeURIComponent(encodeURIComponent(inner)), JSON.stringify({ a: inner }), JSON.stringify({ a: JSON.stringify({ b: b(inner) }) }), b(inner + ' '.repeat(90)).replace(/.{40}/g, '$&\n'), jwt({ sub: 'x', nested: b(inner) }), JSON.stringify({ [GH]: 1 })]) await gone(s, GH);
  const r = await gone(u(gzipSync(inner)), GH); assert.equal(gunzipSync(Buffer.from(r.value, 'base64url')).toString(), '{"user":"bob","token":"REDACTED-GITHUB-PERSONAL-ACCESS-TOKEN-1"}');
  assert.match(r.found[0].where, /base64 › gzip › \$\.token/);
  const bytes = await redact(new Uint8Array(gzipSync(inner))); assert.ok(!gunzipSync(bytes.value).toString().includes(GH));
});
test('layers that cannot be rebuilt are masked whole', async () => {
  const mp = Buffer.concat([Buffer.from([0x81, 0xa8]), Buffer.from('password'), Buffer.from([0xa0 + PW.length]), Buffer.from(PW)]);
  assert.match((await redact(b(mp))).value, /^REDACTED-ENCODED-DATA-1$/);
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }), der = privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');
  assert.equal((await redact(`a\n${pem}b`)).value, 'a\nREDACTED-PRIVATE-KEY-1\nb');
  assert.match((await redact(`x ${der} y`)).value, /^x REDACTED-ENCODED-DATA-1 y$/);
  const jwk = privateKey.export({ format: 'jwk' }); await gone(JSON.stringify(jwk), jwk.d);
});
test('tokens keep their claims and lose their signature', async () => {
  const t = jwt({ sub: 'user_1', client_secret: PW }), r = await gone(`Authorization: Bearer ${t}`, PW), v = r.value.split(' ')[2].split('.');
  assert.equal(JSON.parse(Buffer.from(v[1], 'base64url')).sub, 'user_1'); assert.match(v[2], /^REDACTED-SIGNATURE-1$/);
  assert.equal(Buffer.from((await redact(`Authorization: Basic ${b('bob:' + PW)}`)).value.split(' ')[2], 'base64').toString(), 'bob:REDACTED-PASSWORD-1');
});
test('repeats get the same name, also before the name is known', async () => {
  const r = await redact(`login with ${PW} ok\npassword=${PW}\nstate=${b(`it was ${PW} again`)}`);
  assert.ok(!r.value.includes(PW)); assert.equal(r.found.length, 1); assert.equal(r.found[0].count, 3);
  assert.equal((await redact(r.value)).value, r.value); assert.equal((await redact(r.value)).found.length, 0);
});
test('options, own formats and unidentified values', async () => {
  const s = 'mail bob@example.test from 203.0.113.9 card 4111 1111 1111 1111 id kJ8sQ2pLx9Vb3NmT7wRz5YcD';
  const plain = await redact(s); assert.equal(plain.value, s); assert.equal(plain.unchecked.length, 1);
  assert.equal((await redact(s, { personal: true, strict: true })).value, 'mail REDACTED-EMAIL-1 from REDACTED-IP-ADDRESS-1 card REDACTED-CARD-NUMBER-1 id REDACTED-UNKNOWN-VALUE-1');
  setFormats([{ name: 'Badge', pattern: '^bdg_\\d+$', secret: true }]); try { assert.equal((await redact('id=bdg_12345 x')).value, 'id=REDACTED-BADGE-1 x'); } finally { setFormats([]); }
});
test('a large log is quick', async () => {
  const line = (i) => `2026-12-22T09:30:00Z INFO req=${i} {"path":"/a","n":${i}} url=https://a.example.test/x?id=${i}&token=${PW}${i} sha=${'ab12'.repeat(8)}\n`;
  const s = Array.from({ length: 5000 }, (_, i) => line(i)).join(''), t = process.cpuUsage(), r = await redact(s), used = process.cpuUsage(t), ms = (used.user + used.system) / 1000; // not the clock, which a busy machine stretches
  assert.ok(!r.value.includes(PW)); assert.ok(ms < 12000, `${ms} ms of processor time`);
});
test('a secret under random layers never gets out', async () => {
  let seed = 7; const rnd = (n) => (seed = (seed * 1103515245 + 12345) % 2147483648) % n;
  const wrap = [
    ['b64', b], ['b64url', u], ['hex', (x) => Buffer.from(x).toString('hex')], ['gzip', (x) => b(gzipSync(x))], ['gzip url', (x) => u(gzipSync(x))], ['deflate', (x) => b(deflateRawSync(x))],
    ['json', (x) => JSON.stringify({ id: 1, items: [{ note: 'n', data: x }] })], ['json text', (x) => JSON.stringify(x)], ['url', (x) => `https://a.example.test/p?a=1&next=${encodeURIComponent(x)}&z=2`], ['percent', encodeURIComponent],
    ['jwt', (x) => jwt({ sub: 'u', data: x })], ['log', (x) => `2026-12-22T09:30:00Z INFO data=${x}`], ['form', (x) => `a=1&b=${encodeURIComponent(x)}`], ['http', (x) => `POST /a HTTP/1.1\nHost: a.example.test\n\n${x}`], ['datauri', (x) => `data:text/plain;base64,${b(x)}`],
  ];
  for (let i = 0; i < 400; i++) {
    let s = [GH, `password=${PW}`, JSON.stringify({ api_key: PW }), `Authorization: Bearer ${GH}`][rnd(4)]; const how = [];
    for (let d = 1 + rnd(4); d; d--) { const [n, f] = wrap[rnd(wrap.length)]; s = f(s); how.push(n); }
    const r = await redact(s), all = r.value + await layers(r.value);
    assert.ok(r.found.length, `missed under ${how}: ${s.slice(0, 200)}`);
    assert.ok(!all.includes(GH) && !all.includes(PW), `leaked under ${how}`);
  }
});
