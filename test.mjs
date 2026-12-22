import test from 'node:test';
import assert from 'node:assert/strict';
import { gzipSync, deflateSync } from 'node:zlib';
import { readFileSync } from 'node:fs';
import { analyze, parseCron, describeCron, nextCron } from './src/core.mjs';

const NOW = Date.UTC(2026, 11, 22, 12, 0, 0);
const A = (s, o = {}) => analyze(s, { now: NOW, ...o });
const b64u = (x) => Buffer.from(x).toString('base64url');
const jwt = (payload, header = { alg: 'HS256', typ: 'JWT' }) => `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(payload))}.${b64u('0123456789abcdef0123456789abcdef')}`;
const kinds = (n) => [n.kind, ...(n.children || []).flatMap(kinds)];
const field = (n, k) => n.fields.find((f) => f.k === k)?.v;

test('jwt: claims, expiry, nested', async () => {
  const n = await A(jwt({ sub: 'u_1', iss: 'https://auth.example.test/', iat: 1766000000, exp: 1766003600 }));
  assert.equal(n.kind, 'jwt');
  assert.match(n.summary, /HS256 · expired/);
  assert.equal(field(n, 'Lifetime'), '1h');
  assert.ok(n.warnings.some((w) => /Expired/.test(w)));
  assert.ok(n.children.some((c) => c.kind === 'url' && c.via === '$.iss'));
  const live = await A(jwt({ exp: NOW / 1000 + 7200 }));
  assert.match(live.summary, /expires in 2 hours/);
  const none = await A(jwt({ a: 1 }, { alg: 'none' }));
  assert.ok(none.warnings.some((w) => /unsigned/.test(w)));
});

test('deep nesting: url > base64url > gzip > json > jwt + uuid7 + timestamp', async () => {
  const inner = { token: jwt({ exp: 1900000000 }), trace: '0193e7a0-5b7c-7cc3-98c4-dc0c0c07398f', created_at: 1766390400 };
  const state = gzipSync(JSON.stringify(inner)).toString('base64url');
  const n = await A(`https://app.example.test/callback?state=${state}&utm_source=news&code=abc`);
  assert.deepEqual(kinds(n).slice(0, 4), ['url', 'base64', 'gzip', 'json']);
  const json = n.children[0].children[0].children[0];
  assert.deepEqual(json.children.map((c) => c.kind).sort(), ['jwt', 'timestamp', 'uuid']);
  assert.equal(field(n, 'Without tracking'), `https://app.example.test/callback?state=${state}&code=abc`);
});

test('zlib and plain base64 text', async () => {
  const z = await A(deflateSync('{"hello":"world","n":[1,2,3]}').toString('base64'));
  assert.deepEqual(kinds(z), ['base64', 'zlib', 'json']);
  const t = await A(Buffer.from('hello there, general kenobi').toString('base64'));
  assert.deepEqual(kinds(t), ['base64', 'text']);
});

test('plain words are text, not base64/hex', async () => {
  for (const s of ['password', 'hello world', 'Thursday', 'administrator', 'facade', 'README', 'the quick brown fox'])
    assert.equal((await A(s)).kind, 'text', s);
});

test('timestamps', async () => {
  assert.equal((await A('1766390400')).kind, 'timestamp');
  assert.equal(field(await A('1766390400'), 'Unit'), 'seconds');
  assert.equal(field(await A('1766390400123'), 'Unit'), 'milliseconds');
  assert.equal(field(await A('1766390400123456'), 'Unit'), 'microseconds');
  assert.equal((await A('2026-12-22T09:30:00Z')).kind, 'date');
  assert.equal((await A('Tue, 22 Dec 2026 09:30:00 GMT')).kind, 'date');
  assert.equal((await A('12345')).kind, 'number');
  const sf = await A('1300000000000000000');
  assert.ok(['snowflake', 'timestamp'].includes(sf.kind));
});

test('uuid versions', async () => {
  const v4 = await A('f47ac10b-58cc-4372-a567-0e02b2c3d479');
  assert.match(v4.summary, /version 4/);
  const v7 = await A('0193e7a0-5b7c-7cc3-98c4-dc0c0c07398f');
  assert.match(field(v7, 'Embedded time'), /^2024-12-/);
  const v1 = await A('c232ab00-9414-11ec-b3c8-9f6bdeced846');
  assert.match(field(v1, 'Embedded time'), /^2022-02-22/);
  assert.equal((await A('01ARZ3NDEKTSV4RRFFQ69G5FAV')).kind, 'ulid');
});

test('hex: digests, mac, text', async () => {
  const sha = await A('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(sha.kind, 'hex'); assert.match(sha.summary, /SHA-256/);
  assert.match((await A('a4:83:e7:2b:10:9f')).summary, /MAC/);
  assert.deepEqual(kinds(await A('48656c6c6f2c20776f726c6421')), ['hex', 'text']);
  assert.equal((await A('deadbeefcafebabe')).kind, 'hex');
});

test('colours', async () => {
  const c = await A('#257de0');
  assert.equal(c.kind, 'color'); assert.equal(field(c, 'RGB'), 'rgb(37 125 224)');
  assert.match(field(c, 'OKLCH'), /^oklch\(5\d\.\d% 0\.1\d+ 25\d/);
  assert.equal((await A('rgb(255, 0, 0)')).fields[0].v, '#ff0000');
  assert.equal((await A('hsl(120 100% 25%)')).fields[0].v, '#008000');
});

test('cron', async () => {
  const d = (s) => describeCron(parseCron(s));
  assert.equal(d('*/15 * * * *'), 'Every 15 minutes');
  assert.equal(d('30 9 * * 1-5'), 'At 09:30 on Mon–Fri');
  assert.equal(d('0 0 1 1 *'), 'At 00:00 on day 1 of the month in Jan');
  assert.equal(d('0 * * * *'), 'Every hour, on the hour');
  assert.equal(d('0 3 * * *'), 'At 03:00 every day');
  assert.equal(d('0 9,17 * * *'), 'At 09:00, 17:00 every day');
  assert.equal(parseCron('hello there my old friend'), null);
  const c = parseCron('30 9 * * mon-fri');
  const next = nextCron(c, new Date(2026, 11, 25, 10, 0).getTime(), 2); // Fri 10:00 -> Mon, Tue
  assert.deepEqual(next.map((t) => new Date(t).getDay()), [1, 2]);
  assert.equal(new Date(next[0]).getHours(), 9);
  const n = await A('0 3 * * 0');
  assert.equal(n.kind, 'cron'); assert.equal(field(n, 'Interval'), '7d');
  assert.equal((await A('@daily')).kind, 'cron');
  assert.ok((await A('0 0 31 2 *')).warnings.some((w) => /never fires/.test(w)));
});

test('ip', async () => {
  const c = await A('192.168.1.77/24');
  assert.equal(field(c, 'Network'), '192.168.1.0/24'); assert.equal(field(c, 'Broadcast'), '192.168.1.255');
  assert.match(field(c, 'Usable hosts'), /^254/);
  assert.match((await A('100.101.102.103')).summary, /NAT/);
  const v6 = await A('2001:db8::1');
  assert.equal(field(v6, 'Expanded'), '2001:0db8:0000:0000:0000:0000:0000:0001');
  assert.equal((await A('999.1.1.1')).kind, 'text');
});

test('certificate from PEM', async () => {
  const n = await A(readFileSync('src/sample-cert.pem', 'utf8'));
  assert.equal(n.kind, 'pem');
  const c = n.children[0];
  assert.equal(c.kind, 'cert');
  assert.match(field(c, 'Subject'), /CN=example\.test/);
  assert.match(field(c, 'Issuer'), /self-signed/);
  assert.equal(field(c, 'Valid for'), 'example.test, *.example.test, 127.0.0.1');
  assert.equal(field(c, 'Public key'), 'EC P-256');
  assert.match(field(c, 'SHA-256 fingerprint'), /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
  const k = await A('-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIA==\n-----END PRIVATE KEY-----');
  assert.ok(k.warnings.some((w) => /Never share/.test(w))); assert.equal(k.children.length, 0);
});

test('secrets, auth, curl, http, cookies', async () => {
  const gh = await A('ghp_' + 'a1B2'.repeat(9));
  assert.equal(gh.kind, 'secret'); assert.ok(!gh.summary.includes('a1B2a1B2a1B2a1B2'));
  const basic = await A('Authorization: Basic ' + Buffer.from('ada:s3cret').toString('base64'));
  assert.equal(field(basic, 'Username'), 'ada'); assert.equal(field(basic, 'Password'), 's3cret');
  const bearer = await A('Bearer ' + jwt({ exp: 1900000000 }));
  assert.deepEqual(kinds(bearer), ['auth', 'jwt']);
  const curl = await A(`curl -X POST 'https://api.example.test/v1/items?limit=10' \\\n  -H "Authorization: Bearer ${jwt({ exp: 1 })}" -H 'Content-Type: application/json' \\\n  -d '{"name":"x","when":"2026-01-01T00:00:00Z"}' -k`);
  assert.equal(curl.kind, 'curl'); assert.equal(field(curl, 'Method'), 'POST');
  assert.deepEqual(curl.children.map((c) => c.kind), ['url', 'auth', 'json']);
  assert.ok(curl.warnings.length);
  const http = await A('HTTP/1.1 302 Found\nLocation: https://example.test/next?x=1\nSet-Cookie: sid=abc123def456; Path=/; HttpOnly\nDate: Tue, 22 Dec 2026 09:30:00 GMT\n');
  assert.equal(http.kind, 'http');
  assert.deepEqual(http.children.map((c) => c.kind), ['url', 'cookie', 'date']);
  assert.ok(http.children[1].warnings.some((w) => /Secure/.test(w)));
  assert.equal((await A('a=1&b=hello%20world&c=3')).kind, 'query');
});

test('escapes and entities', async () => {
  assert.deepEqual(kinds(await A('%7B%22a%22%3A%20%5B1%2C2%5D%7D')), ['percent', 'json']);
  assert.deepEqual(kinds(await A('"{\\"a\\":1,\\"b\\":[true]}"')), ['jsonstring', 'json']);
  assert.equal((await A('caf\\u00e9 \\u2603')).children[0].text, 'café ☃');
  assert.equal((await A('Tom &amp; Jerry &lt;3 &#x1F600;')).children[0].text, 'Tom & Jerry <3 😀');
});

test('data uri, images, binary', async () => {
  const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==', 'base64');
  const d = await A('data:image/png;base64,' + png.toString('base64'));
  assert.deepEqual(kinds(d), ['datauri', 'image']); assert.match(d.children[0].summary, /1 × 1 px/);
  const svg = await A('data:image/svg+xml,%3Csvg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 8 8%22%3E%3Ccircle r=%224%22/%3E%3C/svg%3E');
  assert.deepEqual(kinds(svg), ['datauri', 'svg']);
  const rnd = await A(Buffer.from(Array.from({ length: 48 }, (_, i) => (i * 131 + 17) % 256)).toString('base64'));
  assert.deepEqual(kinds(rnd), ['base64', 'binary']); assert.ok(rnd.children[0].hex.startsWith('000000'));
  assert.equal((await analyze(new Uint8Array(png), { now: NOW })).kind, 'image');
});

test('text: embedded values and invisible characters', async () => {
  const log = `2026-12-22T09:30:00.120Z WARN auth failed for 10.0.0.12 token=${jwt({ exp: 1 })} req=f47ac10b-58cc-4372-a567-0e02b2c3d479 see https://status.example.test/i/42.`;
  const n = await A(log);
  assert.equal(n.kind, 'text');
  assert.deepEqual(n.children.map((c) => c.kind), ['date', 'ip', 'jwt', 'uuid', 'url']);
  assert.equal(n.children[4].input, 'https://status.example.test/i/42');
  const z = await A('pay\u200bpal.com');
  assert.ok(z.warnings.some((w) => /ZERO WIDTH SPACE/.test(w)));
  const mix = await A('раypal'); // Cyrillic р, а
  assert.ok(mix.warnings.some((w) => /look-alike/.test(w)));
});

test('alternates and forcing an interpretation', async () => {
  const n = await A('1766390400');
  assert.ok(n.alts.some((a) => a.kind === 'number'));
  assert.equal((await A('1766390400', { as: 'number' })).kind, 'number');
  assert.equal(await A('   '), null);
  const big = await A(JSON.stringify(Array.from({ length: 400 }, (_, i) => ({ id: `0193e7a0-5b7c-7cc3-98c4-dc0c0c07${String(i).padStart(4, '0')}` }))));
  assert.equal(big.kind, 'json'); assert.ok(big.children.length <= 14);
});
