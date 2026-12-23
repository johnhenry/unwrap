import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { redact, scan, parseProto, setSchemas, verifyChain, verifyJwt } from './src/index.mjs';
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
test('names and secrets in tables, on separate lines and in commands', async () => {
  const doc = Buffer.from(`bob:${PW}`).toString('base64');
  for (const s of [
    `mysql -h db -u root -p${PW} shop`, `mysqldump --single-transaction -p'${PW}' shop > x.sql`, `sshpass -p ${PW} ssh bob@h`, `docker login -u bob -p ${PW} r.example.test`, `redis-cli -h h -a ${PW} ping`,
    `password\t${PW}`, `password | ${PW}`, `| **Password** | \`${PW}\` |`, `user | password\n-----+------\nbob | ${PW}\nann | x`, `+------+\n| user | password |\n+------+----+\n| bob | ${PW} |\n+---+`,
    `id\tuser\tAPI Key\n1\tbob\t\n2\tann\t${PW}`, `user,password\nbob,"${PW}"\n`, `user;password;note\nbob;"${PW};";x`, `password,${PW}`, `db | password | ${PW}`,
    `Password\n${PW}\nUsername\nbob`, `API key:\r\n\r\n${PW}\r\n`, `Password\nToken\n${PW}`, `passwd ${PW}`, `the password is ${PW}, thanks`, `enable secret 5 ${PW}`,
    `{"auth":{"value":"${PW}"}}`, `{"password":{"v":"${PW}"}}`, `{"password":{"S":"${PW}"}}`, `{"auths":{"r.example.test":{"auth":"${doc}"}}}`, `_auth=${doc}`,
    `x${GH}`, `my_${GH}_old`, `function f(password: string = "${PW}") {}`, `password: str = '${PW}'`, `${JSON.stringify(`a\tb\npassword\t${PW}`)}`,
  ]) { const r = await redact(s); assert.ok(![PW, GH, doc].some((x) => r.value.includes(x)), `leaked: ${r.value}`); assert.equal((await redact(r.value)).value, r.value); }
});
test('ordinary code, tables and commands stay as they were', async () => {
  for (const s of [
    'password: string', 'function f(password: string, token?: string | null): void {}', 'type A = { password: string; token: Option<String> };', 'password = req.body.password', 'token: process.env.API_TOKEN,',
    'git push -u origin:main', 'git push -u origin main', 'docker run -u node:node x', 'mysql -u root -p shop', 'mysql -P3306 -h db',
    'cat password | base64', 'password | username | email', 'Password\nUsername\nEmail', 'Forgot password\nSign in', 'reset the password today', 'token sha256', 'type T = token | secret', 'username, password, and email\nIf so, then, go',
    '| Name | Description |\n|---|---|\n| password | The password for your account |', '| Task | Note |\n|---|---|\n| auth header | Gateway auth token |\n| cache header | Cache time |', '**Token management** - x', '| Token | Use |\n|---|---|\n| hoverColor | links |', '| Wrong secret key | Verify the secret |', '{"auth":{"type":"basic"}}', '{"auth":"required"}',
  ]) assert.equal((await redact(s)).value, s);
});
test('a wide table is not read over and over', async () => {
  const t = process.cpuUsage(), big = Array.from({ length: 4000 }, (_, i) => `bob${i}\tpw-${i}-Zebra\tnote ${i}`).join('\n');
  const r = await redact(`user\tpassword\tnote\n${big}`); assert.ok(!r.value.includes('-Zebra')); assert.match(r.value, /bob7\tREDACTED-PASSWORD-8\tnote 7/);
  for (const s of ['password | '.repeat(2e4), 'password\n'.repeat(2e4), 'password '.repeat(2e4), 'mysql '.repeat(2e4) + '-p', '"password",'.repeat(2e4)]) await redact(s);
  const used = process.cpuUsage(t), ms = (used.user + used.system) / 1000; assert.ok(ms < 20000, `${ms} ms of processor time`);
});

test('a certificate is checked for an IPv6 host however it is written', async () => {
  const d = mkdtempSync(join(tmpdir(), 'unwrap-ip6-'));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'key.pem', '-out', 'cert.pem', '-days', '2', '-subj', '/CN=example.test', '-addext', 'subjectAltName=DNS:example.test,IP:127.0.0.1,IP:::1,IP:2001:db8::1'], { cwd: d, stdio: 'pipe' });
  const pem = readFileSync(join(d, 'cert.pem'), 'utf8'), covered = async (host) => (await verifyChain(pem, { host })).steps[0];
  for (const host of ['::1', '[::1]', '[::1]:443', 'https://[::1]:8443/path', '0:0:0:0:0:0:0:1', '2001:db8::1', '2001:0DB8:0:0:0:0:0:1', 'example.test:443', 'https://example.test/a', '127.0.0.1:80']) assert.equal((await covered(host)).ok, true, host);
  for (const host of ['::2', '[2001:db8::2]:443', 'other.test', '127.0.0.2']) assert.equal((await covered(host)).ok, false, host);
  assert.match((await covered('[::2]:443')).detail, /^::2 is not covered/);
});
test('verifying text that is not a token says so', async () => {
  const b = (x) => Buffer.from(x).toString('base64url');
  for (const s of ['', 'hello', 'a.b.c', `${b('not json')}.e30.x`, `${b('null')}.e30.x`, `${b('{"typ":"JWT"}')}.e30.x`]) await assert.rejects(verifyJwt(s, 'k'), { name: 'Error', message: /not a JSON Web Token/ }, s);
});
test('a detector that returns a promise does not match, and does not break anything', async () => {
  // Detectors cannot be removed, so these run in their own process.
  const code = `import { addDetector, analyze, scan } from './src/index.mjs';
addDetector(async () => null);
addDetector(async () => { throw new Error('late'); });
addDetector(async () => ({ kind: 'late', label: 'Late', confidence: 1 }));
console.log((await analyze('zzz qqq')).kind, (await analyze('eyJ1c2VyIjoiYWRhIn0=')).kind);
await scan('zzz qqq\\n');`;
  assert.equal(execFileSync(process.execPath, ['--input-type=module', '-e', code], { cwd: import.meta.dirname, encoding: 'utf8', stdio: 'pipe' }), 'text base64\n');
});
