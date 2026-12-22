import test from 'node:test';
import assert from 'node:assert/strict';
import { gzipSync, deflateSync, deflateRawSync } from 'node:zlib';
import { createHmac, generateKeyPairSync, createHash, sign as nodeSign, randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as U from './src/index.mjs';
import { minifyJson, prettyJson, jsonSpan } from './src/core.mjs';

const NOW = Date.UTC(2026, 11, 22, 12), A = (s, o = {}) => U.analyze(s, { now: NOW, ...o });
const u = (x) => Buffer.from(x).toString('base64url');
const hs = (payload, secret = 'top-secret', header = { alg: 'HS256', typ: 'JWT' }) => { const m = `${u(JSON.stringify(header))}.${u(typeof payload === 'string' ? payload : JSON.stringify(payload))}`; return `${m}.${createHmac('sha256', secret).update(m).digest('base64url')}`; };
const walk = (n, f) => { f(n); n.children.forEach((c) => walk(c, f)); };
const find = (n, p) => { let hit; walk(n, (x) => { if (!hit && p(x)) hit = x; }); return hit; };
const shape = (n) => [n.kind, n.via, n.children.map(shape)];
const token = hs({ iss: 'https://auth.example.test', sub: 'u1', exp: 1900000000 });
const inner = { return_to: 'https://app.example.test/orders?id=1', token, created_at: 1766390400 };
const deep = `https://app.example.test/cb?x=1&state=${gzipSync(JSON.stringify(inner)).toString('base64url')}&utm_source=n#frag-ment-1`;
const SAMPLES = {
  deep, token, header: `Authorization: Bearer ${token}`,
  zlib: deflateSync(JSON.stringify(inner)).toString('base64'),
  wrapped64: Buffer.from(JSON.stringify(inner)).toString('base64').match(/.{1,64}/g).join('\n'),
  jsonPretty: JSON.stringify({ a: { b: [1, { url: 'https://x.example.test/' }] }, 'odd key': token }, null, 2),
  jsonl: `{"u":"https://a.example.test/"}\n\n{"u":"https://b.example.test/"}\n`,
  jsonString: JSON.stringify(JSON.stringify(inner)),
  curl: `curl -X POST 'https://api.example.test/v1?limit=10&next=https%3A%2F%2Fa.example.test%2F' \\\n  -H "Authorization: Bearer ${token}" \\\n  -b 'sid=abcdef123456; theme=dark-mode-x' -d '{"when":"2026-01-01T00:00:00Z"}' -k`,
  http: `POST /x HTTP/1.1\r\nHost: example.test\r\nAuthorization: Bearer ${token}\r\nContent-Length: 34\r\n\r\n{"url":"https://a.example.test/b"}`,
  cookie: 'sid=abcdef123456; Path=/; Expires=Tue, 22 Dec 2026 09:30:00 GMT; Secure',
  query: 'a=1&next=https%3A%2F%2Fa.example.test%2F&b=hello+big+world',
  percent: '%7B%22a%22%3A%20%22https%3A%2F%2Fx.example.test%22%7D',
  escaped: 'caf\\u00e9 \\"quoted\\" \\n next', entities: 'Tom &amp; Jerry &lt;3 &quot;hi&quot;',
  hex: '7b:22:61:22:3a:22:32:30:32:36:2d:30:31:2d:30:31:22:7d', hexUpper: '0x48656C6C6F2C20776F726C6421',
  datauri: 'data:text/plain;base64,' + Buffer.from('hello https://a.example.test/x').toString('base64'),
  log: `2026-12-22T09:30:00Z WARN ip=10.0.0.12 token=${token} see https://s.example.test/i.`,
};

test('re-wrapping an unedited layer keeps the value, for every layer of every sample', async () => {
  let layers = 0;
  for (const [name, s] of Object.entries(SAMPLES)) {
    const tree = await A(s), nodes = [];
    walk(tree, (n) => nodes.push(n));
    for (const n of nodes) {
      const e = U.editable(n);
      if (n.input === undefined) { assert.equal(e, null); continue; } // compressed bytes: edit what is inside instead
      assert.ok(e, `${name}: ${n.kind} at ${n.via} should be editable`);
      const { value, notes } = await U.rewrap(n, e.text);
      assert.deepEqual(shape(await A(value)), shape(tree), `${name}: ${n.kind} at ${n.via}\n${value}`);
      assert.deepEqual(notes, [], name);
      layers++;
    }
  }
  assert.ok(layers > 60, `${layers} layers`);
});

test('editing a deep value rebuilds the outer string and signs with a key', async () => {
  const tree = await A(deep), leaf = find(tree, (n) => n.via === '$.return_to');
  const plain = await U.rewrap(leaf, 'https://evil.example.test/"quoted"');
  const again = await A(plain.value), json = find(again, (n) => n.kind === 'json');
  assert.equal(json.json.return_to, 'https://evil.example.test/"quoted"');
  assert.equal(json.json.token, token); assert.deepEqual(plain.notes, []);
  assert.match(plain.value, /^https:\/\/app\.example\.test\/cb\?x=1&state=.+&utm_source=n#frag-ment-1$/);

  const jwt = find(tree, (n) => n.kind === 'jwt'), text = U.editable(jwt).text.replace('"u1"', '"admin"');
  const bare = await U.rewrap(jwt, text);
  assert.match(bare.notes[0], /unsigned/);
  assert.ok(find(await A(bare.value), (n) => n.kind === 'jwt').input.endsWith('.'));
  const signed = await U.rewrap(jwt, text, { sign: U.signer('top-secret') });
  const t2 = find(await A(signed.value), (n) => n.kind === 'jwt').input;
  assert.equal((await U.verifyJwt(t2, 'top-secret')).ok, true);
  assert.equal(t2, hs({ iss: 'https://auth.example.test', sub: 'admin', exp: 1900000000 }));
});

test('edits leave long numbers, duplicate keys and formatting alone', async () => {
  const s = '{ "id": 12345678901234567890,  "u": "https://a.example.test/", "created_at": 1766390400 }';
  const tree = await A(s);
  assert.equal((await U.rewrap(find(tree, (n) => n.via === '$.u'), 'x')).value, s.replace('https://a.example.test/', 'x'));
  assert.equal((await U.rewrap(find(tree, (n) => n.via === '$.created_at'), '1')).value, s.replace('1766390400', '1'));
  await assert.rejects(U.rewrap(find(tree, (n) => n.via === '$.created_at'), 'soon'), /number/);
  await assert.rejects(U.rewrap(tree, '{oops'), /Not valid JSON/);
  assert.match(tree.jsonText, /12345678901234567890/);
  const t = '{"a":[1,{"b":"x,]}"},[]],"a":{"c":{}, "d":null}}';
  assert.deepEqual(JSON.parse(prettyJson(t)), JSON.parse(t)); assert.equal(minifyJson(prettyJson(t)), minifyJson(t));
  assert.equal(t.slice(...jsonSpan(t, ['a', 'd'])), 'null');
});

test('http edits fix Content-Length; curl edits stay safely quoted', async () => {
  const h = await A(SAMPLES.http), out = (await U.rewrap(find(h, (n) => n.via === 'body'), '{"url":"é"}')).value;
  assert.match(out, /Content-Length: 12\r\n/);
  const c = await A(SAMPLES.curl), out2 = (await U.rewrap(find(c, (n) => n.via === 'body'), `{"a":"it's $(whoami)"}`)).value;
  assert.ok(out2.includes(`-d '{"a":"it'\\''s $(whoami)"}'`));
  const got = execFileSync('/bin/sh', ['-c', out2.replace(/^curl/, 'printf "%s\\n"')], { encoding: 'utf8' });
  assert.ok(got.includes("it's $(whoami)"));
});

test('read-only layers are refused', async () => {
  const pem = await A(readFileSync('src/sample-cert.pem', 'utf8'));
  assert.equal(U.editable(pem.children[0]), null);
  await assert.rejects(U.rewrap(pem.children[0], 'x'), /cannot/);
});

test('jwt signatures: every algorithm family, wrong keys, key confusion', async () => {
  assert.equal((await U.verifyJwt(token, 'top-secret')).ok, true);
  assert.equal((await U.verifyJwt(token, 'top-secret\n')).ok, true);
  assert.equal((await U.verifyJwt(token, 'nope')).ok, false);
  const pems = (type, o) => { const k = generateKeyPairSync(type, o); return { priv: k.privateKey.export({ type: 'pkcs8', format: 'pem' }), pub: k.publicKey.export({ type: 'spki', format: 'pem' }), jwk: k.publicKey.export({ format: 'jwk' }) }; };
  const rsa = pems('rsa', { modulusLength: 2048 });
  for (const [alg, k] of [['RS256', rsa], ['PS384', rsa], ['ES256', pems('ec', { namedCurve: 'P-256' })], ['ES512', pems('ec', { namedCurve: 'P-521' })], ['EdDSA', pems('ed25519')]]) {
    const m = `${u(JSON.stringify({ alg, kid: 'k1' }))}.${u('{"sub":"x"}')}`, t = `${m}.${await U.signer(k.priv)(m, alg)}`;
    assert.equal((await U.verifyJwt(t, k.pub)).ok, true, alg);
    assert.equal((await U.verifyJwt(t, JSON.stringify({ keys: [{ ...k.jwk, kid: 'k0' }, { ...k.jwk, kid: 'k1' }] }))).ok, true, alg + ' jwks');
    assert.equal((await U.verifyJwt(t.replace(u('{"sub":"x"}'), u('{"sub":"y"}')), k.pub)).ok, false, alg + ' tampered');
    if (alg === 'RS256') { // cross-check against Node's own signer
      assert.equal((await U.verifyJwt(`${m}.${nodeSign('sha256', m, k.priv).toString('base64url')}`, k.pub)).ok, true);
      await assert.rejects(U.verifyJwt(token, k.pub), /shared secret/);
    }
  }
  await assert.rejects(U.verifyJwt(hs({}, 'x', { alg: 'none' }), 'x'), /none/);
});

test('certificate chains', async () => {
  const d = mkdtempSync(join(tmpdir(), 'unwrap-')), f = (n) => join(d, n), ssl = (...a) => execFileSync('openssl', a, { cwd: d, stdio: 'pipe' });
  try {
    ssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '3650', '-subj', '/CN=Demo Root', '-addext', 'basicConstraints=critical,CA:TRUE');
    ssl('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', 'l.key', '-out', 'l.csr', '-subj', '/CN=www.example.test');
    writeFileSync(f('ext'), 'subjectAltName=DNS:*.example.test');
    ssl('x509', '-req', '-in', 'l.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'l.pem', '-days', '90', '-extfile', 'ext', '-sha256');
    const leaf = readFileSync(f('l.pem'), 'utf8'), ca = readFileSync(f('ca.pem'), 'utf8'), other = readFileSync('src/sample-cert.pem', 'utf8');
    const now = Date.now() + 5000;
    const good = await U.verifyChain(leaf + ca, { host: 'https://api.example.test/x', now });
    assert.equal(good.ok, true, JSON.stringify(good)); assert.ok(good.steps.some((s) => /signed by Demo Root/.test(s.detail)));
    assert.equal((await U.verifyChain(leaf + ca, { host: 'a.b.example.test', now })).ok, false);
    assert.equal((await U.verifyChain(leaf + other, { now })).ok, false);
    assert.equal((await U.verifyChain(leaf + ca, { now: now + 200 * 864e5 })).ok, false);
    assert.equal((await U.verifyChain(other, { now })).ok, true); // ECDSA self-signature
  } finally { rmSync(d, { recursive: true }); }
});

test('hashes', async () => {
  const hx = createHash('sha256').update('hello').digest('hex'), b = createHash('sha384').update('hello').digest('base64');
  for (const e of [hx, `sha256:${hx}`, `${hx}  file.txt`, `sha384-${b}`]) assert.equal((await U.verifyHash('hello', e)).ok, true, e);
  assert.equal((await U.verifyHash('hello!', hx)).ok, false);
  await assert.rejects(U.verifyHash('x', 'd41d8cd98f00b204e9800998ecf8427e'), /MD5/);
});

test('compare: only what differs', async () => {
  const cmp = async (a, b) => U.compareTrees(await A(a), await A(b));
  assert.equal((await cmp(deep, deep)).count, 0);
  const other = `https://app.example.test/cb?x=1&state=${gzipSync(JSON.stringify({ ...inner, token: hs({ iss: 'https://auth.example.test', sub: 'u2', exp: 1900000000 }) })).toString('base64url')}&utm_source=n#frag-ment-1`;
  const names = []; const go = (n) => { names.push(...n.changes.map((c) => c.name)); n.children.forEach(go); }; go(await cmp(deep, other));
  assert.ok(names.includes('$.payload.sub'));
  const c = await cmp(SAMPLES.log, SAMPLES.log.replace('10.0.0.12', '10.0.0.13'));
  assert.ok(c.children.some((x) => x.status === 'changed' && /IP/.test(x.via)));
  assert.equal((await cmp('#fff', '1766390400')).changes[0].name, 'Type');
  assert.ok((await cmp('{"a":1}', '{"a":1,"__proto__":{"x":1}}')).count > 0);
});

test('msgpack, cbor, protobuf', async () => {
  const via = async (hex) => U.analyze(new Uint8Array(Buffer.from(hex, 'hex')), { now: NOW });
  const mp = await via('82a7636f6d70616374c3a6736368656d6100');
  assert.equal(mp.kind, 'msgpack'); assert.deepEqual(mp.json, { compact: true, schema: 0 });
  const cb = await via('a26161016162820203'); // {"a":1,"b":[2,3]}
  assert.equal(cb.kind, 'cbor'); assert.deepEqual(cb.json, { a: 1, b: [2, 3] });
  const cx = await via('bf6346756ef563416d7421ff'); assert.deepEqual(cx.json, { Fun: true, Amt: -2 });
  const pb = await via('089601120774657374696e671a03089601'); // 1:150, 2:"testing", 3:{1:150}
  assert.equal(pb.kind, 'protobuf'); assert.deepEqual(pb.json, { 1: 150, 2: 'testing', 3: { 1: 150 } });
});

test('random bytes are rarely mistaken for a format', async () => {
  let wrong = 0;
  for (let i = 0; i < 3000; i++) { const n = await U.analyze(new Uint8Array(randomBytes(i % 2 ? 16 : 32)), { now: NOW }); if (n.kind !== 'binary') wrong++; }
  assert.ok(wrong <= 30, `${wrong} of 3000`);
});

test('saml, xml, ssh, zip, stack traces, trace headers', async () => {
  const xml = '<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_1" IssueInstant="2026-12-22T11:00:00Z" Destination="https://idp.example.test/sso"><saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">https://sp.example.test</saml:Issuer></samlp:AuthnRequest>';
  const url = await A(`https://idp.example.test/sso?SAMLRequest=${encodeURIComponent(deflateRawSync(xml).toString('base64'))}`);
  const saml = find(url, (n) => n.kind === 'saml');
  assert.equal(saml.label, 'SAML sign-in request'); assert.equal(saml.fields[0].v, 'https://sp.example.test');
  const back = await U.rewrap(saml, saml.input.replace('_1', '_2'));
  assert.match(find(await A(back.value), (n) => n.kind === 'saml').input, /ID="_2"/);
  assert.equal((await A('<?xml version="1.0"?><a><b/></a>')).kind, 'xml');
  const d = mkdtempSync(join(tmpdir(), 'unwrap-'));
  try {
    execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', 'me@host', '-f', join(d, 'k')]);
    const want = execFileSync('ssh-keygen', ['-lf', join(d, 'k.pub')], { encoding: 'utf8' }).split(' ')[1];
    const k = await A(readFileSync(join(d, 'k.pub'), 'utf8'));
    assert.equal(k.kind, 'sshkey'); assert.equal(k.fields.find((f) => f.k === 'Fingerprint').v, want);
    writeFileSync(join(d, 'a.txt'), 'hi'); execFileSync('zip', ['-q', 'z.zip', 'a.txt', 'k.pub'], { cwd: d });
    const z = await A(new Uint8Array(readFileSync(join(d, 'z.zip'))));
    assert.equal(z.kind, 'zip'); assert.match(z.text, /2  a\.txt/);
  } finally { rmSync(d, { recursive: true }); }
  const js = await A("TypeError: x is not a function\n    at run (/app/node_modules/lib/i.js:3:1)\n    at main (/app/src/index.js:10:5)\n    at node:internal/main:1:1");
  assert.equal(js.kind, 'stacktrace'); assert.match(js.fields.find((f) => /your code/.test(f.k)).v, /src\/index\.js:10/);
  const py = await A('Traceback (most recent call last):\n  File "/app/a.py", line 3, in <module>\n    f()\n  File "/app/b.py", line 9, in f\n    1/0\nZeroDivisionError: division by zero');
  assert.equal(py.label, 'Python stack trace'); assert.match(py.fields[1].v, /b\.py:9/);
  assert.equal((await A('00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01')).summary, 'sampled');
  assert.equal((await A('Root=1-5759e988-bd862e3fe1be46a994272793;Sampled=1')).kind, 'xray');
});

test('custom formats', async () => {
  U.setFormats([{ name: 'Order ID', pattern: '^ord_(?<region>[a-z]{2})_(?<time>\\d{10})$', link: 'https://admin.example.test/{region}/{0}' }]);
  const n = await A('ord_eu_1766390400');
  assert.equal(n.label, 'Order ID'); assert.equal(n.children[0].kind, 'timestamp');
  assert.equal(n.fields.at(-1).v, 'https://admin.example.test/eu/ord_eu_1766390400');
  for (const bad of [{}, [{ name: 'x' }], [{ name: 'x', pattern: '(' }], [{ name: 'x', pattern: 'a', link: 'javascript:1' }]]) assert.throws(() => U.setFormats(bad));
  U.setFormats([]);
  assert.notEqual((await A('ord_eu_1766390400')).label, 'Order ID');
});

test('urls with unescaped spaces', async () => {
  const s = 'https://a.example.test/docs?q=red shoes&page=2 b#top part', n = await A(s);
  assert.equal(n.kind, 'url'); const f = Object.fromEntries(n.fields.map((x) => [x.k, x.v]));
  assert.equal(f['?q'], 'red shoes'); assert.equal(f['?page'], '2 b'); assert.equal(f.Path, '/docs'); assert.match(f.Encoded, /q=red%20shoes&page=2%20b/);
  const q = n.children.find((c) => c.via === '?q'); assert.equal((await U.rewrap(q, 'blue')).value, s.replace('red shoes', 'blue'));
  for (const t of ['https://a.example.test/?q=x is broken', 'https://a.example.test/?q=x&y=2 is broken', 'https://a.example.test/?q=red shoes', 'https://a.example.test/my docs?q=1&p=2']) {
    const m = await A(t); assert.equal(m.kind, 'text', t); assert.ok(m.alts.some((a) => a.kind === 'url')); assert.equal((await A(t, { as: 'url' })).kind, 'url');
  }
  for (const t of ['https://a.example.test/?q=x and https://b.example.test/?y=1&z=2', 'see https://a.example.test/?q=x or a&b=c', 'https://a.example.test/?q=a\nb&c=d']) assert.notEqual((await A(t)).kind, 'url', t);
  assert.equal((await A('https://a.example.test/?q=red shoes&p=1\nhttps://b.example.test/')).kind, 'list');
  assert.equal((await A('https://a.example.test/?q=x broken\nhttps://b.example.test/ down')).kind, 'text');
});
