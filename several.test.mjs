import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { analyze, rewrap, editable, compareTrees } from './src/index.mjs';
const J = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY', U1 = '550e8400-e29b-41d4-a716-446655440000', U2 = '0193e8b0-7c1a-7def-8abc-0123456789ab';
const b = (s) => Buffer.from(s).toString('base64'), h = (s) => Buffer.from(s).toString('hex');
const A = (s, as) => analyze(s, { as });
const kids = (n) => n.children.map((c) => c.kind);

test('several complete values are split', async () => {
  const cases = {
    'https://a.example.test/?x=1 https://b.example.test/?y=2': ['url', 'url'], 'https://a.example.test/?x=1\nhttps://b.example.test/?y=2\n': ['url', 'url'],
    'https://a.example.test/?x=1,https://b.example.test/?y=2': ['url', 'url'], 'https://a.example.test/, https://b.example.test/': ['url', 'url'],
    [`${J} ${J}`]: ['jwt', 'jwt'], [`${U1}\n${U2}`]: ['uuid', 'uuid'], [`${U1},${U2}`]: ['uuid', 'uuid'], [`${J} https://a.example.test/ ${U1}`]: ['jwt', 'url', 'uuid'],
    [`${b('{"a":"hello world"}')} ${b('{"b":"second value"}')}`]: ['base64', 'base64'], [`${b('{"a":"hello world"}')}\n${b('{"b":"second value"}')}`]: ['base64', 'base64'],
    [`${h('Hello, world!')} ${h('{"a":"hello"}')}`]: ['hex', 'hex'], '{"a":1} {"b":2}': ['json', 'json'], '{\n "a": "} {"\n}\n{\n "b": 2\n}': ['json', 'json'],
    '#fff #14683f': ['color', 'color'], '10.0.0.1 10.0.0.2': ['ip', 'ip'], '1766390400\n1766394000': ['timestamp', 'timestamp'], '30 9 * * 1-5\n0 5 * * 1': ['cron', 'cron'],
    "curl https://a.example.test/\ncurl -X POST https://b.example.test/": ['curl', 'curl'],
  };
  for (const [s, want] of Object.entries(cases)) { const n = await A(s); assert.equal(n.kind, 'list', s); assert.deepEqual(kids(n), want, s); assert.deepEqual(n.alts.map((a) => a.kind), ['whole']); }
});
test('one value is never split', async () => {
  const long = b(JSON.stringify({ note: 'x'.repeat(200) })), rnd = randomBytes(96), wrap = (s, n) => s.match(new RegExp(`.{1,${n}}`, 'g'));
  const one = { cron: '30 9 * * 1-5', auth: `Bearer ${J}`, json: '{ "a": 1, "b": [1, 2] }', jsonl: '{"a":1}\n{"a":2}', curl: "curl https://a.example.test/ \\\n -d 'x y'", text: 'see https://a.example.test/ and https://b.example.test/', date: '2026-12-22 10:00:00' };
  for (const [k, s] of Object.entries(one)) assert.equal((await A(s)).kind, k, s);
  for (const n of [60, 64, 76]) for (const sep of ['\n', ' ', '\r\n']) {
    assert.equal((await A(wrap(long, n).join(sep))).kind, 'base64', `text ${n}`);
    assert.notEqual((await A(wrap(rnd.toString('base64'), n).join(sep))).kind, 'list'); assert.equal((await A(wrap(rnd.toString('hex'), n).join(sep))).kind, 'hex');
  }
  const crlf = await A(wrap(h("hello there, this is some text"), 16).join("\r\n")); assert.equal((await A((await rewrap(crlf.children[0], "changed text entirely")).value)).children[0].text, "changed text entirely");
  for (const n of [2, 4, 8, 16]) assert.equal((await A(wrap(rnd.toString('hex'), n).join(' '))).kind, 'hex', `hex ${n}`);
  for (const s of ['hello world', 'https://a.example.test/?q=red shoes&page=2', 'https://a.example.test/?urls=https://b.example.test,https://c.example.test', 'internationalization characteristically']) assert.notEqual((await A(s)).kind, 'list', s);
});
test('the reading can be overridden both ways', async () => {
  assert.equal((await A(`${U1}\n${U2}`, 'whole')).kind, 'hex');
  const two = `${randomBytes(32).toString('hex')}\n${randomBytes(32).toString('hex')}`, n = await A(two);
  assert.equal(n.kind, 'hex'); assert.equal(n.alts[0].kind, 'list'); assert.deepEqual(kids(await A(two, 'list')), ['hex', 'hex']);
  assert.equal((await A(`${U1}\n${U2}`, 'whole')).alts[0].kind, 'list');
  assert.equal((await A('red shoes', 'list')).children.length, 2); assert.notEqual((await A('one', 'list')).kind, 'list');
  assert.ok(!(await A('hello world')).alts.some((a) => a.kind === 'list'));
});
test('editing one of several leaves the others and the separators alone', async () => {
  const s = `${U1},\n  https://a.example.test/?x=1 ${J}`, n = await A(s);
  for (const c of n.children) assert.equal((await rewrap(c, editable(c).text)).value, s);
  assert.equal((await rewrap(n.children[1].children[0] || n.children[1], 'https://z.example.test/')).value.startsWith(`${U1},\n  https://z`), true);
  const d = compareTrees(await A(`${U1} ${U2}`), await A(`${U1} ${U1}`)); assert.deepEqual(d.children.map((c) => c.status), ['same', 'changed']);
});
test('long lists are capped and quick', async () => {
  const s = Array.from({ length: 300 }, (_, i) => `https://a.example.test/${i}`).join('\n'), t = Date.now(), n = await A(s);
  assert.equal(n.children.length, 50); assert.match(n.fields[0].v, /300, first 50/); assert.ok(Date.now() - t < 1500);
});
