import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { analyze, setSchemas, redact } from './src/index.mjs';
import { oneTimeCode } from './src/schema.mjs';
const now = Date.UTC(2026, 11, 22, 12), A = (s) => analyze(s, { now }), field = (n, k) => n.fields.find((f) => f.k === k)?.v;
const vi = (n) => { n = BigInt.asUintN(64, BigInt(n)); const o = []; do { o.push(Number(n & 127n) | (n > 127n ? 128 : 0)); n >>= 7n; } while (n); return Buffer.from(o); };
const V = (f, n) => Buffer.concat([vi(f << 3), vi(n)]), L = (f, b) => { b = Buffer.from(b); return Buffer.concat([vi((f << 3) | 2), vi(b.length), b]); };
const PROTO = `syntax = "proto3"; // comment { with brace
package shop.v1; import "google/protobuf/timestamp.proto"; option go_package = "a;b{";
/* message Fake { */
enum Status { option allow_alias = true; UNKNOWN = 0; PAID = 1; }
message Order { reserved 9, 20 to 30; string id = 1; Status status = 2 [deprecated = true]; repeated Item items = 3; map<string, int32> counts = 4; google.protobuf.Timestamp created = 5; repeated int32 sizes = 6; sint64 delta = 7; oneof pay { string card = 10; bytes raw = 11; } int32 minus = 12;
  message Item { string sku = 1; double price = 2; Kind kind = 3; enum Kind { A = 0; B = 5; } } }
service Orders { rpc Get (Order) returns (Order) { option (google.api.http) = { get: "/v1" }; } }`;
const price = Buffer.alloc(8); price.writeDoubleLE(9.5);
const order = Buffer.concat([L(1, 'ord_1'), V(2, 1), L(3, Buffer.concat([L(1, 'A-118'), Buffer.from([0x11]), price, V(3, 5)])), L(4, Buffer.concat([L(1, 'x'), V(2, 3)])), L(5, V(1, now / 1000)), L(6, Buffer.concat([vi(1), vi(300)])), V(7, 3), L(11, [1, 2]), V(12, -2)]);
const want = { id: 'ord_1', status: 'PAID', items: [{ sku: 'A-118', price: 9.5, kind: 'B' }], counts: { x: 3 }, created: '2026-12-22T12:00:00.000Z', sizes: [1, 300], delta: -2, raw: "h'0102'", minus: -2 };

test('protobuf with a schema', async () => {
  try {
    assert.deepEqual(setSchemas(PROTO), ['shop.v1.Order', 'shop.v1.Order.Item']);
    let n = (await A(order.toString('base64'))).children[0]; assert.equal(n.label, 'Protocol Buffers: shop.v1.Order'); assert.deepEqual(n.json, want); assert.deepEqual(n.warnings, []);
    const head = Buffer.from([0, 0, 0, 0, order.length]); n = await A(new Uint8Array(Buffer.concat([head, order]))); assert.match(n.label, /^gRPC message/); assert.deepEqual(n.json, want);
    n = await A(new Uint8Array(Buffer.concat([order, V(15, 7)]))); assert.equal(n.json['#15'], "h'07'"); assert.match(n.warnings[0], /1 field .* is not in/);
    setSchemas(PROTO, { message: 'Item' }); assert.deepEqual((await A(new Uint8Array(L(1, 'A-118')))).json, { sku: 'A-118' });
    setSchemas(PROTO); for (const t of ['hello world, this is text', '{"a":1}', 'GET / HTTP/1.1\nHost: x']) assert.doesNotMatch((await A(Buffer.from(t).toString('base64'))).children[0].kind, /protobuf/);
    assert.throws(() => setSchemas(PROTO, { message: 'Nope' }), /Choose from: shop\.v1\.Order/); assert.throws(() => setSchemas('message A {\n string x = ;\n}'), /Line 2 of the \.proto/); assert.throws(() => setSchemas('message A { '), /ends too early/); assert.throws(() => setSchemas('hello'), /did not expect/);
  } finally { setSchemas([]); }
  assert.equal((await A(order.toString('base64'))).children[0].label, 'Protocol Buffers');
});
test('paseto', async () => {
  const { privateKey } = generateKeyPairSync('ed25519'), body = Buffer.from('{"sub":"u1","exp":"2026-12-22T11:00:00Z"}');
  const t = `v4.public.${Buffer.concat([body, sign(null, body, privateKey)]).toString('base64url')}.${Buffer.from('{"kid":"k1"}').toString('base64url')}`, n = await A(t);
  assert.equal(n.kind, 'paseto'); assert.match(n.summary, /expired 1 hour ago/); assert.equal(field(n, 'Subject'), 'u1'); assert.equal(field(n, 'Footer'), '{"kid":"k1"}');
  assert.equal((await redact(`token ${t} x`)).value, 'token REDACTED-PASETO-TOKEN-1 x');
  assert.match((await A(`v4.local.${Buffer.alloc(90, 7).toString('base64url')}`)).summary, /encrypted/);
  assert.ok((await A(`see ${t} here`)).children.some((c) => c.kind === 'paseto'));
});
test('one-time code links', async () => {
  // Test vectors from RFC 6238, appendix B
  const key = Buffer.from('12345678901234567890'); assert.equal(await oneTimeCode(key, 1, 8), '94287082'); assert.equal(await oneTimeCode(key, Math.floor(1111111109 / 30), 8), '07081804');
  assert.equal(await oneTimeCode(Buffer.from('12345678901234567890123456789012'), 1, 8, 'SHA-256'), '46119246');
  const s = 'otpauth://totp/Shop:bob%40example.test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Shop&digits=8', n = await analyze(s, { now: 59000 });
  assert.equal(n.kind, 'otpauth'); assert.equal(field(n, 'Account'), 'bob@example.test'); assert.match(field(n, 'Code when opened'), /^94287082 \(1 second left/);
  assert.match((await redact(s)).value, /secret=REDACTED-SECRET-1&issuer=Shop/);
  assert.match((await A('otpauth://totp/x?secret=1!')).warnings[0], /not valid base32/);
});
