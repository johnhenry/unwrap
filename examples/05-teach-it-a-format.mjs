// Name your own IDs and keys. This applies to the whole program.
import assert from 'node:assert/strict';
import { analyze, redact, setFormats } from '@johnhenry/unwrap';

setFormats([
  { name: 'Order ID', pattern: '^ord_(?<region>[a-z]{2})_(?<time>\\d{10})$', link: 'https://admin.example.test/orders/{0}' },
  { name: 'Shop key', pattern: 'shopkey_[a-z0-9]{12}', secret: true },
]);

const order = await analyze('ord_eu_1700000000');
console.log(order.label, order.fields.map((f) => `${f.k}=${f.v}`).join(' '));
assert.equal(order.kind, 'custom');
assert.equal(order.children[0].kind, 'timestamp');

const { value } = await redact('sent shopkey_a1b2c3d4e5f6 to the queue');
console.log(value);
assert.ok(!value.includes('a1b2c3d4e5f6'));

assert.throws(() => setFormats([{ name: 'Broken', pattern: '(' }]), /Broken/);
