// Fail a build when a log holds a secret, without printing the secret.
import assert from 'node:assert/strict';
import { places, scan } from '@johnhenry/unwrap';

const part = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
const expired = `${part({ alg: 'HS256', typ: 'JWT' })}.${part({ sub: 'ada', exp: 1700000000 })}.${'x'.repeat(43)}`;
const log = `2026-01-01T09:00:00Z start
2026-01-01T09:00:02Z connect password=hunter2-Zebra
2026-01-01T09:00:03Z 401 for ${expired}
2026-01-01T09:00:04Z connect password=hunter2-Zebra`;

const report = await scan(log);
for (const x of report.attention) console.log(`${x.level}: ${x.what}, ${places(x.at, report.unit)}`);

const secret = report.attention.find((x) => x.level === 'secret');
assert.deepEqual([secret.what, secret.at], ['password', [2, 4]]);
assert.ok(report.attention.some((x) => x.level === 'problem' && /Expired/.test(x.detail) && x.at[0] === 3));
assert.ok(!JSON.stringify(report).includes('hunter2'));
