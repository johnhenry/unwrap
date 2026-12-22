// Mask the secrets in a bug report, including one that is packed in base64.
import assert from 'node:assert/strict';
import { redact } from '@johnhenry/unwrap';

const state = Buffer.from(JSON.stringify({ user: 'ada', password: 'hunter2-Zebra' })).toString('base64');
const report = `Login fails for ada.\nstate=${state}\npassword=hunter2-Zebra`;

const { value, found } = await redact(report);
console.log(value);
assert.ok(!value.includes('hunter2'));
const inside = JSON.parse(Buffer.from(value.match(/state=(\S+)/)[1], 'base64'));
assert.deepEqual(inside, { user: 'ada', password: 'REDACTED-PASSWORD-1' });
assert.equal(found.length, 1);
assert.equal(found[0].count, 2);

// The limit: nothing announces this one, so it stays. Always read the result.
const prose = 'I told Bob that zebra7 opens the door.';
assert.equal((await redact(prose)).value, prose);
