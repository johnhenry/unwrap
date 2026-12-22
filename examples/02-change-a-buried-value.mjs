// Change one claim of a token inside a URL, with and without the key.
import assert from 'node:assert/strict';
import { analyze, setValue, signer, verifyJwt } from '@johnhenry/unwrap';

const key = 'not-a-real-secret', sign = signer(key);
const part = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
const body = `${part({ alg: 'HS256', typ: 'JWT' })}.${part({ sub: 'ada', role: 'viewer' })}`;
const tree = await analyze(`https://app.example/login?token=${body}.${await sign(body, 'HS256')}`);
const tokenIn = (url) => new URL(url).searchParams.get('token');

const unsigned = await setValue(tree, '$.role', 'admin');
console.log(unsigned.notes[0]);
assert.ok(tokenIn(unsigned.value).endsWith('.'));

const signed = await setValue(tree, '$.role', 'admin', { sign });
console.log(signed.notes[0]);
assert.equal((await verifyJwt(tokenIn(signed.value), key)).ok, true);
assert.equal((await verifyJwt(tokenIn(signed.value), 'another key')).ok, false);

await assert.rejects(setValue(tree, '$.nothing.here', 'x'));
