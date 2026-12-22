// JSON inside gzip inside base64 inside a URL: every layer is named and opened.
import assert from 'node:assert/strict';
import { gzipSync } from 'node:zlib';
import { analyze } from '@johnhenry/unwrap';

const packed = gzipSync(JSON.stringify({ user: 'ada', plan: 'pro' })).toString('base64');
const tree = await analyze(`https://app.example/import?data=${encodeURIComponent(packed)}`);

const path = [];
for (let layer = tree; layer; layer = layer.children[0]) path.push(layer.via ? `${layer.kind} (${layer.via})` : layer.kind);
console.log(path.join(' > '));
assert.deepEqual(path, ['url', 'base64 (?data)', 'gzip (decoded)', 'json (inflated)']);

const json = tree.children[0].children[0].children[0];
assert.deepEqual(json.json, { user: 'ada', plan: 'pro' });
assert.equal(await analyze('   '), null);
