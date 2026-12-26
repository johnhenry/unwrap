# Getting started

Unwrap takes an opaque string, says what it is, and opens every layer packed inside it.

## Install

```bash
npm install @johnhenry/unwrap
```

It needs Node 26 or later, or a current browser. It has no dependencies and makes no network requests.

The npm package called plain `unwrap` is an unrelated tool by someone else.

## Open a value

```js
import { analyze } from '@johnhenry/unwrap';

const link = 'https://app.example/cb?state=eyJ1c2VyIjoiYWRhIiwicmV0dXJuIjoiL2hvbWUifQ%3D%3D&page=2';
const tree = await analyze(link);

console.log(tree.label, '|', tree.summary); // → URL | app.example · 2 parameters

const base64 = tree.children[0];
console.log(base64.via, base64.kind); // → ?state base64

const json = base64.children[0];
console.log(json.json.user); // → ada
```

`analyze` returns a tree of [layers](api.md#layer). Each has a `kind` for your code, a `label` and `summary` for people, and the layers found inside it in `children`. Empty text gives `null`.

To find a layer wherever it is, walk the tree:

```js
import { analyze } from '@johnhenry/unwrap';

const find = (layer, kind) => (layer.kind === kind ? layer : layer.children.map((c) => find(c, kind)).find(Boolean));

const tree = await analyze('state=eyJ1c2VyIjoiYWRhIn0=&page=2');
console.log(find(tree, 'json').json.user); // → ada
```

## Change a buried value

`setValue` changes one value by its path and rebuilds every layer around it.

```js
import { analyze, setValue } from '@johnhenry/unwrap';

const tree = await analyze('https://app.example/cb?state=eyJ1c2VyIjoiYWRhIn0%3D');
const { value } = await setValue(tree, '$.user', 'grace');
console.log(value); // → https://app.example/cb?state=eyJ1c2VyIjoiZ3JhY2UifQ%3D%3D
```

A change inside a JWT removes its signature, unless you [sign it again](api.md#setvalue).

## Make text safe to share

```js
import { redact } from '@johnhenry/unwrap';

const { value, found } = await redact('user=ada password=hunter2-Zebra');
console.log(value); // → user=ada password=REDACTED-PASSWORD-1
console.log(found[0].what, found[0].count); // → password 1
```

**It cannot recognise every secret.** Read [Hide and find secrets](redact-and-scan.md) before you rely on it.

## In a browser

The library uses only Web APIs, so it works in a page as it is, with or without a bundler.

```html
<script type="module">
  import { analyze } from 'https://esm.sh/@johnhenry/unwrap@0.2.1';
  const tree = await analyze('1700000000');
  document.body.textContent = tree.summary;
</script>
```

`verifyJwt`, `verifyChain`, `verifyHash` and `signer` need Web Crypto, which browsers offer only on `https` pages and `localhost`.

## Next

- [API reference](api.md)
- [Hide and find secrets](redact-and-scan.md)
- [Add your own formats](formats.md)
- [Command line and MCP](command-line.md)
- [Limits](limits.md)
