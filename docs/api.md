# API reference

Everything below is exported from `@johnhenry/unwrap`. The text views are in [`@johnhenry/unwrap/render`](#text-views). Both ship with TypeScript types.

| To do this | Use |
| --- | --- |
| Name a value and open it | [`analyze`](#analyze) |
| Change something inside | [`setValue`](#setvalue), [`editable` and `rewrap`](#editable-and-rewrap) |
| See what differs | [`compareTrees`](#comparetrees), [`diffJson`](#diffjson) |
| Check a signature, certificate or hash | [`verifyJwt`](#verifyjwt), [`verifyChain`](#verifychain), [`verifyHash`](#verifyhash) |
| Mask secrets, or list them | [`redact`, `isSensitive`](redact-and-scan.md#redact), [`scan`](redact-and-scan.md#scan) |
| Add your own formats | [`setFormats`, `setSchemas`, `addDetector`, `addByteDetector`](formats.md) |
| Read a `.proto` schema without loading it | [`parseProto`](formats.md#protobuf-schemas) |
| Describe a scan result, or split a HAR file into requests | [`places`, `scanTitle`, `harRequests`](redact-and-scan.md#scan) |

## Open a value

### analyze

`analyze(input, options?)` → `Promise<Layer | null>`

`input` is a string or a `Uint8Array`. The result is `null` for empty text. It does not throw on odd input: anything unknown is `text` or `binary`.

| Option | Default | Meaning |
| --- | --- | --- |
| `now` | the current time | What "expired" and "2 hours ago" are measured from, in milliseconds |
| `maxNodes` | `120` | How many values inside to open |
| `as` | best guess | Read the outside as this `kind`, if it fits. `list` splits several values, `whole` never splits. Ignored for bytes |

```js
import { analyze } from '@johnhenry/unwrap';

const best = await analyze('1700000000');
console.log(best.kind, best.alts.map((a) => a.kind)[0]); // → timestamp number

const forced = await analyze('1700000000', { as: 'number' });
console.log(forced.label); // → Integer
```

If the value cannot be read as the `kind` you ask for, you get the best guess instead, so check `kind`.

### Layer

| Property | Type | Meaning |
| --- | --- | --- |
| `kind` | string | Which format, such as `jwt`. [All kinds](#kinds) |
| `label` | string | Its name for people |
| `summary` | string | One line about this value |
| `confidence` | number | 0 to 1. Compare it only between readings of the same value |
| `fields` | `{ k, v, tone? }[]` | Named facts. `tone` is `good`, `warn` or `bad` |
| `warnings` | string[] | Sentences such as `Expired 3 days ago.` |
| `children` | Layer[] | What was found inside |
| `via` | string? | Where in its parent, such as `decoded`, `?state` or `$.token` |
| `parent` | Layer? | The layer around it |
| `alts` | `{ kind, label }[]?` | Other readings, for `as` |
| `input` | string? | The text of this layer. Absent on binary layers |
| `bytes` | Uint8Array? | The content of a binary layer |
| `json`, `jsonText` | unknown, string? | The decoded data, and the same as text with long numbers intact |
| `text`, `hex`, `image` | | Decoded text, a hex dump, or `{ mime, bytes }` |
| `truncated` | boolean? | More was inside than `maxNodes` or the depth limit of 7 allows |

`parent` makes the tree circular, so `JSON.stringify` fails on it. Use [`toPlain`](#text-views).

Labels, summaries and warnings are written for people and may change in any release. Rely on `kind`, `via`, `json` and `input`.

### Kinds

- **Tokens and secrets:** `jwt` `jwe` `paseto` `saml` `auth` `secret` `otpauth` `cookie`
- **Encodings:** `base64` `hex` `percent` `entities` `escaped` `jsonstring` `datauri`
- **Compression and files:** `gzip` `zlib` `deflate` `zip` `image` `svg` `binary`
- **Data:** `json` `jsonl` `xml` `html` `query` `protobuf` `msgpack` `cbor`
- **Certificates and keys:** `pem` `cert` `pubkey` `sshkey` `der`
- **Web and logs:** `url` `http` `curl` `ip` `traceparent` `xray` `stacktrace`
- **IDs, times and small values:** `uuid` `ulid` `snowflake` `timestamp` `date` `cron` `number` `color`
- **The rest:** `list` (several values), `custom` (your own formats), `text`

## Change a value

### setValue

`setValue(tree, path, value, options?)` → `Promise<{ value, notes, layer }>`

Paths look like `$.user.name`, `$.items[0]` or `$["odd key"]`, or `?name` for a URL parameter. The path is looked up in every layer. It throws when nothing matches, or when several layers do. Then pass `in` with the `kind` of the layer you mean.

The new value is text. It stays text where the old one was text. Where the old one was a number, `true`, `null`, a list or an object, it is read as JSON if it can be, so `'42'` becomes the number 42.

`value` in the result is the whole outer value, rebuilt. Everything you did not change stays as it was, including spacing and long numbers.

Changing a JWT removes its signature and says so in `notes`. To sign it again, pass `sign`:

```js
import { analyze, setValue, signer, verifyJwt } from '@johnhenry/unwrap';

const token = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZGEiLCJyb2xlIjoidmlld2VyIiwiZXhwIjoxNzAwMDAwMDAwfQ.9KBgFldnUiJXgREbaNN_1bWuAazoOmBHazEIaPHMyJQ';
const tree = await analyze(token);

const unsigned = await setValue(tree, '$.role', 'admin');
console.log(unsigned.value.endsWith('.'), unsigned.notes.length); // → true 1

const signed = await setValue(tree, '$.role', 'admin', { sign: signer('not-a-real-secret') });
console.log((await verifyJwt(signed.value, 'not-a-real-secret')).ok); // → true
```

`signer(key)` takes a PKCS#8 private key, a private JWK or the shared secret. To keep the key elsewhere, pass your own `async (signingInput, alg) => base64url`.

### editable and rewrap

For an editor: `editable(layer)` gives the text to edit, and `rewrap(layer, text, { sign }?)` puts it back and rebuilds every layer around it.

```js
import { analyze, editable, rewrap } from '@johnhenry/unwrap';

const tree = await analyze('eyJ1c2VyIjoiYWRhIn0=');
const json = tree.children[0];
console.log(editable(json).format); // → json

const { value } = await rewrap(json, '{"user":"grace"}');
console.log(value); // → eyJ1c2VyIjoiZ3JhY2UifQ==
```

`editable` returns `{ format, text, signed }`, or `null` when the layer, or one around it, is read-only. `signed: true` means a change removes a signature. `rewrap` returns `{ value, notes }`, and throws for a read-only layer or invalid JSON.

## Compare

### compareTrees

`compareTrees(a, b)` → `{ label, via, status, changes, children, count }`

Compares two trees layer by layer. `status` is `same`, `changed`, `added` or `removed`. `changes` lists `{ name, a, b }`, and a side is `undefined` when it is missing there. `count` is the total, and 0 means no difference.

```js
import { analyze, compareTrees } from '@johnhenry/unwrap';

const difference = compareTrees(await analyze('{"role":"viewer"}'), await analyze('{"role":"admin"}'));
console.log(difference.count, difference.changes[0]); // → 1 { name: '$.role', a: '"viewer"', b: '"admin"' }
```

### diffJson

`diffJson(a, b)` → `{ path, a, b }[]` compares two JSON values. The sides are JSON text.

## Check

A failed check returns `ok: false` and a `detail` sentence. These functions throw when the key or the input cannot be used at all, so treat an error as a failed check too.

### verifyJwt

`verifyJwt(token, key)` → `Promise<{ ok, detail }>`

`key` is text: a PEM public key or certificate, a JWK, a JWKS or the shared secret. It throws when a token names a shared-secret algorithm but the key is public, which stops the usual key confusion attack. It also throws for text that is not a token, saying so.

**It checks the signature only.** The dates are in the `jwt` layer's `fields` and `warnings`; issuer and audience are yours to check. To let someone into your service, use a library made for that.

### verifyChain

`verifyChain(pem, { host, now }?)` → `Promise<{ ok, steps }>`

`pem` is a bundle with the leaf first. It checks signatures, dates, and the host name if you give one. `host` is a name, an IPv4 or IPv6 address (with or without brackets), or the start of a URL. A port and path are ignored; write an IPv6 address in brackets to give it a port. Each step is `{ ok, detail }`, where `ok: null` is a remark. **It does not check whether anyone trusts the root.**

### verifyHash

`verifyHash(data, expected)` → `Promise<{ ok, alg, actual, detail }>`

Takes text or bytes, and a SHA-1, SHA-256, SHA-384 or SHA-512 hash as hex, base64, `sha256:…` or `sha256-…`.

```js
import { verifyHash } from '@johnhenry/unwrap';

const result = await verifyHash('hello', 'sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824');
console.log(result.ok, result.alg); // → true SHA-256
```

## Text views

```js
import { analyze } from '@johnhenry/unwrap';
import { renderTree, toPlain } from '@johnhenry/unwrap/render';

const tree = await analyze('#336699');
console.log(renderTree(tree).split('\n')[0]); // → Colour  #336699 · white text reads best on it
console.log(JSON.stringify(toPlain(tree)).startsWith('{"kind":"color"')); // → true
```

| Export | Use |
| --- | --- |
| `toPlain(tree)` | A copy without parent links or functions, for JSON |
| `renderTree(tree, { color, width, full }?)` | What `unwrap` prints |
| `renderDiff(difference, { color, full }?)` | What `unwrap diff` prints |
| `renderRedaction(result, { color }?)` | What `unwrap redact` reports |
| `renderScan(result, { color, full }?)` | What `unwrap scan` prints |
| `safe(text)` | Shows control and invisible characters as escapes |
| `painter(on)` | `(style, text) => text` with terminal colours |

### toPlain

`toPlain` renames some things and leaves others out. Each layer has:

| Property | Present | From the [Layer](#layer) |
| --- | --- | --- |
| `kind`, `label` | always | the same |
| `from` | inside another layer | `via` |
| `summary` | when there is one | the same |
| `fields` | always, may be empty | `{ name, value, status? }` for `{ k, v, tone? }`, where `status` is `good`, `warning` or `bad` |
| `warnings` | when there are any | the same |
| `json`, `text` | when there is one | the same |
| `input` | when it differs from `text` | the same |
| `base64` | binary layers | `bytes`, as base64 |
| `alternatives` | when there are other readings | the `kind` of each of `alts` |
| `children` | when something was found inside | the same, converted |

`confidence`, `jsonText`, `hex`, `image` and `truncated` are not included. Because `jsonText` is left out, a number in `json` that is too long for JavaScript loses its last digits.

Decoded data can hold terminal control codes. The `render` functions escape them. Use `safe` when you print a layer's text yourself.
