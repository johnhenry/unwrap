# Add your own formats

Start with a pattern. Write a detector only when a pattern cannot describe the value.

**All of this applies to the whole program, not to one call.** On a server that handles several customers, set it once at startup.

## Patterns

`setFormats(list)` replaces your own formats. An empty list removes them.

```js
import { analyze, setFormats } from '@johnhenry/unwrap';

setFormats([{
  name: 'Order ID',
  pattern: '^ord_(?<region>[a-z]{2})_(?<time>\\d{10})$',
  link: 'https://admin.example.test/orders/{0}',
}]);

const order = await analyze('ord_eu_1700000000');
console.log(order.kind, order.label); // → custom Order ID
console.log(order.fields[0]); // → { k: 'region', v: 'eu' }
console.log(order.children[0].kind); // → timestamp
```

| Key | Meaning |
| --- | --- |
| `name` | Required. Shown as the label |
| `pattern` | Required. A regular expression in text. Named groups become fields, and those of 8 characters or more are opened in turn |
| `description` | Shown as the summary |
| `link` | An `http` or `https` address. `{0}` is the whole match, `{group}` a named group |
| `secret` | `true` masks it in `redact` and lists it in `scan` |

It throws on a missing name or pattern, a pattern that is not valid, and any other kind of link. Patterns are compiled with the `u` flag, which rejects needless escapes such as `\\-` outside brackets. They are not tried on values longer than 4000 characters. Patterns run on what people paste, so avoid nested repeats such as `(a+)+`, which can take very long.

The command line reads the same list from `~/.config/unwrap/formats.json`. The page, the extension and the Mac app have a box for it.

## Protobuf schemas

Without a schema, protobuf is a guess: numbers for names, and unsure types. `setSchemas(texts, { message }?)` loads `.proto` text and returns the message names.

```js
import { analyze, setSchemas } from '@johnhenry/unwrap';

const names = setSchemas('syntax = "proto3"; package shop; message Order { string id = 1; int32 total = 2; }');
console.log(names); // → [ 'shop.Order' ]

const order = await analyze('CgNBLTcQ9AM=');
console.log(order.children[0].json); // → { id: 'A-7', total: 500 }
```

The best fitting message is used. Pass `message: 'Order'` to always use that one. `import` lines are ignored, so pass every file you need, as a list. An empty list removes the schemas. Mistakes throw with a line number.

`parseProto(text)` returns the parsed `messages` and `enums` without loading them.

## Detectors

`addDetector(fn)` adds a function that gets trimmed text and a context `{ now }` (the time that "expired" is measured from, in milliseconds), and returns a layer, or `null`. It must not be async: a promise counts as "no match", and so does an error.

A layer needs `kind`, `label` and `confidence`. It may also have `summary`, `fields`, `warnings`, `json`, `text` and `children`.

```js
import { addDetector, analyze } from '@johnhenry/unwrap';

addDetector((text) => {
  const m = /^gs1:(\d{14})$/.exec(text);
  if (!m) return null;
  const sum = [...m[1]].reduce((n, d, i) => n + d * (i % 2 ? 1 : 3), 0);
  return {
    kind: 'gtin', label: 'Product number', confidence: 0.95, summary: m[1],
    fields: [{ k: 'Check digit', v: sum % 10 ? 'wrong' : 'correct', tone: sum % 10 ? 'bad' : 'good' }],
  };
});

const product = await analyze('gs1:09506000134352');
console.log(product.label, product.fields[0].v); // → Product number correct
```

- `confidence` decides between detectors: the highest wins. Plain text has 0.2, JSON 0.93 and a JWT 0.97. A detector that claims too much hides better readings.
- `children: [{ label, input }]` are opened in turn. Add `seal: (newInput) => newParentText` to make them editable. Without it they are read-only.
- A detector cannot be removed, and it runs on every layer of every value, so return early.

`addByteDetector(fn)` is the same for bytes that are not text. It may be async, and gets `(bytes, context, magic)`, where `magic` names a file type already recognised by its first bytes, or is `null`.
