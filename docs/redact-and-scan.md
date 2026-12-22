# Hide and find secrets

`redact` masks the secrets in a text so you can share it. `scan` lists what a log or HAR file holds, without showing a secret.

**Neither recognises every secret.** They find values in a known format, such as a cloud provider's key, and values beside a name such as `password`, `token` or `apiKey`. A password in ordinary prose, or under a harmless name, is left in place. Read the result before you share it.

## redact

`redact(input, options?)` → `Promise<{ value, found, unchecked, notes }>`

`input` is text or bytes, and `value` is the same type.

```js
import { redact } from '@johnhenry/unwrap';

const secret = btoa(JSON.stringify({ user: 'ada', password: 'hunter2-Zebra' }));
const { value, found } = await redact(`state=${secret} password=hunter2-Zebra`);

console.log(value.includes('hunter2')); // → false
console.log(atob(value.split(/[= ]/)[1])); // → {"user":"ada","password":"REDACTED-PASSWORD-1"}
console.log(found[0].name, found[0].count); // → REDACTED-PASSWORD-1 2
```

- **It looks inside layers.** A secret in base64, gzip, a URL or JSON is masked there, and the layers are rebuilt around it.
- **The same secret gets the same name** everywhere in one call, so the text still makes sense.
- **Tokens keep their claims and lose their signature**, so they can be read but not used. Mask the claims too if they are private.

| Option | Meaning |
| --- | --- |
| `personal` | Also mask email addresses, IPv4 addresses and card numbers |
| `strict` | Also mask long random-looking values that could not be identified |

| Result | Meaning |
| --- | --- |
| `value` | The masked input |
| `found` | `{ name, what, count, where, paths, positions }` for each secret, never the secret itself |
| `unchecked` | Random-looking values left in place: `{ why, length, start, count, where, position }`. `start` holds their first characters |
| `notes` | Sentences to show to the person who will share the text |

Check `unchecked` before you share, or use `strict`.

It throws when bytes hold a secret and cannot be rebuilt without it, such as a ZIP file. Do not share those.

### isSensitive

`isSensitive(name)` says whether a name announces a secret.

```js
import { isSensitive } from '@johnhenry/unwrap';

console.log(isSensitive('dbPassword'), isSensitive('author')); // → true false
```

## scan

`scan(text, { now, personal }?)` → `Promise<ScanResult>`

```js
import { scan } from '@johnhenry/unwrap';

const log = `2026-01-01T09:00:00Z start
2026-01-01T09:00:02Z login password=hunter2-Zebra
2026-01-01T09:00:03Z request 3f2504e0-4f89-41d3-9a0c-0305e82c3301`;

const report = await scan(log);
console.log(report.size, report.unit); // → 3 line
console.log(report.attention[0].what, report.attention[0].at); // → password [ 2 ]
console.log(report.ids[0].kind, report.ids[0].distinct); // → UUID 1
```

| Result | Meaning |
| --- | --- |
| `kind`, `size`, `unit` | `text` and its lines, or `har` and its requests |
| `attention` | What to act on: `level: 'secret'` or `'problem'`, with `what`, `detail`, `count` and `at` |
| `tokens` | Tokens and certificates with their `summary`, `who` and `issues` |
| `ids` | UUIDs, trace IDs and IP addresses, with the most frequent of each |
| `times` | `{ first, last }`, or `null` |
| `requests` | HAR files only: `{ n, method, status, where, at }` |
| `unopened`, `unchecked` | How many values were skipped or could not be identified |

`at` holds line numbers, or request numbers in a HAR file. A signed token that has not expired counts as a secret, because it still works for whoever reads the file.

`places([3, 9, 12, 40], 'line')` turns numbers into "lines 3, 9, 12 and 1 more". `scanTitle(report)` gives a heading.

`harRequests(text)` splits a HAR file into its requests, or returns `null`. **Its `text` holds the secrets as they are.**
