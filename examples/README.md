# Unwrap examples

Runnable, self-verifying examples. Each one asserts the behaviour it demonstrates and exits 0 on success. Every value in them is made up.

| Example | Demonstrates |
| --- | --- |
| [`01-open-every-layer.mjs`](./01-open-every-layer.mjs) | `analyze()` opens JSON inside gzip inside base64 inside a URL, says where each layer was found, and returns `null` for empty text. |
| [`02-change-a-buried-value.mjs`](./02-change-a-buried-value.mjs) | `setValue()` rebuilds every layer around a change. An edited token loses its signature unless it is signed again, and a path that matches nothing throws. |
| [`03-mask-secrets-before-sharing.mjs`](./03-mask-secrets-before-sharing.mjs) | `redact()` masks a password inside base64 as well as in plain sight, under one name, and leaves the rest alone. A password in ordinary prose is **not** found. |
| [`04-scan-a-log-in-ci.mjs`](./04-scan-a-log-in-ci.mjs) | `scan()` finds a leaked secret and an expired token by line number, and its report never holds the secret. |
| [`05-teach-it-a-format.mjs`](./05-teach-it-a-format.mjs) | A pattern in `setFormats()` names your own IDs, opens the values inside them, and makes `redact()` mask the secret ones. |

## Running

```sh
npm run examples      # all of them
npm run example:01    # one
```

They need Node 26 or later and nothing else.
