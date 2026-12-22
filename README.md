# Unwrap

Paste an opaque string. Unwrap names it, opens every layer packed inside it, and lets you change a buried value and wrap it all back up. It can also mask the secrets inside, or list the secrets, tokens and IDs in a whole log or HAR file.

It reads JWTs, base64, hex, gzip/zlib, URLs, JSON, cookies, curl commands, HTTP messages, certificates, SAML, SSH keys, protobuf (with or without your schema), PASETO, one-time code (`otpauth`) links, MessagePack, CBOR, ZIP files, stack traces, trace headers, UUIDs, timestamps, cron lines and more. No dependencies, and nothing you decode leaves your machine.

## Command line

Needs Node 20 or later.

```bash
npm install -g @johnhenry/unwrap
```

From a copy of this repository, use `npm install -g --install-links .` instead.

The package is `@johnhenry/unwrap`. The npm package called plain `unwrap` is an unrelated tool by someone else, so don't run `npx unwrap` unless this one is installed.

```bash
pbpaste | unwrap                                             # decode the clipboard
unwrap '30 9 * * 1-5'                                        # or an argument
pbpaste | unwrap --pick jwt                                  # print just the first token
pbpaste | unwrap --json                                      # for scripts
unwrap diff "$OLD" "$NEW"                                    # only what differs (or @file)
pbpaste | unwrap set '$.return_to' https://example.test/     # change a value, rebuild the string
pbpaste | unwrap verify --key-file public.pem                # check a token's signature
unwrap verify -f chain.pem --host example.test               # check a certificate chain
unwrap verify -f app.zip --hash sha256:…                     # check a file
pbpaste | unwrap redact                                      # mask the secrets, in every layer
unwrap scan app.log session.har                              # list secrets, expired tokens and IDs
unwrap --proto order.proto --message Order "$PAYLOAD"        # protobuf with its field names
```

### Safe to share

`unwrap redact` prints the text with its secrets masked and lists what it masked on standard error. A secret inside base64, gzip, a URL or JSON is masked there and the layers are rebuilt. The same secret always gets the same name, such as `REDACTED-PASSWORD-1`, so the text still makes sense. Tokens keep their readable claims and lose their signature.

Add `--personal` to mask email, IPv4 and card numbers too, and `--strict` to mask long values that could not be identified.

**It cannot recognise every secret.** It finds secrets in a known format, or beside a name such as `password` or `token`, including in tables, on the next line and in commands such as `mysql -p`. An ordinary word after `passwd`, or on the line below a name without a colon, is left alone. Read the result before you share it.

### Whole files

`unwrap scan` never prints a secret, only its kind and the line or request it is on. A signed token that has not expired counts as a secret. It exits with 1 when something needs attention.

An edited token comes back unsigned unless you give its key with `--key-file` or `UNWRAP_KEY`. Exit codes: 0 fine; 1 values differ, a check failed or nothing was found; 2 wrong usage.

### For agents (MCP)

`unwrap mcp` serves five tools over standard input and output: `unwrap`, `compare`, `set_value`, `redact` and `scan`. They take no keys.

```bash
claude mcp add unwrap -- unwrap mcp
```

### Several values at once

A paste that holds several complete values, such as two URLs or a list of UUIDs, is opened as a list. Whitespace that belongs to one value (wrapped base64, spaced hex, cron, JSON) is left alone. When it is unclear, such as two equal-length lines of hex, the paste is read as one value. Use `--split` or `--whole` to decide yourself, or the "Not right? Read it as" buttons on the page.

## Your own formats

Put a list in `~/.config/unwrap/formats.json`, or paste it under "Your own formats" on the page. Named groups become fields and are decoded in turn. `link` may use `{0}` for the whole match or `{group}`.

```json
[
  {
    "name": "Order ID",
    "pattern": "^ord_(?<region>[a-z]{2})_(?<time>\\d{10})$",
    "link": "https://admin.example.test/orders/{0}"
  }
]
```

### Protobuf schemas

Put `.proto` files in `~/.config/unwrap/protos`, pass one with `--proto`, or paste it under "Your own formats" on the page.

## Web page

`node build.mjs` writes `unwrap.html`: one file that works offline. **Make it safe to share** and **List secrets and IDs** do what `redact` and `scan` do.

## Browser extension

In Chrome, open `chrome://extensions`, turn on Developer mode, choose **Load unpacked** and pick the `extension` folder. Select text on a page, right-click and choose **Unwrap selection**. On a link, choose **Unwrap link**.

In DevTools, open the **Unwrap** tab and reload the page. Pick a request to open its cookies, headers and body, or choose **Check all requests**.

## Mac menu bar app

```bash
./mac/build.sh
```

Needs Xcode's command line tools. Open `mac/Unwrap.app`, then press Control-Option-U to unwrap the clipboard. It reads the clipboard only when you ask. macOS may ask you to allow that.

## As a library

```js
import { analyze, editable, rewrap, compareTrees, verifyJwt, redact, scan } from '@johnhenry/unwrap';
```

## Limits

- Protobuf without its schema is a guess, and is labelled as one.
- A certificate check covers signatures, dates and host name, not whether your system trusts the root.
- Certificates, images and other binary layers can be read but not edited.

## Working on it

`npm test` runs the tests. Some of them call `openssl`, `ssh-keygen` and `zip`. [RELEASING.md](RELEASING.md) covers npm, the Chrome Web Store and the Mac app.
