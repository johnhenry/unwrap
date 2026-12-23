# Unwrap

[![npm version](https://img.shields.io/npm/v/%40johnhenry%2Funwrap.svg)](https://www.npmjs.com/package/@johnhenry/unwrap)
[![CI](https://github.com/johnhenry/unwrap/actions/workflows/ci.yml/badge.svg)](https://github.com/johnhenry/unwrap/actions/workflows/ci.yml)
[![license](https://img.shields.io/npm/l/%40johnhenry%2Funwrap.svg)](LICENSE)

Full documentation: [opensource.johnhenry.me/unwrap](https://opensource.johnhenry.me/unwrap/)

Give Unwrap an opaque string. It names it, opens every layer packed inside it, and lets you change a buried value and wrap it all back up. It can also mask the secrets inside, or list the secrets, tokens and IDs in a whole log or HAR file.

It reads JWTs, base64, hex, gzip, URLs, JSON, cookies, curl commands, HTTP messages, certificates, SAML, SSH keys, protobuf (with or without your schema), PASETO, one-time code links, MessagePack, CBOR, ZIP files, stack traces, UUIDs, timestamps, cron lines and [more](docs/api.md#kinds).

Use it as a library, a command, an MCP server for agents, a web page, a browser extension or a Mac menu bar app. No dependencies, and nothing you decode leaves your machine.

## Install

```bash
npm install @johnhenry/unwrap       # the library
npm install -g @johnhenry/unwrap    # the unwrap command
```

Needs Node 26 or later. The library also runs in current browsers.

A new package, never published under another name. The npm package called plain `unwrap` is an unrelated tool by someone else, so don't run `npx unwrap` unless this one is installed.

## As a library

```js
import { analyze, setValue, redact } from '@johnhenry/unwrap';

const tree = await analyze('https://app.example/cb?state=eyJ1c2VyIjoiYWRhIn0%3D');
const json = tree.children[0].children[0];
console.log(tree.kind, json.kind, json.json); // → url json { user: 'ada' }

const changed = await setValue(tree, '$.user', 'grace');
console.log(changed.value); // → https://app.example/cb?state=eyJ1c2VyIjoiZ3JhY2UifQ%3D%3D

const safe = await redact('user=ada password=hunter2-Zebra');
console.log(safe.value); // → user=ada password=REDACTED-PASSWORD-1
```

- [Getting started](docs/getting-started.md)
- [API reference](docs/api.md), with types for TypeScript
- [Hide and find secrets](docs/redact-and-scan.md)
- [Examples](examples/README.md) you can run
- [Limits](docs/limits.md)

## Command line

```bash
pbpaste | unwrap                                             # decode the clipboard (Mac)
unwrap '30 9 * * 1-5'                                        # or an argument
unwrap diff "$OLD" "$NEW"                                    # only what differs
pbpaste | unwrap set '$.return_to' https://example.test/     # change a value, rebuild the string
pbpaste | unwrap redact                                      # mask the secrets, in every layer
unwrap scan app.log session.har                              # list secrets, expired tokens and IDs
claude mcp add unwrap -- unwrap mcp                          # offer it to an agent
```

[Every command and option](docs/command-line.md), and the MCP tools.

## Web page

`npm run build` writes `unwrap.html`: one file that works offline. **Make it safe to share** and **List secrets and IDs** do what `redact` and `scan` do.

## Browser extension

In Chrome, open `chrome://extensions`, turn on Developer mode, choose **Load unpacked** and pick the `extension` folder. Select text on a page, right-click and choose **Unwrap selection**. On a link, choose **Unwrap link**.

In DevTools, open the **Unwrap** tab and reload the page. Pick a request to open its cookies, headers and body, or choose **Check all requests**.

## Mac menu bar app

```bash
./mac/build.sh
```

Needs Xcode's command line tools. Open `mac/Unwrap.app`, then press Control-Option-U to unwrap the clipboard. It reads the clipboard only when you ask. macOS may ask you to allow that.

## Adding a new format

For your own program, a pattern in [`setFormats`](docs/formats.md#patterns) is usually enough. It costs one line and needs no change here. Write a detector when the value has to be calculated or unpacked.

To add a format to Unwrap itself, follow one-time code links (`otpauth`) in `src/schema.mjs`:

1. **`src/formats.mjs` or `src/schema.mjs`**: a `det(…)` function that returns a layer or `null`. Decide the `confidence` with care: this is the part that isn't boilerplate. A format that claims too much hides better readings, so return early, and stay below the kinds it could be mistaken for.
2. **`src/index.d.mts` and `docs/api.md`**: the new `kind`. A test fails if you forget.
3. **A test** with a real value, and one with a value that only looks like it.
4. **`npm run build`**, and commit the page and extension files it writes.

## Security model

Unwrap reads hostile text: pasted strings, tokens and logs. It is not a security boundary for letting people in, and masking is a help, not a promise.

**What Unwrap guarantees:**

- **What you decode is not sent anywhere.** No module in `src/` makes a request. The web page loads its fonts from Google when it is online; the extension, the Mac app, the command and the library load nothing.
- **Pasted text is never run.** Decoded data is data: the page shows it as text, and the command line escapes terminal control codes (`safe` in `src/render.mjs`).
- **Packed data cannot fill the memory.** `inflate` stops at 16 MB, and `analyze` stops at 120 values and 7 layers.
- **A public key is never used as a shared secret.** `verifyJwt` refuses a token that asks for that.
- **An edited token never keeps its old signature.** `setValue` and `rewrap` remove it, or sign again with the key you give.
- **A scan report leaves out the secrets it recognised.** `scan` runs every line of it through `redact` first.

**What is still yours:**

- **Reading masked text before you share it.** `redact` finds known formats and values beside a telling name. It cannot recognise every secret.
- **Deciding whom to trust.** `verifyJwt` checks the signature, not dates, issuer or audience. `verifyChain` does not check whether anyone trusts the root.
- **Your own patterns and detectors.** They run on whatever people paste, and a careless pattern can take very long.
- **What an agent sees.** Through MCP, what you decode reaches the agent and its model.

[Privacy policy](PRIVACY.md)

## Family

Part of the [`@johnhenry`](https://opensource.johnhenry.me/) family. It depends on none of the others, and none depends on it.

- **[Orrery](https://opensource.johnhenry.me/orrery/)** -- runs `analyze`, `rewrap`, `redact` and `scan` from the published package in your browser, so you can try them without installing anything.

## Working on it

`npm test` runs the tests, which also run every example in these documents. [AGENTS.md](AGENTS.md) has the rest, and [RELEASING.md](RELEASING.md) covers npm, the Chrome Web Store and the Mac app.

### Requirements

- **Node 26 or later, and npm.** `npm ci` installs the one development dependency, TypeScript, for `npm run typecheck`.
- **`openssl`**, required by `npm test`. `certificate chains` in `extend.test.mjs` and `a certificate is checked for an IPv6 host however it is written` in `fixes.test.mjs` make their certificates with it.
- **`ssh-keygen` and `zip`**, required by `npm test`. `saml, xml, ssh, zip, stack traces, trace headers` in `extend.test.mjs` makes a key and an archive with them.
- **`/bin/sh`**, required by `npm test`. `extend.test.mjs` runs a rebuilt curl command through it.
- **macOS with Xcode's command line tools**, only for `mac/build.sh` and `npm run release`. They call `swiftc`, `lipo`, `iconutil`, `codesign`, `plutil` and `ditto`.

A missing tool fails its test with `spawnSync <tool> ENOENT`. No test is skipped: CI runs them all on `ubuntu-latest`, where the three tools are already installed.

On NixOS the nixpkgs attributes are `openssl openssh zip`.

## License

[MIT](LICENSE)
