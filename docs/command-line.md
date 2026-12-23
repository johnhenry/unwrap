# Command line and MCP

```bash
npm install -g @johnhenry/unwrap
```

The npm package called plain `unwrap` is an unrelated tool by someone else, so don't run `npx unwrap` unless this one is installed.

A value can be an argument, a file (`--file`) or standard input. Prefer the last two for secrets, so they stay out of your shell history.

## Commands

```bash
pbpaste | unwrap                                             # decode the clipboard (Mac)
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

`redact` prints the masked text on standard output and its report on standard error, so you can pipe the text on. [What it can and cannot find](redact-and-scan.md).

## Options

| Option | Meaning |
| --- | --- |
| `-f`, `--file PATH` | Read the value from a file |
| `-j`, `--json` | Print JSON |
| `-p`, `--pick KIND` | Print only the content of the first layer of this [kind](api.md#kinds) |
| `--as KIND` | Read the value as this kind instead of the best guess |
| `--split`, `--whole` | Read the input as several values, or never split it |
| `--full` | Do not shorten long values |
| `--formats PATH` | [Your own formats](formats.md#patterns). Default: `~/.config/unwrap/formats.json` |
| `--proto PATH` | A `.proto` schema. Repeat it for more files. Default: every one in `~/.config/unwrap/protos` |
| `--message NAME` | Read protobuf as this message |
| `--personal` | `redact`, `scan`: also mask email, IPv4 and card numbers |
| `--strict` | `redact`: also mask long values that could not be identified |
| `--in KIND` | `set`: which layer to change, when a path is in several |
| `--key-file PATH` | `verify`, `set`: a key, certificate, JWK, JWKS or shared secret |
| `--host NAME` | `verify`: check that a certificate covers this host |
| `--hash HASH` | `verify`: the expected SHA-1, SHA-256, SHA-384 or SHA-512 |
| `--no-color` | Plain output. `NO_COLOR` does the same |
| `-h`, `--help`, `-v`, `--version` | |

A key can also come from the `UNWRAP_KEY` environment variable. An edited token comes back unsigned unless you give its key.

| Environment variable | Meaning |
| --- | --- |
| `UNWRAP_KEY` | The key for `verify` and `set`, when there is no `--key-file` |
| `XDG_CONFIG_HOME` | `formats.json` and `protos` are read from `$XDG_CONFIG_HOME/unwrap` instead of `~/.config/unwrap` |
| `NO_COLOR` | Set to anything but empty: plain output |
| `FORCE_COLOR` | Set to anything but empty (`0` too): colour even when the output is not a terminal, except the report of `redact`. `--no-color` and `NO_COLOR` win |

## JSON output

With `--json`:

| Command | Prints |
| --- | --- |
| decode | The tree, as [`toPlain`](api.md#toplain) makes it |
| `diff` | The [`compareTrees`](api.md#comparetrees) result: `{ label, via?, status, changes, children, count, summary? }` |
| `verify` of a token | `{ ok, detail }`. The token's warnings are not included |
| `verify` of certificates | `{ ok, steps: [{ ok, detail }] }` |
| `verify --hash` | `{ ok, alg, actual, detail }` |
| `redact` | `{ value, found, unchecked, notes }`. When the result is binary, `base64` takes the place of `value` |
| `scan`, one file | `{ file, ... }` with the [`scan`](redact-and-scan.md#scan) result. `file` is `-` for standard input |
| `scan`, several files | A list of those |

`--json` changes nothing for `set`, `--pick` and `mcp`.

**Exit codes:** 0 fine; 1 values differ, a check failed, a scan found a problem or nothing was found; 2 wrong usage.

## Several values at once

An input that holds several complete values, such as two URLs or a list of UUIDs, is opened as a list. White space that belongs to one value (wrapped base64, spaced hex, cron, JSON) is left alone. When it is unclear, such as two equally long lines of hex, it is read as one value. `--split` and `--whole` decide it yourself.

## MCP server

`unwrap mcp` offers Unwrap to an agent over standard input and output.

```bash
claude mcp add unwrap -- unwrap mcp
```

| Tool | Arguments (`?` is optional) | Does |
| --- | --- | --- |
| `unwrap` | `input`, `as?` | Names a value and opens every layer |
| `compare` | `a`, `b` | Reports what differs between two values |
| `set_value` | `input`, `path`, `value`, `in?` | Changes a buried value and rebuilds the string |
| `redact` | `input`, `personal?`, `strict?` | Masks secrets in a text |
| `scan` | `input`, `personal?` | Lists secrets, tokens and IDs in a log or HAR file |

The server speaks protocol revisions `2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26` and `2024-11-05`.

When it starts, the server loads your [formats](formats.md#patterns) and `.proto` schemas, from the default places or from `--formats`, `--proto` and `--message`. After that, the tools only read what the agent passes in. They take no keys, open no files and use no network. What you decode does reach the agent and its model, so use `redact` first when that matters.
