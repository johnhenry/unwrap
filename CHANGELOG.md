# Changelog

## 0.2.1 (2026-12-26)

- `verifyChain` and `unwrap verify --host` can check an IPv6 address, bare or in brackets, however it is spelled.
- `verifyJwt` on text that is not a token now throws an `Error` that says so, not an internal `TypeError`.
- A detector added with `addDetector` that returns a promise counts as no match. Before, it could break `analyze`.
- The `scan` tool of the MCP server takes `personal`, like the library and the command.
- Documentation: the missing exports in the API reference, the shape of `--json` and `toPlain` output, environment variables, the MCP tools' arguments, and more about your own formats.
- Upgrading: nothing to change.

## 0.2.0 (2026-12-22)

The first version on npm. A new package, never published under another name.

- Types for TypeScript, for the library and for `@johnhenry/unwrap/render`.
- Documentation in `docs/`, and runnable `examples/`. The tests run both.
- `redact` masks secrets inside every layer, and `scan` lists what a log or HAR file holds. Many missed secrets and false alarms fixed ([#11](https://github.com/johnhenry/unwrap/pull/11)).
- Protobuf with your own schema, PASETO, and one-time code links ([#9](https://github.com/johnhenry/unwrap/pull/9)).
- A DevTools panel in the browser extension ([#9](https://github.com/johnhenry/unwrap/pull/9)).
- **Needs Node 26 or later.** Version 0.1.0 asked for Node 20.

## 0.1.0

On GitHub only. The page, command line, MCP server, browser extension and Mac app.
