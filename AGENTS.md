# Agent playbook

`@johnhenry/unwrap` -- names an opaque string, opens every layer inside it, masks secrets, and rebuilds it after a change. Single package, Node >= 26, `node:test` (`npm test`), ships source (`src/*.mjs`, `src/*.d.mts`); no build step for the library. The same modules are inlined into a web page, a browser extension and a Mac app, so library code may use only Web APIs. `src/mcp.mjs`, `src/icons.mjs` and `bin/` are the only Node code.

`CLAUDE.md` in this directory is a symlink to this file.

## The verification loop (before every push)

1. `npm ci`, then `npm run typecheck`
2. `npm test` -- must show **0 skipped**. It needs `openssl`, `ssh-keygen` and `zip`. It also runs every `js` block in `README.md` and `docs/`, and every example.
3. `npm run examples`
4. `npm run build`, then `git diff --exit-code` -- the built page and extension files are committed.
5. `npm pack --dry-run` -- read the file list.

CI (`.github/workflows/ci.yml`) runs the same commands in this order. It cannot check the extension in Chrome or the Mac app: do that by hand when you change them.

## Repo-specific gotchas

- **Never edit `unwrap.html`, `extension/panel.*` or `extension/requests.*`.** `build.mjs` writes them from `src/`.
- **Top-level names must be unique across `src/`.** The build puts the modules in one script, so two helpers with the same name break the page while the tests still pass.
- **Never write `</script` in a module**, not even in a string or a comment. It ends the script in the page.
- **Formats and schemas are kept for the whole program.** A test that calls `setFormats` or `setSchemas` must reset them.
- **The first text detector of equal confidence wins**, so the order of registration matters. `src/index.mjs` imports `core`, `formats` and `schema` in that order. Keep them in `sideEffects` in `package.json`, or a bundler drops the detectors.
- **A comment starting with `// →` in a documented example is its expected output.** `docs.test.mjs` compares them.
- **No real-looking keys in tests or docs.** GitHub blocks the push. Build them from pieces.
- **`npx unwrap` runs a stranger's package.** Always write `@johnhenry/unwrap`.

## Definition of done

- A bug fix has a test that failed before it.
- New behaviour is in `docs/`, `src/index.d.mts` and `CHANGELOG.md`, and what it does **not** do is in `docs/limits.md`.
- The built files are committed.
- After a release, the tag in `scripts/docs-manifest.mjs` of `johnhenry/opensource.johnhenry.me` is raised, which updates the documentation site.

## Non-goals

- Network requests of any kind, such as fetching keys, schemas or issuer data.
- Breaking encryption, guessing passwords, or keeping a history of what was decoded.
- Promising that masked text is safe. It says what it was unsure about instead.

## Releases

`main` is the release branch. Raise `version` in `package.json`, `extension/manifest.json` and `mac/Info.plist` and add the dated `CHANGELOG.md` entry in a PR. Merging it publishes through `.github/workflows/publish.yml`, which then creates the tag and GitHub Release. The very first version is published by hand, see `RELEASING.md`. Don't rename `publish.yml`: npm trusted publishing is bound to that filename.
