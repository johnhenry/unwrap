# Releasing

Nothing here runs by itself. `npm run release` makes the files in `dist/` and uploads nothing.

1. Put the same new version in `package.json`, `extension/manifest.json` and `mac/Info.plist`. Raise `CFBundleVersion` too.
2. Run `npm test`, then `npm run release`.

## npm

`"private": true` in `package.json` blocks publishing on purpose.

1. Decide whether the GitHub repository becomes public. The links in `package.json` and the privacy policy need it, and so does npm's provenance record.
2. Remove `"private": true`.
3. `npm whoami` must print your name. If not, run `npm login`.
4. `npm publish --access public`

## Chrome Web Store

1. Fill in the two blanks in `CHROMEWEBSTORE.md`: the contact email and the privacy policy's public address.
2. In the [developer dashboard](https://chrome.google.com/webstore/devconsole), add an item and upload `dist/unwrap-extension-<version>.zip`. A new account needs a one-time registration.
3. Copy the text from `CHROMEWEBSTORE.md` and the pictures from `store/`.

## Mac app

Other people's Macs block an app that Apple has not checked. That needs a "Developer ID Application" certificate from a paid Apple Developer account.

1. Create the certificate in Xcode: Settings, Accounts, Manage Certificates.
2. Save a profile once: `xcrun notarytool store-credentials unwrap`
3. Build:

```bash
UNWRAP_SIGN="Developer ID Application: …" UNWRAP_NOTARY=unwrap npm run release
```

Without these, `dist/Unwrap-mac-<version>.zip` is fine for your own Mac.
