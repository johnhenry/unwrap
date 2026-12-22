# Releasing

`npm run release` makes the files in `dist/` and uploads nothing. Only the npm package publishes itself.

1. Put the same new version in `package.json`, `extension/manifest.json` and `mac/Info.plist`. Raise `CFBundleVersion` too.
2. Add the version to `CHANGELOG.md`, with its date.
3. Run `npm test`, then `npm run release`.

## npm

Merging a new version to `main` publishes it, through `.github/workflows/publish.yml`. That needs trusted publishing, which npm only allows for a package that exists. So the first version is published by hand:

1. `npm whoami` must print your name. If not, run `npm login`.
2. `npm publish --access public`
3. `npm trust github @johnhenry/unwrap --repo johnhenry/unwrap --file publish.yml --allow-publish -y`

Until step 3, the publish workflow fails or does nothing. Don't rename `publish.yml`: npm knows it by that name.

## Chrome Web Store

1. Fill in the contact email in `CHROMEWEBSTORE.md`.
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
