# Chrome Web Store Listing: Unwrap

> Last Updated: 2026-12-22

## Store Listing

**Extension Name**: Unwrap

**Short Description**

Decode tokens, cookies and packed strings from any page or request, and hide the secrets inside. Runs entirely in your browser.

**Detailed Description**

Unwrap names an opaque string and opens every layer packed inside it.

Select text on a page, right-click and choose Unwrap selection. The side panel shows what the text is and what it holds: sign-in tokens, base64, compressed data, web addresses, JSON, cookies, certificates, SAML, protobuf, trace headers, IDs, timestamps and more. Change a buried value and Unwrap wraps it all back up.

In DevTools, the Unwrap panel lists the page's requests. Pick one to open its cookies, headers and body. Check all of them at once to list expired tokens and exposed secrets.

Before you paste something into a ticket or a chat, choose Make it safe to share. Unwrap hides passwords, keys and token signatures, also inside packed layers, and lists what it hid. It recognises secrets with a known format or with a name such as "password" beside them. It cannot recognise every secret, so read the result before you share it.

Nothing you open leaves your browser. There is no account and no tracking.

**Category**: Developer Tools

**Single Purpose**: Decodes packed or encoded text that you select or inspect, and shows what is inside it.

**Primary Language**: English

## Graphics & Assets

| Asset | Dimensions | Status | Filename |
|-------|-----------|--------|----------|
| Store Icon | 128×128 PNG | Ready | extension/icons/icon-128.png |
| Screenshot 1 | 1280×800 | Ready | store/1-decode.png |
| Screenshot 2 | 1280×800 | Ready | store/2-devtools.png |
| Screenshot 3 | 1280×800 | Ready | store/3-safe-to-share.png |

## Permissions Justification

| Permission | Type | Justification |
|------------|------|---------------|
| contextMenus | permissions | Adds "Unwrap selection" and "Unwrap link" to the right-click menu, the main way to start. |
| sidePanel | permissions | Shows the decoded result beside the page. |
| storage | permissions | Hands the selected text to the side panel. It is held in memory for the session only and removed once shown. |
| activeTab | permissions | Lets the extension read the selection in the current tab, only after the user picks its menu item. |
| scripting | permissions | Reads the selected text from the page with its line breaks, which Chrome's menu removes. Certificates and logs cannot be decoded without them. It changes nothing on the page. |

There are no host permissions. The DevTools panel needs none.

## Privacy & Data Use

**Does the extension collect user data?** No. Selected text and inspected requests are decoded on the device. Nothing is sent anywhere.

- [x] Data is NOT sold to third parties
- [x] Data is NOT used for purposes unrelated to the extension's core functionality
- [x] Data is NOT used for creditworthiness or lending purposes

**Remote code**: none.

**Privacy Policy URL**: TO FILL IN. The text is `PRIVACY.md`; it needs a public address.

## Distribution

**Visibility**: Unlisted first, then Public
**Regions**: All regions

## Developer Info

**Publisher Name**: John Henry
**Contact Email**: TO FILL IN. It is shown publicly.
**Support URL**: https://github.com/johnhenry/unwrap/issues (needs the repository to be public)

## Version History

| Version | Date | Changes | Status |
|---------|------|---------|--------|
| 0.2.0 | 2026-12-22 | First version for the store | Draft |
