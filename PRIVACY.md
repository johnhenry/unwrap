# Unwrap privacy policy

Last updated: 22 December 2026

Unwrap does not collect or send any data. There are no accounts, analytics or cookies. Everything you give it is read on your own device.

**Web page**

- When you are online, `unwrap.html` loads its fonts from Google Fonts, which sees your IP address as with any web request. Nothing you paste is sent. The browser extension, Mac app and command line load nothing.

**Browser extension**

- It reads selected text, or a link's address, only when you choose **Unwrap selection** or **Unwrap link**. The text is held in memory until the side panel has shown it.
- The DevTools panel reads the requests of the page you are inspecting, while DevTools is open. They stay in the panel's memory and are gone when you close it or the page moves on.
- Your own formats and protobuf schemas are saved in the browser's local storage if you add any. Remove them by clearing the boxes and saving, or by removing the extension.

**Mac app**

- It reads the clipboard only when you ask it to. Your own formats and schemas are saved on your Mac.

**Command line**

- It reads what you pass to it, and your own formats and schemas from `~/.config/unwrap`.

Questions: open an issue at https://github.com/johnhenry/unwrap/issues.
