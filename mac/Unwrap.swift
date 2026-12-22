// Unwrap for the menu bar. Control-Option-U opens a window with whatever is on the clipboard, decoded.
// The clipboard is read only when you ask, and the page inside is blocked from loading anything from the network.
import AppKit
import Carbon.HIToolbox
import WebKit

@MainActor
final class App: NSObject, NSApplicationDelegate, WKNavigationDelegate, WKUIDelegate, NSMenuDelegate {
    private var status: NSStatusItem?
    private var window: NSWindow!
    private var web: WKWebView!
    private var ready = false
    private var pending: String?
    private var hotKey: EventHotKeyRef?
    private var hotKeyStatus: OSStatus = noErr
    private let testing = CommandLine.arguments.contains("--self-test")
    // The self-test uses a clipboard of its own, so it never reads or changes yours.
    private lazy var clipboard = testing ? NSPasteboard(name: NSPasteboard.Name("me.johnhenry.unwrap.self-test")) : .general

    func applicationDidFinishLaunching(_ note: Notification) {
        makeMenus()
        makeWindow()
        registerHotKey()
        if testing { return }
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        item.button?.image = NSImage(systemSymbolName: "shippingbox", accessibilityDescription: "Unwrap")
        let menu = NSMenu()
        let open = menu.addItem(withTitle: "Unwrap Clipboard", action: #selector(unwrapClipboard), keyEquivalent: "u")
        open.keyEquivalentModifierMask = [.control, .option]
        menu.addItem(withTitle: "Open Unwrap", action: #selector(showWindow), keyEquivalent: "")
        if hotKeyStatus != noErr {
            menu.addItem(.separator())
            menu.addItem(withTitle: "Another app is using Control-Option-U", action: nil, keyEquivalent: "")
        }
        menu.addItem(.separator())
        menu.addItem(withTitle: "Quit Unwrap", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        item.menu = menu
        status = item
    }

    // A menu bar app shows no main menu, but without one Command-C, Command-V and Command-W do nothing.
    private func makeMenus() {
        let main = NSMenu()
        func add(_ title: String, _ items: [(String, Selector, String)]) {
            let menu = NSMenu(title: title), holder = NSMenuItem()
            for (name, action, key) in items { menu.addItem(withTitle: name, action: action, keyEquivalent: key) }
            holder.submenu = menu
            main.addItem(holder)
        }
        add("Unwrap", [("Quit Unwrap", #selector(NSApplication.terminate(_:)), "q")])
        add("Edit", [("Undo", Selector(("undo:")), "z"), ("Redo", Selector(("redo:")), "Z"), ("Cut", #selector(NSText.cut(_:)), "x"),
                     ("Copy", #selector(NSText.copy(_:)), "c"), ("Paste", #selector(NSText.paste(_:)), "v"), ("Select All", #selector(NSText.selectAll(_:)), "a")])
        add("Window", [("Close", #selector(NSWindow.performClose(_:)), "w"), ("Minimize", #selector(NSWindow.performMiniaturize(_:)), "m")])
        NSApp.mainMenu = main
    }

    private func makeWindow() {
        web = WKWebView(frame: NSRect(x: 0, y: 0, width: 560, height: 720))
        web.navigationDelegate = self
        web.uiDelegate = self
        window = NSWindow(contentRect: web.frame, styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
        window.title = "Unwrap"
        window.contentView = web
        window.contentMinSize = NSSize(width: 360, height: 400)
        window.isReleasedWhenClosed = false
        window.collectionBehavior = [.moveToActiveSpace]
        window.center()
        if !testing { window.setFrameAutosaveName("Unwrap") }
        // Belt and braces: the page makes no requests, and this makes sure of it.
        let rule = #"[{"trigger":{"url-filter":"^https?://"},"action":{"type":"block"}},{"trigger":{"url-filter":"^wss?://"},"action":{"type":"block"}}]"#
        WKContentRuleListStore.default().compileContentRuleList(forIdentifier: "offline", encodedContentRuleList: rule) { [self] list, error in
            guard let list, let page = Bundle.main.url(forResource: "unwrap", withExtension: "html") else {
                fail("Unwrap could not start: \(error?.localizedDescription ?? "its page is missing").")
                return
            }
            web.configuration.userContentController.add(list)
            web.loadFileURL(page, allowingReadAccessTo: page.deletingLastPathComponent())
        }
    }

    private func fail(_ message: String) {
        if testing { print(message); exit(1) }
        let alert = NSAlert()
        alert.messageText = message
        alert.runModal()
        NSApp.terminate(nil)
    }

    private func registerHotKey() {
        var spec = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
        InstallEventHandler(GetApplicationEventTarget(), { _, _, me in
            let app = Unmanaged<App>.fromOpaque(me!).takeUnretainedValue()
            Task { @MainActor in app.unwrapClipboard() }
            return noErr
        }, 1, &spec, Unmanaged.passUnretained(self).toOpaque(), nil)
        hotKeyStatus = RegisterEventHotKey(UInt32(kVK_ANSI_U), UInt32(controlKey | optionKey), EventHotKeyID(signature: 0x554E_5752, id: 1), GetApplicationEventTarget(), 0, &hotKey)
    }

    @objc func showWindow() {
        NSApp.activate()
        window.makeKeyAndOrderFront(nil)
    }

    @objc func unwrapClipboard() {
        let text = clipboard.string(forType: .string)
        showWindow()
        if let text { send(text) }
    }

    private func send(_ text: String) {
        guard ready else { pending = text; return }
        web.callAsyncJavaScript("unwrapText(text)", arguments: ["text": text], in: nil, in: .page) { _ in }
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        // The page is a module that may still be starting, so wait for its entry point.
        webView.callAsyncJavaScript("for (let i = 0; i < 200 && !globalThis.unwrapText; i++) await new Promise((r) => setTimeout(r, 10)); return !!globalThis.unwrapText;", arguments: [:], in: nil, in: .page) { [self] result in
            guard (try? result.get()) as? Bool == true else { fail("Unwrap's page did not start."); return }
            ready = true
            if let text = pending { pending = nil; send(text) }
            if testing { selfTest() }
        }
    }

    // Only our own page loads in the window. Web links open in the browser, and only when clicked.
    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction, decisionHandler: @escaping @MainActor (WKNavigationActionPolicy) -> Void) {
        let url = action.request.url
        if url?.isFileURL == true && url?.lastPathComponent == "unwrap.html" { decisionHandler(.allow); return }
        if action.navigationType == .linkActivated, let url, ["http", "https"].contains(url.scheme) { NSWorkspace.shared.open(url) }
        decisionHandler(.cancel)
    }

    func webView(_ webView: WKWebView, runOpenPanelWith parameters: WKOpenPanelParameters, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping @MainActor ([URL]?) -> Void) {
        let panel = NSOpenPanel()
        panel.beginSheetModal(for: window) { completionHandler($0 == .OK ? panel.urls : nil) }
    }

    // Presses the real shortcut if this process may post keys; otherwise hands the app the same event the system would.
    private func pressShortcut() -> String {
        guard hotKeyStatus == noErr else { return "not registered" }
        if CGPreflightPostEventAccess() {
            for down in [true, false] {
                let key = CGEvent(keyboardEventSource: nil, virtualKey: CGKeyCode(kVK_ANSI_U), keyDown: down)
                key?.flags = [.maskControl, .maskAlternate]
                key?.post(tap: .cghidEventTap)
            }
            return "real key press"
        }
        var event: EventRef?
        CreateEvent(nil, OSType(kEventClassKeyboard), UInt32(kEventHotKeyPressed), 0, 0, &event)
        SendEventToEventTarget(event, GetApplicationEventTarget())
        return "simulated event"
    }

    private func testShortcut(then done: @escaping @MainActor () -> Void) {
        clipboard.clearContents()
        clipboard.setString("30 9 * * 1-5", forType: .string)
        let how = pressShortcut()
        DispatchQueue.main.asyncAfter(deadline: .now() + 1) { [self] in
            web.evaluateJavaScript("document.querySelector('.route').innerText") { [self] route, _ in
                print("shortcut:", how, "| window visible:", window.isVisible, "| key:", window.isKeyWindow, "| shows:", route ?? "nothing")
                if #available(macOS 15.4, *) { print("clipboard access (0 default, 1 ask, 2 always, 3 never):", NSPasteboard.general.accessBehavior.rawValue) }
                clipboard.releaseGlobally()
                done()
            }
        }
    }

    // `Unwrap --self-test out.png` decodes samples, tries the shortcut, prints what it saw and exits.
    private func selfTest() {
        let js = """
        const wait = (ms) => new Promise((r) => setTimeout(r, ms));
        const u = (s) => btoa(s).replace(/=+$/, '').replaceAll('+', '-').replaceAll('/', '_');
        unwrapText('Authorization: Bearer ' + u('{"alg":"HS256"}') + '.' + u('{"sub":"u1"}') + '.' + u('0123456789abcdef0123456789abcdef'));
        await wait(400);
        const route = document.querySelector('.route').innerText.replace(/\\s+/g, ' ');
        const hash = !!crypto.subtle;
        const gzip = await new Response(new Blob(['x']).stream().pipeThrough(new CompressionStream('gzip'))).arrayBuffer().then((b) => b.byteLength > 0);
        const online = await fetch('https://example.com/').then(() => true, () => false);
        let storage = true; try { localStorage.setItem('t', '1'); localStorage.removeItem('t'); } catch { storage = false; }
        return JSON.stringify({ route, hash, gzip, online, storage, clipboardWrite: !!navigator.clipboard?.writeText });
        """
        web.callAsyncJavaScript(js, arguments: [:], in: nil, in: .page) { [self] result in
            print("page:", (try? result.get()) ?? result, "hotkey:", hotKeyStatus)
            web.takeSnapshot(with: nil) { image, _ in
                if let out = CommandLine.arguments.last, out.hasSuffix(".png"), let tiff = image?.tiffRepresentation, let png = NSBitmapImageRep(data: tiff)?.representation(using: .png, properties: [:]) {
                    try? png.write(to: URL(fileURLWithPath: out))
                }
                self.testShortcut { exit(0) }
            }
        }
    }
}

@main
struct Main {
    @MainActor static func main() {
        let app = NSApplication.shared, delegate = App()
        app.setActivationPolicy(.accessory)
        app.delegate = delegate
        withExtendedLifetime(delegate) { app.run() }
    }
}
