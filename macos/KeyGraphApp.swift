import Cocoa
import WebKit
import Speech
import AVFoundation
import Carbon.HIToolbox

class SpotlightPanel: NSPanel {
    override var canBecomeKey: Bool { return true }
    override var canBecomeMain: Bool { return false }
}

class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, NSPopoverDelegate, WKNavigationDelegate, WKUIDelegate, WKScriptMessageHandler {
    var window: NSWindow?
    var webView: WKWebView!
    var serverProc: Process?
    var relayProc: Process?
    var statusItem: NSStatusItem!
    var popover: NSPopover!
    var popoverWebView: WKWebView?
    var spotlightPanel: SpotlightPanel?
    var spotlightWebView: WKWebView?
    weak var activeSpeechWebView: WKWebView?
    var searchHotKeyRef: EventHotKeyRef?
    var importHotKeyRef: EventHotKeyRef?
    var hotKeyHandlerRef: EventHandlerRef?
    var backendReady = false
    var forceQuitRequested = false
    var isMenuAuthPending = false
    var audioEngine = AVAudioEngine()
    var speechRecognizer = SFSpeechRecognizer(locale: Locale(identifier: "zh-CN"))
    var recognitionRequest: SFSpeechAudioBufferRecognitionRequest?
    var recognitionTask: SFSpeechRecognitionTask?
    var isDictating = false
    let port = 4177

    func findNodeBinary() -> String {
        // 1. 优先使用内置在 KeyGraph.app/Contents/MacOS/node 的独立运行时（零依赖，无需用户装 Node.js！）
        let bundledNode = Bundle.main.bundlePath + "/Contents/MacOS/node"
        if FileManager.default.isExecutableFile(atPath: bundledNode) {
            return bundledNode
        }
        let candidates = [
            "/opt/homebrew/bin/node",
            "/usr/local/bin/node",
            "/usr/bin/node",
            NSHomeDirectory() + "/.nvm/current/bin/node",
        ]
        for c in candidates {
            if FileManager.default.isExecutableFile(atPath: c) { return c }
        }
        let p = Process()
        let pipe = Pipe()
        p.executableURL = URL(fileURLWithPath: "/bin/zsh")
        p.arguments = ["-lc", "which node"]
        p.standardOutput = pipe
        try? p.run()
        p.waitUntilExit()
        let out = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return out.isEmpty ? "/usr/local/bin/node" : out
    }

    func cleanupStaleBackend() {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/zsh")
        p.arguments = ["-c", "lsof -ti :\(port) -ti :4188 | xargs kill -9 2>/dev/null || true"]
        try? p.run()
        p.waitUntilExit()
    }

    func startEmbeddedBackend() {
        cleanupStaleBackend()
        guard let resPath = Bundle.main.resourcePath else { return }
        let appDir = resPath + "/app"
        let nodePath = findNodeBinary()

        let appSupport = NSHomeDirectory() + "/Library/Application Support/KeyGraph"
        try? FileManager.default.createDirectory(atPath: appSupport, withIntermediateDirectories: true)

        var env = ProcessInfo.processInfo.environment
        env["KEYGRAPH_PORT"] = "\(port)"
        env["KEYGRAPH_HOST"] = "127.0.0.1"
        env["KEYGRAPH_VAULT_PATH"] = appSupport + "/vault.kg.json"
        env["KEYGRAPH_RELAY_STORE"] = appSupport + "/relay-store.json"
        env["KEYGRAPH_RELAY_PORT"] = "4188"
        env["KEYGRAPH_RELAY_URL"] = "http://127.0.0.1:4188"
        env["KEYGRAPH_BIOMETRIC_BIN"] = Bundle.main.bundlePath + "/Contents/MacOS/biometric-auth"

        // 启动内嵌盲同步中继
        let r = Process()
        r.executableURL = URL(fileURLWithPath: nodePath)
        r.arguments = [appDir + "/src/sync/relay-server.js"]
        r.currentDirectoryURL = URL(fileURLWithPath: appDir)
        r.environment = env
        try? r.run()
        relayProc = r

        // 启动内嵌 KeyGraph 主服务
        let s = Process()
        s.executableURL = URL(fileURLWithPath: nodePath)
        s.arguments = [appDir + "/src/server.js"]
        s.currentDirectoryURL = URL(fileURLWithPath: appDir)
        s.environment = env
        try? s.run()
        serverProc = s
    }

    func setupMainMenu() {
        let mainMenu = NSMenu()

        let appMenuItem = NSMenuItem()
        mainMenu.addItem(appMenuItem)
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "隐藏 KeyGraph", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        appMenu.addItem(NSMenuItem.separator())
        appMenu.addItem(withTitle: "退出 KeyGraph", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appMenuItem.submenu = appMenu

        // 编辑菜单（让 WKWebView 原生支持 ⌘C / ⌘V / ⌘X / ⌘A / ⌘Z 快捷键）
        let editMenuItem = NSMenuItem()
        mainMenu.addItem(editMenuItem)
        let editMenu = NSMenu(title: "编辑")
        editMenu.addItem(withTitle: "撤销", action: Selector(("undo:")), keyEquivalent: "z")
        editMenu.addItem(withTitle: "重做", action: Selector(("redo:")), keyEquivalent: "Z")
        editMenu.addItem(NSMenuItem.separator())
        editMenu.addItem(withTitle: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "复制", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenuItem.submenu = editMenu

        NSApp.mainMenu = mainMenu
    }

    // ==================== 顶部菜单栏常驻图标 + 快速搜索下拉 ====================

    var keepAliveInBackground: Bool {
        get {
            if UserDefaults.standard.object(forKey: "kg_keep_alive_bg") == nil { return true }
            return UserDefaults.standard.bool(forKey: "kg_keep_alive_bg")
        }
        set { UserDefaults.standard.set(newValue, forKey: "kg_keep_alive_bg") }
    }

    func createMenuBarKeyIcon() -> NSImage {
        let size = NSSize(width: 18, height: 18)
        let img = NSImage(size: size, flipped: true) { rect in
            let scale = rect.width / 24.0
            let path = NSBezierPath()
            path.lineWidth = 2.0 * scale
            path.lineCapStyle = .round
            path.lineJoinStyle = .round

            // 与应用内左上角完全一致的小钥匙线条图案
            path.appendOval(in: NSRect(x: (7.5 - 5.2) * scale, y: (15.5 - 5.2) * scale, width: 10.4 * scale, height: 10.4 * scale))
            path.move(to: NSPoint(x: 21.0 * scale, y: 2.5 * scale))
            path.line(to: NSPoint(x: 11.4 * scale, y: 12.1 * scale))
            path.move(to: NSPoint(x: 15.8 * scale, y: 7.7 * scale))
            path.line(to: NSPoint(x: 18.6 * scale, y: 10.5 * scale))
            path.line(to: NSPoint(x: 21.6 * scale, y: 7.5 * scale))
            path.line(to: NSPoint(x: 18.8 * scale, y: 4.7 * scale))
            NSColor.black.setStroke()
            path.stroke()
            return true
        }
        img.isTemplate = true
        return img
    }

    func setupStatusItem() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let btn = statusItem.button {
            btn.image = createMenuBarKeyIcon()
            btn.sendAction(on: [.leftMouseUp, .rightMouseUp])
            btn.action = #selector(statusItemClicked(_:))
            btn.target = self
        }
        popover = NSPopover()
        popover.behavior = .transient
        popover.delegate = self
        popover.contentSize = NSSize(width: 360, height: 470)
    }

    func lockBackendVault(completion: (() -> Void)? = nil) {
        guard let lockUrl = URL(string: "http://127.0.0.1:\(port)/api/vault/lock") else {
            DispatchQueue.main.async { completion?() }
            return
        }
        var req = URLRequest(url: lockUrl)
        req.httpMethod = "POST"
        URLSession.shared.dataTask(with: req) { _, _, _ in
            DispatchQueue.main.async { completion?() }
        }.resume()
    }

    func popoverDidClose(_ notification: Notification) {
        // 顶部状态栏下拉框收起时，若主窗口未打开则立即恢复锁定，确保下次打开无论是主窗口还是状态栏都需要重新验证
        if window == nil || window!.isVisible == false {
            lockBackendVault()
        }
    }

    @objc func toggleKeepAliveMenu(_ sender: NSMenuItem) {
        keepAliveInBackground = !keepAliveInBackground
    }

    @objc func forceQuitApp() {
        forceQuitRequested = true
        NSApp.terminate(nil)
    }

    func hideToMenuBarResident() {
        if popover != nil && popover.isShown {
            popover.performClose(nil)
        }
        if webView != nil {
            showBootCurtain()
        }
        window?.orderOut(nil)
        NSApp.setActivationPolicy(.accessory)
        lockBackendVault()
    }

    @objc func statusItemClicked(_ sender: AnyObject?) {
        guard let event = NSApp.currentEvent else { return }
        if event.type == .rightMouseUp {
            let menu = NSMenu()
            menu.addItem(withTitle: "打开主窗口", action: #selector(openMainWindow), keyEquivalent: "")
            menu.addItem(NSMenuItem.separator())
            menu.addItem(withTitle: "彻底退出灵钥", action: #selector(forceQuitApp), keyEquivalent: "")
            statusItem.menu = menu
            statusItem.button?.performClick(nil)
            statusItem.menu = nil
            return
        }
        togglePopover()
    }

    func presentMenuPopover(authed: Bool) {
        guard let btn = statusItem.button else { return }
        if popoverWebView == nil {
            let config = WKWebViewConfiguration()
            config.userContentController.add(self, name: "keygraphOpenMain")
            config.userContentController.add(self, name: "keygraphCopy")
            let wv = WKWebView(frame: NSRect(x: 0, y: 0, width: 360, height: 470), configuration: config)
            popoverWebView = wv
            let vc = NSViewController()
            vc.view = wv
            popover.contentViewController = vc
        }
        let suffix = authed ? "?authed=1" : ""
        popoverWebView?.load(URLRequest(url: URL(string: "http://127.0.0.1:\(port)/menubar\(suffix)")!))
        NSApp.activate(ignoringOtherApps: true)
        popover.show(relativeTo: btn.bounds, of: btn, preferredEdge: .minY)
        popover.contentViewController?.view.window?.makeKey()
    }

    func togglePopover() {
        if popover.isShown {
            popover.performClose(nil)
            return
        }
        if isMenuAuthPending { return }
        isMenuAuthPending = true

        // 点击顶部钥匙图标时先完成一次授权（避免弹窗打开后再弹 Touch ID 导致瞬态浮层自动收起），授权后本次打开随便查看和复制！
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            defer { DispatchQueue.main.async { self.isMenuAuthPending = false } }

            func fetchJson(_ path: String, method: String = "GET", body: String? = nil) -> (Int, [String: Any]) {
                guard let u = URL(string: "http://127.0.0.1:\(self.port)\(path)") else { return (0, [:]) }
                var req = URLRequest(url: u)
                req.httpMethod = method
                if let b = body {
                    req.setValue("application/json", forHTTPHeaderField: "Content-Type")
                    req.httpBody = b.data(using: .utf8)
                }
                let sem = DispatchSemaphore(value: 0)
                var code = 0
                var obj: [String: Any] = [:]
                URLSession.shared.dataTask(with: req) { data, resp, _ in
                    code = (resp as? HTTPURLResponse)?.statusCode ?? 0
                    if let d = data, let j = try? JSONSerialization.jsonObject(with: d) as? [String: Any] {
                        obj = j
                    }
                    sem.signal()
                }.resume()
                _ = sem.wait(timeout: .now() + 60)
                return (code, obj)
            }

            let (stCode, st) = fetchJson("/api/status")
            if stCode != 200 {
                DispatchQueue.main.async { self.presentMenuPopover(authed: false) }
                return
            }
            let unlocked = (st["unlocked"] as? Bool) ?? false
            let bioAvail = (st["biometricAvailable"] as? Bool) ?? false

            if !unlocked {
                if bioAvail {
                    let (uCode, uObj) = fetchJson("/api/vault/biometric-unlock", method: "POST", body: "{}")
                    if uCode == 200 {
                        DispatchQueue.main.async { self.presentMenuPopover(authed: true) }
                    } else if (uObj["fallbackPassword"] as? Bool) == true || (uObj["revoked"] as? Bool) == true {
                        DispatchQueue.main.async { self.presentMenuPopover(authed: false) }
                    }
                } else {
                    DispatchQueue.main.async { self.presentMenuPopover(authed: false) }
                }
                return
            }

            // 已解锁时点击顶部小钥匙直接打开列表，不再二次验证密码
            DispatchQueue.main.async { self.presentMenuPopover(authed: true) }
        }
    }

    @objc func openMainWindow() {
        if popover != nil && popover.isShown {
            popover.performClose(nil)
        }
        let wasVisible = (window != nil && window!.isVisible)
        NSApp.setActivationPolicy(.regular)
        if window == nil {
            makeMainWindow()
        }
        window?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        // 每次从后台/关闭状态重新打开主窗口时，强制先锁定金库并重新要求验证身份（Touch ID 或总密码）
        if backendReady && !wasVisible {
            showBootCurtain()
            lockBackendVault { [weak self] in
                guard let self = self else { return }
                self.webView.load(URLRequest(url: URL(string: "http://127.0.0.1:\(self.port)/")!))
            }
        }
    }

    func makeMainWindow() {
        let screenFrame = NSScreen.main?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
        let w: CGFloat = min(1340, screenFrame.width - 60)
        let h: CGFloat = min(860, screenFrame.height - 60)
        let rect = NSRect(
            x: screenFrame.midX - w / 2,
            y: screenFrame.midY - h / 2,
            width: w,
            height: h
        )

        window = NSWindow(
            contentRect: rect,
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window!.title = "灵钥 KeyGraph"
        window!.backgroundColor = NSColor(red: 0.957, green: 0.969, blue: 0.984, alpha: 1.0)
        window!.titlebarAppearsTransparent = false
        window!.isReleasedWhenClosed = false
        window!.delegate = self

        let config = WKWebViewConfiguration()
        config.userContentController.add(self, name: "keygraphCopy")
        config.userContentController.add(self, name: "keygraphKeepAlive")
        config.userContentController.add(self, name: "keygraphDictation")
        config.userContentController.add(self, name: "keygraphHotkeys")
        config.userContentController.add(self, name: "keygraphCheckHotkey")
        config.userContentController.add(self, name: "keygraphTestSpotlight")
        webView = WKWebView(frame: window!.contentView!.bounds, configuration: config)
        webView.autoresizingMask = [.width, .height]
        webView.navigationDelegate = self
        webView.uiDelegate = self
        window!.contentView?.addSubview(webView)
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.willPowerOffNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.forceQuitRequested = true
        }
        setupMainMenu()
        setupStatusItem()
        registerGlobalHotkeys()
        startEmbeddedBackend()
        openMainWindow()

        showBootCurtain()
        waitBackendLockAndLoad(attempt: 0)
    }

    func showBootCurtain() {
        let html = """
        <!DOCTYPE html><html><head><meta charset="utf-8"><style>
        body{margin:0;height:100vh;background:#f4f7fb;color:#101828;font-family:-apple-system,sans-serif;display:flex;align-items:center;justify-content:center;flex-direction:column;gap:12px;}
        .mark{width:38px;height:38px;border-radius:11px;background:linear-gradient(135deg,#0ea5e9,#0077ed);box-shadow:0 6px 18px rgba(0,119,237,0.24);}
        .t{font-size:16px;font-weight:600;color:#101828;} .s{font-size:12.5px;color:#667085;}
        </style></head><body><div class="mark"></div><div class="t">正在打开灵钥 KeyGraph…</div><div class="s">本地加密存储</div></body></html>
        """
        webView.loadHTMLString(html, baseURL: nil)
    }

    func waitBackendLockAndLoad(attempt: Int) {
        let statusUrl = URL(string: "http://127.0.0.1:\(port)/api/status")!
        URLSession.shared.dataTask(with: statusUrl) { _, response, _ in
            if let http = response as? HTTPURLResponse, http.statusCode == 200 {
                // 每次重新打开桌面应用时强制先置为锁定态：
                // - 若用户已绑定指纹 -> 页面加载后自动唤起唯一一次 Touch ID 指纹验证；
                // - 若用户未录入指纹 -> 直接展示总密码验证界面（绝不多余弹指纹窗）。
                var lockReq = URLRequest(url: URL(string: "http://127.0.0.1:\(self.port)/api/vault/lock")!)
                lockReq.httpMethod = "POST"
                URLSession.shared.dataTask(with: lockReq) { _, _, _ in
                    DispatchQueue.main.async {
                        self.backendReady = true
                        self.webView.load(URLRequest(url: URL(string: "http://127.0.0.1:\(self.port)/")!))
                    }
                }.resume()
            } else if attempt < 25 {
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.12) {
                    self.waitBackendLockAndLoad(attempt: attempt + 1)
                }
            } else {
                DispatchQueue.main.async {
                    self.backendReady = true
                    self.webView.load(URLRequest(url: URL(string: "http://127.0.0.1:\(self.port)/")!))
                }
            }
        }.resume()
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        if message.name == "keygraphCopy", let text = message.body as? String {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(text, forType: .string)
        }
        if message.name == "keygraphOpenMain" {
            openMainWindow()
        }
        if message.name == "keygraphKeepAlive", let on = message.body as? Bool {
            keepAliveInBackground = on
        }
        if message.name == "keygraphCloseSpotlight" {
            DispatchQueue.main.async { self.closeSpotlightPanel() }
        }
        if message.name == "keygraphTestSpotlight", let tab = message.body as? String {
            DispatchQueue.main.async { self.showSpotlightPanel(tab: tab) }
        }
        if message.name == "keygraphHotkeys", let dict = message.body as? [String: Any] {
            let ud = UserDefaults.standard
            if let en = dict["enabled"] as? Bool { ud.set(en, forKey: "kg_hk_enabled") }
            if let sk = dict["searchKeyCode"] as? Int { ud.set(sk, forKey: "kg_hk_search_key") }
            if let sm = dict["searchMods"] as? Int { ud.set(sm, forKey: "kg_hk_search_mods") }
            if let ik = dict["importKeyCode"] as? Int { ud.set(ik, forKey: "kg_hk_import_key") }
            if let im = dict["importMods"] as? Int { ud.set(im, forKey: "kg_hk_import_mods") }
            DispatchQueue.main.async { self.registerGlobalHotkeys() }
        }
        if message.name == "keygraphCheckHotkey", let dict = message.body as? [String: Any] {
            let target = (dict["target"] as? String) ?? "search"
            let keyCode = UInt32((dict["keyCode"] as? Int) ?? 0)
            let mods = UInt32((dict["mods"] as? Int) ?? 0)
            DispatchQueue.main.async {
                var probeRef: EventHotKeyRef?
                let sig: OSType = 0x4B475042 // 'KGPB'
                let ud = UserDefaults.standard
                let curSearchKey = ud.object(forKey: "kg_hk_search_key") != nil ? UInt32(ud.integer(forKey: "kg_hk_search_key")) : UInt32(kVK_Space)
                let curSearchMods = ud.object(forKey: "kg_hk_search_mods") != nil ? UInt32(ud.integer(forKey: "kg_hk_search_mods")) : UInt32(optionKey)
                let curImportKey = ud.object(forKey: "kg_hk_import_key") != nil ? UInt32(ud.integer(forKey: "kg_hk_import_key")) : UInt32(kVK_ANSI_I)
                let curImportMods = ud.object(forKey: "kg_hk_import_mods") != nil ? UInt32(ud.integer(forKey: "kg_hk_import_mods")) : UInt32(optionKey)

                let isOwnSearch = (self.searchHotKeyRef != nil && keyCode == curSearchKey && mods == curSearchMods)
                let isOwnImport = (self.importHotKeyRef != nil && keyCode == curImportKey && mods == curImportMods)
                var ok = true
                var status: OSStatus = noErr
                if !isOwnSearch && !isOwnImport {
                    status = RegisterEventHotKey(keyCode, mods, EventHotKeyID(signature: sig, id: 99), GetApplicationEventTarget(), 0, &probeRef)
                    ok = (status == noErr)
                    if let r = probeRef { UnregisterEventHotKey(r) }
                }
                self.webView?.evaluateJavaScript("window.onNativeHotkeyCheckResult && window.onNativeHotkeyCheckResult('\(target)', \(ok ? "true" : "false"), \(status))", completionHandler: nil)
            }
        }
        if message.name == "keygraphDictation" {
            let senderWV = message.webView ?? self.webView
            DispatchQueue.main.async {
                if self.isDictating {
                    self.stopNativeDictation()
                } else {
                    self.activeSpeechWebView = senderWV
                    self.startNativeDictation()
                }
            }
        }
    }

    // ==================== 全局快捷键 + macOS Spotlight 风格快捷呼出面板 ====================

    func registerGlobalHotkeys() {
        unregisterGlobalHotkeys()
        let ud = UserDefaults.standard
        let enabled = ud.object(forKey: "kg_hk_enabled") == nil ? true : ud.bool(forKey: "kg_hk_enabled")
        if !enabled { return }

        let searchKey = ud.object(forKey: "kg_hk_search_key") != nil ? UInt32(ud.integer(forKey: "kg_hk_search_key")) : UInt32(kVK_Space)
        let searchMods = ud.object(forKey: "kg_hk_search_mods") != nil ? UInt32(ud.integer(forKey: "kg_hk_search_mods")) : UInt32(optionKey)
        let importKey = ud.object(forKey: "kg_hk_import_key") != nil ? UInt32(ud.integer(forKey: "kg_hk_import_key")) : UInt32(kVK_ANSI_I)
        let importMods = ud.object(forKey: "kg_hk_import_mods") != nil ? UInt32(ud.integer(forKey: "kg_hk_import_mods")) : UInt32(optionKey)

        var eventType = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
        let selfPtr = Unmanaged.passUnretained(self).toOpaque()
        InstallEventHandler(GetApplicationEventTarget(), { (_, event, userData) -> OSStatus in
            guard let ptr = userData, let ev = event else { return noErr }
            let del = Unmanaged<AppDelegate>.fromOpaque(ptr).takeUnretainedValue()
            var hkID = EventHotKeyID()
            GetEventParameter(ev, EventParamName(kEventParamDirectObject), EventParamType(typeEventHotKeyID), nil, MemoryLayout<EventHotKeyID>.size, nil, &hkID)
            DispatchQueue.main.async {
                if hkID.id == 1 { del.toggleSpotlightPanel(tab: "search") }
                else if hkID.id == 2 { del.toggleSpotlightPanel(tab: "import") }
            }
            return noErr
        }, 1, &eventType, selfPtr, &hotKeyHandlerRef)

        let sig: OSType = 0x4B47484B // 'KGHK'
        let sStatus = RegisterEventHotKey(searchKey, searchMods, EventHotKeyID(signature: sig, id: 1), GetApplicationEventTarget(), 0, &searchHotKeyRef)
        let iStatus = RegisterEventHotKey(importKey, importMods, EventHotKeyID(signature: sig, id: 2), GetApplicationEventTarget(), 0, &importHotKeyRef)
        self.webView?.evaluateJavaScript("window.onNativeHotkeyRegisterResult && window.onNativeHotkeyRegisterResult(\(sStatus == noErr ? "true" : "false"), \(iStatus == noErr ? "true" : "false"), \(sStatus), \(iStatus))", completionHandler: nil)
    }

    func unregisterGlobalHotkeys() {
        if let r = searchHotKeyRef { UnregisterEventHotKey(r); searchHotKeyRef = nil }
        if let r = importHotKeyRef { UnregisterEventHotKey(r); importHotKeyRef = nil }
        if let h = hotKeyHandlerRef { RemoveEventHandler(h); hotKeyHandlerRef = nil }
    }

    func ensureSpotlightPanel() {
        if spotlightPanel != nil { return }
        let w: CGFloat = 660
        let h: CGFloat = 450
        let panel = SpotlightPanel(
            contentRect: NSRect(x: 0, y: 0, width: w, height: h),
            styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        panel.level = .floating
        panel.backgroundColor = .clear
        panel.isOpaque = false
        panel.hasShadow = false
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.delegate = self

        let config = WKWebViewConfiguration()
        config.userContentController.add(self, name: "keygraphCopy")
        config.userContentController.add(self, name: "keygraphCloseSpotlight")
        config.userContentController.add(self, name: "keygraphDictation")
        let wv = WKWebView(frame: NSRect(x: 0, y: 0, width: w, height: h), configuration: config)
        wv.setValue(false, forKey: "drawsBackground")
        wv.uiDelegate = self
        panel.contentView = wv
        spotlightWebView = wv
        spotlightPanel = panel
    }

    func toggleSpotlightPanel(tab: String) {
        if let p = spotlightPanel, p.isVisible {
            closeSpotlightPanel()
            return
        }
        showSpotlightPanel(tab: tab)
    }

    func showSpotlightPanel(tab: String) {
        ensureSpotlightPanel()
        guard let panel = spotlightPanel, let wv = spotlightWebView else { return }
        let screenFrame = NSScreen.main?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
        let w: CGFloat = 660
        let h: CGFloat = 450
        let x = screenFrame.midX - w / 2
        let y = screenFrame.maxY - h - max(70, screenFrame.height * 0.14)
        panel.setFrame(NSRect(x: x, y: y, width: w, height: h), display: true)
        wv.load(URLRequest(url: URL(string: "http://127.0.0.1:\(port)/spotlight?tab=\(tab)")!))
        NSApp.activate(ignoringOtherApps: true)
        panel.makeKeyAndOrderFront(nil)
    }

    func closeSpotlightPanel() {
        spotlightPanel?.orderOut(nil)
    }

    func windowDidResignKey(_ notification: Notification) {
        if let p = notification.object as? SpotlightPanel, p == spotlightPanel {
            closeSpotlightPanel()
        }
    }

    func stopNativeDictation() {
        isDictating = false
        if audioEngine.isRunning {
            audioEngine.stop()
            audioEngine.inputNode.removeTap(onBus: 0)
        }
        recognitionRequest?.endAudio()
        recognitionTask?.cancel()
        recognitionRequest = nil
        recognitionTask = nil
        let targetWV = activeSpeechWebView ?? webView
        targetWV?.evaluateJavaScript("window.onNativeSpeechState && window.onNativeSpeechState(false)", completionHandler: nil)
    }

    func startNativeDictation() {
        SFSpeechRecognizer.requestAuthorization { status in
            guard status == .authorized else {
                DispatchQueue.main.async {
                    (self.activeSpeechWebView ?? self.webView)?.evaluateJavaScript("window.onNativeSpeechError && window.onNativeSpeechError('请在系统设置 → 隐私与安全性 → 语音识别 中允许 KeyGraph')", completionHandler: nil)
                }
                return
            }
            AVCaptureDevice.requestAccess(for: .audio) { granted in
                guard granted else {
                    DispatchQueue.main.async {
                        (self.activeSpeechWebView ?? self.webView)?.evaluateJavaScript("window.onNativeSpeechError && window.onNativeSpeechError('请在系统设置 → 隐私与安全性 → 麦克风 中允许 KeyGraph')", completionHandler: nil)
                    }
                    return
                }
                DispatchQueue.main.async {
                    self.beginSpeechSession()
                }
            }
        }
    }

    func beginSpeechSession() {
        stopNativeDictation()
        guard let recognizer = speechRecognizer, recognizer.isAvailable else {
            (activeSpeechWebView ?? webView)?.evaluateJavaScript("window.onNativeSpeechError && window.onNativeSpeechError('系统语音识别服务暂不可用')", completionHandler: nil)
            return
        }
        let req = SFSpeechAudioBufferRecognitionRequest()
        req.shouldReportPartialResults = true
        self.recognitionRequest = req

        let inputNode = audioEngine.inputNode
        let format = inputNode.outputFormat(forBus: 0)
        inputNode.removeTap(onBus: 0)
        inputNode.installTap(onBus: 0, bufferSize: 1024, format: format) { buffer, _ in
            req.append(buffer)
        }

        do {
            audioEngine.prepare()
            try audioEngine.start()
            isDictating = true
            (activeSpeechWebView ?? webView)?.evaluateJavaScript("window.onNativeSpeechState && window.onNativeSpeechState(true)", completionHandler: nil)
        } catch {
            stopNativeDictation()
            (activeSpeechWebView ?? webView)?.evaluateJavaScript("window.onNativeSpeechError && window.onNativeSpeechError('麦克风启动失败')", completionHandler: nil)
            return
        }

        recognitionTask = recognizer.recognitionTask(with: req) { [weak self] result, error in
            guard let self = self else { return }
            if let res = result {
                let txt = res.bestTranscription.formattedString
                if let data = try? JSONSerialization.data(withJSONObject: [txt]),
                   let arrJson = String(data: data, encoding: .utf8) {
                    DispatchQueue.main.async {
                        (self.activeSpeechWebView ?? self.webView)?.evaluateJavaScript("window.onNativeSpeechText && window.onNativeSpeechText(\(arrJson)[0], \(res.isFinal ? "true" : "false"))", completionHandler: nil)
                    }
                }
                if res.isFinal {
                    DispatchQueue.main.async { self.stopNativeDictation() }
                }
            } else if error != nil {
                DispatchQueue.main.async { self.stopNativeDictation() }
            }
        }
    }

    func webView(_ webView: WKWebView, runJavaScriptAlertPanelWithMessage message: String, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping () -> Void) {
        let alert = NSAlert()
        alert.messageText = "灵钥 KeyGraph"
        alert.informativeText = message
        alert.addButton(withTitle: "好")
        alert.runModal()
        completionHandler()
    }

    func webView(_ webView: WKWebView, runJavaScriptConfirmPanelWithMessage message: String, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (Bool) -> Void) {
        let alert = NSAlert()
        alert.messageText = "灵钥 KeyGraph"
        alert.informativeText = message
        alert.addButton(withTitle: "确定")
        alert.addButton(withTitle: "取消")
        completionHandler(alert.runModal() == .alertFirstButtonReturn)
    }

    func webView(_ webView: WKWebView, runJavaScriptTextInputPanelWithPrompt prompt: String, defaultText: String?, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (String?) -> Void) {
        let alert = NSAlert()
        alert.messageText = "灵钥 KeyGraph"
        alert.informativeText = prompt
        alert.addButton(withTitle: "确定")
        alert.addButton(withTitle: "取消")
        let tf = NSTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        tf.stringValue = defaultText ?? ""
        alert.accessoryView = tf
        if alert.runModal() == .alertFirstButtonReturn {
            completionHandler(tf.stringValue)
        } else {
            completionHandler(nil)
        }
    }

    func webView(_ webView: WKWebView, runOpenPanelWith parameters: WKOpenPanelParameters, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping ([URL]?) -> Void) {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = parameters.allowsDirectories
        panel.allowsMultipleSelection = parameters.allowsMultipleSelection
        if let win = window {
            panel.beginSheetModal(for: win) { resp in
                completionHandler(resp == .OK ? panel.urls : nil)
            }
        } else {
            completionHandler(panel.runModal() == .OK ? panel.urls : nil)
        }
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        // 关闭主窗口时退回顶部菜单栏常驻，不退出应用
        hideToMenuBarResident()
        return false
    }

    func windowDidMiniaturize(_ notification: Notification) {
        if webView != nil { showBootCurtain() }
        lockBackendVault()
    }

    func windowDidDeminiaturize(_ notification: Notification) {
        if backendReady {
            lockBackendVault { [weak self] in
                guard let self = self else { return }
                self.webView.load(URLRequest(url: URL(string: "http://127.0.0.1:\(self.port)/")!))
            }
        }
    }

    func applicationDidHide(_ notification: Notification) {
        if webView != nil { showBootCurtain() }
        lockBackendVault()
    }

    func applicationDidUnhide(_ notification: Notification) {
        if backendReady && window != nil && window!.isVisible {
            lockBackendVault { [weak self] in
                guard let self = self else { return }
                self.webView.load(URLRequest(url: URL(string: "http://127.0.0.1:\(self.port)/")!))
            }
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag {
            openMainWindow()
        } else if let win = window, win.isMiniaturized {
            win.deminiaturize(nil)
        }
        return true
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return false
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        // 在程序坞 Dock 点击「退出」或按 ⌘Q 时，收起主窗口与程序坞图标，保持顶部状态栏常驻；
        // 如需彻底关闭后台，可右键顶部钥匙图标选择「彻底退出灵钥」
        if !forceQuitRequested {
            hideToMenuBarResident()
            return .terminateCancel
        }
        return .terminateNow
    }

    func applicationWillTerminate(_ notification: Notification) {
        // 退出桌面应用时主动通知本地守护进程锁定内存金库
        if let lockUrl = URL(string: "http://127.0.0.1:\(port)/api/vault/lock") {
            var req = URLRequest(url: lockUrl)
            req.httpMethod = "POST"
            let sem = DispatchSemaphore(value: 0)
            URLSession.shared.dataTask(with: req) { _, _, _ in sem.signal() }.resume()
            _ = sem.wait(timeout: .now() + 0.3)
        }
        if let s = serverProc, s.isRunning { s.terminate() }
        if let r = relayProc, r.isRunning { r.terminate() }
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.regular)
let delegate = AppDelegate()
app.delegate = delegate
app.run()
