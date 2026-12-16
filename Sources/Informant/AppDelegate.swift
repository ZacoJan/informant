#if os(macOS)
    import AppKit
    import Combine
    import InformantCore
    import SwiftUI
    import WorldMap

    final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate, NSPopoverDelegate,
        NSWindowDelegate
    {
        let client: DaemonClient

        init(client: DaemonClient = DaemonClient()) {
            self.client = client
            super.init()
        }

        let geo = GeoNames()
        private let prefs = Preferences(store: .standard)
        private var statusItem: NSStatusItem!
        private var window: NSWindow?
        private var promptPanel: NSPanel?
        let promptQueue = PromptQueue()
        private var promptCancellables = Set<AnyCancellable>()
        private var shownRevertDeadline: Date?
        private var popover: NSPopover?
        private var popoverSize: AnyCancellable?
        private var popoverClosed = 0.0
        private var cancellables = Set<AnyCancellable>()

        func applicationDidFinishLaunching(_ notification: Notification) {
            prefs.applyTheme()
            statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
            statusItem.button?.title = "◉"
            statusItem.button?.toolTip = "Informant: click for the map, right-click for options"
            statusItem.button?.target = self
            statusItem.button?.action = #selector(iconClicked)
            statusItem.button?.sendAction(on: [.leftMouseDown, .rightMouseDown])

            client.onPrompt = { [weak self] p in self?.enqueuePrompt(p) }
            client.onPromptResolved = { [weak self] id in self?.promptResolved(id) }
            client.$status.receive(on: RunLoop.main).sink { [weak self] s in self?.statusChanged(s) }.store(
                in: &cancellables)
            client.$config.receive(on: RunLoop.main).sink { [weak self] c in
                self?.updateIcon(c)
                self?.promptQueue.approvalsPerApp = c.settings.approvalsPerApp
            }.store(
                in: &cancellables)
            client.$connected.receive(on: RunLoop.main).sink { [weak self] c in if c { self?.welcome() } }.store(
                in: &cancellables)
            client.connect()
            if CommandLine.arguments.contains("--show-window") { openWindow() }
        }

        // MARK: Menu bar

        /// Left click: the map. Right click or Control-click: the options.
        @objc private func iconClicked() {
            let e = NSApp.currentEvent
            let right = e?.type == .rightMouseDown || e?.modifierFlags.contains(.control) == true
            if right { showIconMenu() } else { togglePopover() }
        }

        private func showIconMenu() {
            closePopover()
            let menu = optionsMenu()
            menu.delegate = self
            // While the icon has a menu, a click opens that. menuDidClose removes it.
            statusItem.menu = menu
            statusItem.button?.performClick(nil)
        }

        func menuDidClose(_ menu: NSMenu) { statusItem.menu = nil }

        private func togglePopover() {
            if popover != nil { return closePopover() }
            // The click that closed the map must not open it again.
            guard let button = statusItem.button, ProcessInfo.processInfo.systemUptime - popoverClosed > 0.3 else {
                return
            }
            let content = NSViewController()
            content.view = NSHostingView(
                rootView: MapPopover(
                    client: client, prefs: prefs, geo: geo,
                    openMap: { [weak self] in
                        self?.prefs.tab = .map
                        self?.openWindow()
                    },
                    showOptions: { [weak self] in
                        self?.optionsMenu().popUp(positioning: nil, at: NSEvent.mouseLocation, in: nil)
                    }))
            let p = NSPopover()
            p.behavior = .transient
            p.delegate = self
            p.contentViewController = content
            popover = p
            // Also sets the first size.
            popoverSize = prefs.$popoverConnections.sink { [weak p] on in
                p?.contentSize = MapPopover.size(connections: on)
            }
            // Without this, a click elsewhere would not close it.
            NSApp.activate(ignoringOtherApps: true)
            p.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
            content.view.window?.makeKey()
        }

        private func closePopover() { popover?.close() }

        /// Lets go of the map, so that nothing runs while it is closed.
        func popoverDidClose(_ notification: Notification) {
            popoverClosed = ProcessInfo.processInfo.systemUptime
            popoverSize = nil
            // Not while the popover is still closing.
            let closed = popover
            popover = nil
            DispatchQueue.main.async { withExtendedLifetime(closed) {} }
        }

        /// The right-click menu, also behind "Options" on the map.
        func optionsMenu() -> NSMenu {
            let menu = NSMenu()
            let c = client.config
            menu.addItem(item("Open Informant…", #selector(openWindow), key: "o"))
            menu.addItem(item("Settings…", #selector(openSettings), key: ","))
            menu.addItem(.separator())
            menu.addItem(item("Ask every time", #selector(setAsk), checked: c.settings.mode == .ask))
            menu.addItem(item("Don't ask (monitor only)", #selector(setSilent), checked: c.settings.mode == .silent))
            menu.addItem(.separator())
            menu.addItem(
                item(
                    "Fail-open: block only what I block (default)", #selector(setFailOpen),
                    checked: c.settings.enforcement == .failOpen))
            menu.addItem(
                item(
                    "Fail-closed: block everything not allowed…", #selector(setFailClosed),
                    checked: c.settings.enforcement == .failClosed))
            menu.addItem(.separator())
            menu.addItem(
                item(
                    c.panic ? "End panic mode (re-enable filtering)" : "Panic: allow all traffic",
                    #selector(togglePanic)))
            menu.addItem(.separator())
            menu.addItem(item("Quit Informant (filtering continues)", #selector(quit), key: "q"))
            return menu
        }

        private func item(_ title: String, _ sel: Selector, key: String = "", checked: Bool = false) -> NSMenuItem {
            let i = NSMenuItem(title: title, action: sel, keyEquivalent: key)
            i.target = self
            i.state = checked ? .on : .off
            return i
        }

        private func updateIcon(_ c: Config) {
            statusItem?.button?.title = c.panic ? "◌" : (c.settings.enforcement == .failClosed ? "◆" : "◉")
        }

        @objc private func openSettings() {
            prefs.tab = .settings
            openWindow()
        }

        @objc func openWindow() {
            closePopover()
            if window == nil {
                let root = MainView(client: client, prefs: prefs, geo: geo)
                let w = NSWindow(
                    contentRect: NSRect(x: 0, y: 0, width: 1000, height: 640),
                    styleMask: [.titled, .closable, .resizable, .miniaturizable], backing: .buffered, defer: false)
                w.title = "Informant"
                w.isReleasedWhenClosed = false
                w.contentView = NSHostingView(rootView: root)
                w.center()
                w.setFrameAutosaveName("InformantMain")
                w.delegate = self
                window = w
            }
            NSApp.activate(ignoringOtherApps: true)
            window?.makeKeyAndOrderFront(nil)
        }

        /// Opens the window after the first install, so there is more to see
        /// than a new icon. Skipped if Informant has been set up already.
        private func welcome() {
            guard prefs.isFirstRun(), client.config.rules.isEmpty else { return }
            prefs.showWelcome = true
            openWindow()
        }

        /// A closed window would go on updating out of sight, so let go of it.
        func windowWillClose(_ notification: Notification) {
            guard let w = window, notification.object as? NSWindow === w else { return }
            window = nil
            // Not while the window is still closing.
            DispatchQueue.main.async { w.contentView = nil }
        }

        @objc private func setAsk() { client.update { $0.mode = .ask } }
        @objc private func setSilent() { client.update { $0.mode = .silent } }
        @objc private func setFailOpen() { client.update { $0.enforcement = .failOpen } }

        @objc private func setFailClosed() {
            closePopover()
            let a = AppDelegate.failClosedAlert()
            NSApp.activate(ignoringOtherApps: true)
            if a.runModal() == .alertFirstButtonReturn { client.update { $0.enforcement = .failClosed } }
        }

        static func failClosedAlert() -> NSAlert {
            let a = NSAlert()
            a.messageText = "Switch to fail-closed?"
            a.informativeText = """
                Every destination that is not allowed will be blocked by the kernel, even if Informant stops running. \
                Your router, DNS servers and local network stay reachable. If you use a VPN, first turn it on in Settings under Never block.

                If you don't confirm within 60 seconds that your connection still works, Informant switches back automatically.
                """
            a.addButton(withTitle: "Switch to Fail-closed")
            a.addButton(withTitle: "Cancel")
            return a
        }

        @objc private func togglePanic() { client.send(.setPanic(!client.config.panic)) }
        @objc private func quit() { NSApp.terminate(nil) }

        // MARK: Fail-closed confirmation

        private func statusChanged(_ s: DaemonStatus?) {
            guard let deadline = s?.failClosedRevertDeadline, deadline != shownRevertDeadline else { return }
            shownRevertDeadline = deadline
            let a = AppDelegate.confirmAlert(deadline: deadline)
            // Close the alert once the daemon has reverted on its own.
            let timeout = Timer(fire: deadline.addingTimeInterval(1), interval: 0, repeats: false) { _ in
                NSApp.abortModal()
            }
            RunLoop.main.add(timeout, forMode: .modalPanel)
            NSApp.activate(ignoringOtherApps: true)
            let r = a.runModal()
            timeout.invalidate()
            switch r {
            case .alertFirstButtonReturn: client.send(.confirmFailClosed)
            case .alertSecondButtonReturn: client.send(.revertFailClosed)
            default: break
            }
        }

        static func confirmAlert(deadline: Date) -> NSAlert {
            let a = NSAlert()
            a.messageText = "Is your internet still working?"
            a.informativeText =
                "Fail-closed is now active. Open a website to check. If you don't answer, Informant reverts to fail-open at \(DateFormatter.localizedString(from: deadline, dateStyle: .none, timeStyle: .medium))."
            a.addButton(withTitle: "Yes, keep fail-closed")
            a.addButton(withTitle: "No, revert now")
            return a
        }

        // MARK: Prompts

        private func enqueuePrompt(_ p: PromptRequest) {
            promptQueue.add(p)
            showPromptPanel()
        }

        private func promptResolved(_ id: UUID) {
            promptQueue.remove(id)
            if promptQueue.isEmpty { closePrompt() } else { resizePromptPanel() }
        }

        private func showPromptPanel() {
            if promptPanel != nil {
                resizePromptPanel()
                return
            }
            let view = PromptCenterView(queue: promptQueue, countryName: { [geo] in geo.name($0) }) {
                [weak self] prompt, decision in
                guard let self = self else { return }
                if let d = decision { self.client.answer(prompt, d) }
                self.promptResolved(prompt.id)
            }
            let panel = NSPanel(
                contentRect: NSRect(x: 0, y: 0, width: 460, height: 280),
                styleMask: [.titled, .nonactivatingPanel, .utilityWindow], backing: .buffered, defer: false)
            panel.title = "Informant"
            panel.level = .floating
            panel.isFloatingPanel = true
            panel.hidesOnDeactivate = false
            panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
            panel.contentView = NSHostingView(rootView: view)
            promptPanel = panel
            resizePromptPanel()
            panel.orderFrontRegardless()
            // The list, and the prompt shown, change the panel's height.
            promptQueue.objectWillChange.receive(on: RunLoop.main).sink { [weak self] _ in
                DispatchQueue.main.async { self?.resizePromptPanel() }
            }.store(in: &promptCancellables)
        }

        /// Fits the panel to its content, keeping it in the top-right corner.
        private func resizePromptPanel() {
            guard let panel = promptPanel, let host = panel.contentView else { return }
            host.layoutSubtreeIfNeeded()
            let size = host.fittingSize
            let frame = panel.frameRect(forContentRect: NSRect(origin: .zero, size: size))
            let screen = (panel.screen ?? NSScreen.main)?.visibleFrame ?? .zero
            panel.setFrame(
                NSRect(
                    x: screen.maxX - frame.width - 20, y: screen.maxY - frame.height - 20,
                    width: frame.width, height: frame.height), display: true)
        }

        private func closePrompt() {
            promptCancellables.removeAll()
            promptPanel?.close()
            promptPanel = nil
        }
    }

    /// Country names and map shapes from the bundled Natural Earth data.
    final class GeoNames {
        let map: WorldMap?

        init() {
            if let url = Bundle.main.url(forResource: "world", withExtension: "bin"),
                let data = try? Data(contentsOf: url)
            {
                map = try? WorldMap(data: data)
            } else {
                map = nil
            }
        }

        func name(_ code: String) -> String {
            Locale.current.localizedString(forRegionCode: code) ?? map?.country(code)?.name ?? code
        }

        var allCodes: [String] {
            (map?.countries.map(\.code) ?? []).sorted { name($0) < name($1) }
        }
    }
#endif
