#if os(macOS)
    import AppKit
    import Combine
    import InformantCore
    import SwiftUI
    import WorldMap

    final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
        let client: DaemonClient

        init(client: DaemonClient = DaemonClient()) {
            self.client = client
            super.init()
        }

        let geo = GeoNames()
        private var statusItem: NSStatusItem!
        private var window: NSWindow?
        private var promptPanel: NSPanel?
        private var currentPrompt: PromptRequest?
        private var promptQueue: [PromptRequest] = []
        private var shownRevertDeadline: Date?
        private var cancellables = Set<AnyCancellable>()

        func applicationDidFinishLaunching(_ notification: Notification) {
            statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
            statusItem.button?.title = "◉"
            statusItem.button?.toolTip = "Informant"
            let menu = NSMenu()
            menu.delegate = self
            statusItem.menu = menu

            client.onPrompt = { [weak self] p in self?.enqueuePrompt(p) }
            client.onPromptResolved = { [weak self] id in self?.promptResolved(id) }
            client.$status.receive(on: RunLoop.main).sink { [weak self] s in self?.statusChanged(s) }.store(
                in: &cancellables)
            client.$config.receive(on: RunLoop.main).sink { [weak self] c in self?.updateIcon(c) }.store(
                in: &cancellables)
            client.connect()
            if CommandLine.arguments.contains("--show-window") { openWindow() }
        }

        // MARK: Menu bar

        func menuNeedsUpdate(_ menu: NSMenu) {
            menu.removeAllItems()
            let c = client.config
            let header = NSMenuItem(
                title: client.connected ? "Informant is running" : "Informant: daemon not connected",
                action: nil, keyEquivalent: "")
            header.isEnabled = false
            menu.addItem(header)
            if let s = client.status, let err = s.pfError {
                let e = NSMenuItem(title: "⚠︎ " + String(err.prefix(60)), action: nil, keyEquivalent: "")
                e.isEnabled = false
                menu.addItem(e)
            }
            menu.addItem(.separator())
            menu.addItem(item("Open Informant…", #selector(openWindow), key: "o"))
            menu.addItem(.separator())
            menu.addItem(item("Ask for new connections", #selector(setAsk), checked: c.settings.mode == .ask))
            menu.addItem(item("Silent (monitor only)", #selector(setSilent), checked: c.settings.mode == .silent))
            menu.addItem(.separator())
            menu.addItem(
                item("Fail-open (default)", #selector(setFailOpen), checked: c.settings.enforcement == .failOpen))
            menu.addItem(item("Fail-closed…", #selector(setFailClosed), checked: c.settings.enforcement == .failClosed))
            menu.addItem(.separator())
            menu.addItem(
                item(
                    c.panic ? "End panic mode (re-enable filtering)" : "Panic: allow all traffic",
                    #selector(togglePanic)))
            menu.addItem(.separator())
            menu.addItem(item("Quit Informant (filtering continues)", #selector(quit), key: "q"))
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

        @objc func openWindow() {
            if window == nil {
                let root = MainView(client: client, geo: geo)
                let w = NSWindow(
                    contentRect: NSRect(x: 0, y: 0, width: 1000, height: 640),
                    styleMask: [.titled, .closable, .resizable, .miniaturizable], backing: .buffered, defer: false)
                w.title = "Informant"
                w.isReleasedWhenClosed = false
                w.contentView = NSHostingView(rootView: root)
                w.center()
                w.setFrameAutosaveName("InformantMain")
                window = w
            }
            NSApp.activate(ignoringOtherApps: true)
            window?.makeKeyAndOrderFront(nil)
        }

        @objc private func setAsk() { client.update { $0.mode = .ask } }
        @objc private func setSilent() { client.update { $0.mode = .silent } }
        @objc private func setFailOpen() { client.update { $0.enforcement = .failOpen } }

        @objc private func setFailClosed() {
            let a = AppDelegate.failClosedAlert()
            NSApp.activate(ignoringOtherApps: true)
            if a.runModal() == .alertFirstButtonReturn { client.update { $0.enforcement = .failClosed } }
        }

        static func failClosedAlert() -> NSAlert {
            let a = NSAlert()
            a.messageText = "Switch to fail-closed?"
            a.informativeText = """
                Every destination that is not allowed will be blocked by the kernel, even if Informant stops running. \
                Your gateway, DNS servers, local network and selected VPN presets stay reachable.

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
            guard currentPrompt?.id != p.id, !promptQueue.contains(where: { $0.id == p.id }) else { return }
            promptQueue.append(p)
            showNextPrompt()
        }

        private func promptResolved(_ id: UUID) {
            promptQueue.removeAll { $0.id == id }
            if currentPrompt?.id == id {
                closePrompt()
                showNextPrompt()
            }
        }

        private func showNextPrompt() {
            guard currentPrompt == nil, !promptQueue.isEmpty else { return }
            let p = promptQueue.removeFirst()
            currentPrompt = p
            let view = PromptView(prompt: p, countryName: p.country.flatMap { geo.name($0) }, queued: promptQueue.count)
            { [weak self] decision in
                guard let self = self else { return }
                if let d = decision { self.client.answer(p, d) }
                self.closePrompt()
                self.showNextPrompt()
            }
            let panel = NSPanel(
                contentRect: NSRect(x: 0, y: 0, width: 440, height: 260),
                styleMask: [.titled, .nonactivatingPanel, .utilityWindow], backing: .buffered, defer: false)
            panel.title = "Informant"
            panel.level = .floating
            panel.isFloatingPanel = true
            panel.hidesOnDeactivate = false
            panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
            panel.contentView = NSHostingView(rootView: view)
            if let screen = NSScreen.main {
                let f = screen.visibleFrame
                panel.setFrameOrigin(NSPoint(x: f.maxX - 460, y: f.maxY - 280))
            }
            panel.orderFrontRegardless()
            promptPanel = panel
        }

        private func closePrompt() {
            promptPanel?.close()
            promptPanel = nil
            currentPrompt = nil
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
