#if os(macOS)
    import AppKit
    import Combine
    import GeoIP
    import InformantCore
    import SwiftUI
    import WorldMap

    final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate, NSWindowDelegate {
        let client: DaemonClient

        init(client: DaemonClient = DaemonClient()) {
            self.client = client
            super.init()
        }

        let geo = GeoNames()
        private let prefs = Preferences(store: .standard)
        private var statusItem: NSStatusItem!
        private var window: NSWindow?
        private var promptPanel: ClickPanel?
        let promptQueue = PromptQueue()
        private var promptCancellables = Set<AnyCancellable>()
        private var shownRevertDeadline: Date?
        private var mapPanel: MapPanel?
        private var mapSize: AnyCancellable?
        private var mapClosed = 0.0
        private var cancellables = Set<AnyCancellable>()
        private var notifier: Notifier?
        private var updates: UpdateCheck?
        private var threatAlerts = ThreatAlerts()

        func applicationDidFinishLaunching(_ notification: Notification) {
            prefs.applyTheme()
            statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
            updateIcon(client.config)
            statusItem.button?.target = self
            statusItem.button?.action = #selector(iconClicked)
            // Not on mouse down: the menu would take the mouse up, and the icon, still waiting
            // for it, the next click.
            statusItem.button?.sendAction(on: [.leftMouseUp, .rightMouseUp])

            client.onPrompt = { [weak self] p in self?.enqueuePrompt(p) }
            client.onPromptResolved = { [weak self] id in self?.promptResolved(id) }
            startNotifications()
            client.$status.receive(on: RunLoop.main).sink { [weak self] s in self?.statusChanged(s) }.store(
                in: &cancellables)
            client.$config.receive(on: RunLoop.main).sink { [weak self] c in
                self?.updateIcon(c)
                self?.promptQueue.approvalsPerApp = c.settings.approvalsPerApp
            }.store(
                in: &cancellables)
            client.$connected.receive(on: RunLoop.main).sink { [weak self] c in if c { self?.welcome() } }.store(
                in: &cancellables)
            prefs.$promptDefaults.sink { [weak self] d in self?.promptQueue.defaults = d }.store(in: &cancellables)
            client.connect()
            if CommandLine.arguments.contains("--show-window") { openWindow() }
        }

        // MARK: Notifications

        private func startNotifications() {
            notifier = Notifier(prefs: prefs) { [weak self] subject in
                switch subject {
                case .update: UpdateCheck.openPage()
                case .threat:
                    self?.prefs.connectionFilter = .listed
                    self?.prefs.tab = .connections
                    self?.openWindow()
                }
            }
            client.onFlows = { [weak self] flows, lists in
                guard let self = self, self.prefs.threatAlerts else { return }
                for a in self.threatAlerts.check(flows, lists: lists) {
                    self.notifier?.show(.threat, title: a.title, body: a.body)
                }
            }
            client.onPastContacts = { [weak self] list, contacts in
                guard let self = self, self.prefs.threatAlerts else { return }
                let name = self.client.config.settings.listNames[list] ?? list
                let apps = Array(Set(contacts.map(\.app))).sorted()
                self.notifier?.show(
                    .threat, title: "Earlier connections to \"\(name)\"",
                    body: apps.prefix(3).joined(separator: ", ") + (apps.count > 3 ? " and others" : "")
                        + " connected to servers on this list in the last 7 days. See Blocking & threat lists.")
            }
            updates = UpdateCheck(prefs: prefs) { [weak self] v in
                self?.notifier?.show(
                    .update, title: "Informant \(v) is available", body: "Click to see what is new and how to update.")
            }
        }

        @objc private func openUpdatePage() { UpdateCheck.openPage() }

        // MARK: Menu bar

        /// Left click: the map. Right click or Control-click: the options.
        @objc private func iconClicked() {
            let e = NSApp.currentEvent
            let right = e?.type == .rightMouseUp || e?.modifierFlags.contains(.control) == true
            if right { showIconMenu() } else { toggleMap() }
        }

        private func showIconMenu() {
            closeMap()
            let menu = optionsMenu()
            menu.delegate = self
            // While the icon has a menu, a click opens that. menuDidClose removes it.
            statusItem.menu = menu
            statusItem.button?.performClick(nil)
        }

        func menuDidClose(_ menu: NSMenu) { statusItem.menu = nil }

        private func toggleMap() {
            if mapPanel != nil { return closeMap() }
            // The click that closed the map must not open it again.
            guard let button = statusItem.button, ProcessInfo.processInfo.systemUptime - mapClosed > 0.3 else {
                return
            }
            let view = MapPopover(
                client: client, prefs: prefs, geo: geo,
                openMap: { [weak self] in
                    self?.prefs.tab = .map
                    self?.openWindow()
                },
                showOptions: { [weak self] in
                    // Once the click is over, or the button would miss the next one.
                    RunLoop.main.perform {
                        self?.optionsMenu().popUp(positioning: nil, at: NSEvent.mouseLocation, in: nil)
                    }
                })
            let size = MapPopover.size(connections: prefs.popoverConnections)
            let m = MapPanel(view, size: size, under: button) { [weak self] in self?.mapDidClose() }
            mapPanel = m
            m.show(size: size)
            // After the value has changed: resizing draws the map, which would show the old one.
            mapSize = prefs.$popoverConnections.dropFirst().receive(on: RunLoop.main).sink { [weak m] on in
                m?.resize(to: MapPopover.size(connections: on))
            }
        }

        private func closeMap() { mapPanel?.close() }

        /// Lets go of the map, so that nothing runs while it is closed.
        private func mapDidClose() {
            mapClosed = ProcessInfo.processInfo.systemUptime
            mapSize = nil
            // Not while a click in it is still being handled.
            let closed = mapPanel
            mapPanel = nil
            DispatchQueue.main.async { withExtendedLifetime(closed) {} }
        }

        /// The right-click menu, also behind "Options" on the map.
        func optionsMenu() -> NSMenu {
            let menu = NSMenu()
            let c = client.config
            if let v = prefs.newVersion {
                menu.addItem(item("Informant \(v) is available…", #selector(openUpdatePage)))
                menu.addItem(.separator())
            }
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
                    c.panic ? "End promiscuous mode (filter again)" : "Promiscuous: allow all traffic",
                    #selector(togglePanic)))
            menu.addItem(
                item(
                    c.paranoid ? "End paranoid mode (unblock)" : "Paranoid: block all traffic, even allowed",
                    #selector(toggleParanoid)))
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
            let closed = c.settings.enforcement == .failClosed
            statusItem?.button?.image = HatIcon.image(
                c.panic ? .panic : c.paranoid ? .paranoid : closed ? .solid : .normal)
            statusItem?.button?.toolTip =
                (c.panic
                    ? "Informant: promiscuous mode, nothing is filtered."
                    : c.paranoid
                        ? "Informant: paranoid mode, everything is blocked."
                        : closed ? "Informant: fail-closed." : "Informant.")
                + " Click for the map, right-click for options."
        }

        @objc private func openSettings() {
            prefs.tab = .settings
            openWindow()
        }

        @objc func openWindow() {
            closeMap()
            if window == nil {
                let root = MainView(client: client, prefs: prefs, geo: geo)
                let w = NSWindow(
                    contentRect: NSRect(x: 0, y: 0, width: 1000, height: 640),
                    styleMask: [.titled, .closable, .resizable, .miniaturizable], backing: .buffered, defer: false)
                w.title = "Informant"
                w.isReleasedWhenClosed = false
                // The green button makes it a full-screen app of its own, like Safari.
                w.collectionBehavior = [.fullScreenPrimary]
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
            closeMap()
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
        @objc private func toggleParanoid() { client.send(.setParanoid(!client.config.paranoid)) }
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
            let panel = ClickPanel(
                contentRect: NSRect(x: 0, y: 0, width: 460, height: 280),
                styleMask: [.titled, .nonactivatingPanel, .utilityWindow], backing: .buffered, defer: false)
            panel.title = "Informant"
            panel.level = .floating
            panel.isFloatingPanel = true
            panel.hidesOnDeactivate = false
            panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
            panel.contentView = ClickHostingView(rootView: view)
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

    /// Country names, map shapes and the places of addresses, from the bundled
    /// Natural Earth and DB-IP data.
    final class GeoNames {
        let map: WorldMap?
        private let places: PlaceTable?
        /// Places already looked up. Main thread only.
        private var known: [IPAddress: MapPlace] = [:]

        /// Nil if the files are missing or damaged.
        private(set) lazy var detail: MapDetail? = {
            guard let d = GeoNames.resource("world-detail"), let s = GeoNames.resource("states"),
                let map = try? WorldMap(data: d), let states = try? StateMap(data: s)
            else { return nil }
            return MapDetail(map, states)
        }()

        init() {
            map = GeoNames.resource("world").flatMap { try? WorldMap(data: $0) }
            places = Bundle.main.url(forResource: "places", withExtension: "bin").flatMap {
                try? PlaceTable(path: $0.path)
            }
        }

        private static func resource(_ name: String) -> Data? {
            Bundle.main.url(forResource: name, withExtension: "bin").flatMap { try? Data(contentsOf: $0) }
        }

        func name(_ code: String) -> String {
            Locale.current.localizedString(forRegionCode: code) ?? map?.country(code)?.name ?? code
        }

        var allCodes: [String] {
            (map?.countries.map(\.code) ?? []).sorted { name($0) < name($1) }
        }

        /// The town of an address, or the middle of the country if only that is
        /// known. Safe on any thread.
        func locate(_ ip: IPAddress, country: String) -> MapPlace? {
            // The country decides what is blocked, so the map must not show another one.
            if let p = places?.place(ip), p.country == country { return p }
            return map?.country(country).map { MapPlace(country: country, lon: $0.labelLon, lat: $0.labelLat) }
        }

        /// The same, but remembers the answer. Main thread only.
        func place(_ ip: IPAddress, country: String) -> MapPlace? {
            if let p = known[ip], p.country == country { return p }
            if known.count > 20_000 { known.removeAll() }
            let p = locate(ip, country: country)
            known[ip] = p
            return p
        }

        func place(of e: FlowEvent) -> MapPlace? { e.country.flatMap { place(e.remote, country: $0) } }
    }
#endif
