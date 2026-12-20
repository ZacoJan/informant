#if os(macOS)
    import AppKit
    import InformantCore
    import SwiftUI

    /// Renders every screen with sample data to PNG files, in light and dark
    /// mode, for checking the UI and for the README pictures.
    enum Renderer {
        static func renderAll(to dir: String) -> Int32 {
            let app = NSApplication.shared
            app.setActivationPolicy(.prohibited)
            try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)

            let geo = GeoNames()
            guard geo.map != nil else {
                FileHandle.standardError.write(Data("render: world map resource missing\n".utf8))
                return 1
            }
            let client = DaemonClient(preview: true)
            let sample = Sample()
            client.loadPreview(
                status: sample.status, config: sample.config, flows: sample.flows,
                prompts: [sample.prompt], feeds: sample.feeds)
            client.history.record(sample.flows, lists: sample.config.settings.listNames)
            client.previewStatistics = sample.statistics
            client.previewLanes = sample.lanes
            let prefs = Preferences(store: nil)
            prefs.homeCountry = "CH"
            let countryPrefs = Preferences(store: nil)
            countryPrefs.homeCountry = "CH"
            countryPrefs.mapColors.set(HexColor(hex: "#257de0")!, .outbound, country: "GB")
            countryPrefs.mapColors.set(HexColor(hex: "#ee8412")!, .outbound, country: "CN")
            let offline = DaemonClient(preview: true)
            offline.loadPreview(status: nil, config: Config(), flows: [], prompts: [], feeds: [], connected: false)

            let screens: [(String, AnyView, NSSize)] = [
                (
                    "main-connections", AnyView(MainView(client: client, prefs: prefs, geo: geo)),
                    NSSize(width: 1000, height: 640)
                ),
                (
                    "connections", AnyView(ConnectionsView(client: client, prefs: prefs, geo: geo).padding()),
                    NSSize(width: 1000, height: 560)
                ),
                (
                    "map", AnyView(MapTab(client: client, prefs: prefs, geo: geo, initialSelection: "US")),
                    NSSize(width: 1000, height: 560)
                ),
                (
                    "statistics", AnyView(StatisticsView(client: client, geo: geo)),
                    NSSize(width: 1000, height: 900)
                ),
                ("rules", AnyView(RulesView(client: client).padding()), NSSize(width: 1000, height: 400)),
                (
                    "blocklists", AnyView(BlocklistsView(client: client, geo: geo).padding()),
                    NSSize(width: 1000, height: 560)
                ),
                ("settings", AnyView(SettingsView(client: client, prefs: prefs)), NSSize(width: 1000, height: 900)),
                (
                    "prompt",
                    AnyView(
                        PromptView(prompt: sample.prompt, countryName: geo.name("NL"), queued: 2, armDelay: 0) { _ in }),
                    NSSize(width: 440, height: 300)
                ),
                (
                    "prompt-held",
                    AnyView(PromptView(prompt: sample.heldPrompt, countryName: nil, queued: 0, armDelay: 0) { _ in }),
                    NSSize(width: 440, height: 300)
                ),
                (
                    "disconnected", AnyView(MainView(client: offline, prefs: prefs, geo: geo)),
                    NSSize(width: 1000, height: 640)
                ),
            ]
            var banners = Sample().config
            banners.panic = true
            let panicClient = DaemonClient(preview: true)
            panicClient.loadPreview(
                status: sample.status, config: banners, flows: sample.flows, prompts: [], feeds: sample.feeds)
            panicClient.lastError = "Administrator authorization was not granted."
            let strictClient = DaemonClient(preview: true)
            var strict = sample.config
            strict.settings.enforcement = .failClosed
            strict.settings.approvalsPerApp = true
            strictClient.loadPreview(status: sample.status, config: strict, flows: [], prompts: [], feeds: [])
            let pfErrorClient = DaemonClient(preview: true)
            var broken = sample.status
            broken.pfError =
                "pf main ruleset was replaced by other software; blocking is unavailable (monitoring still works)"
            pfErrorClient.loadPreview(status: broken, config: sample.config, flows: [], prompts: [], feeds: [])
            let extra: [(String, AnyView, NSSize)] = [
                ("banner-panic", AnyView(StatusBanner(client: panicClient)), NSSize(width: 1000, height: 90)),
                (
                    "settings-strict", AnyView(SettingsView(client: strictClient, prefs: prefs)),
                    NSSize(width: 1000, height: 900)
                ),
                ("welcome", AnyView(WelcomeCard(client: client) {}), NSSize(width: 1000, height: 130)),
                ("banner-pf-error", AnyView(StatusBanner(client: pfErrorClient)), NSSize(width: 1000, height: 50)),
                (
                    "map-no-selection",
                    AnyView(MapTab(client: client, prefs: prefs, geo: geo, initialPanel: nil)),
                    NSSize(width: 1000, height: 560)
                ),
                (
                    "map-country-colours",
                    AnyView(MapTab(client: client, prefs: countryPrefs, geo: geo, initialPanel: .options)),
                    NSSize(width: 1000, height: 640)
                ),
                (
                    "map-connections",
                    AnyView(MapTab(client: client, prefs: prefs, geo: geo)),
                    NSSize(width: 1000, height: 640)
                ),
                (
                    "map-zoomed",
                    AnyView(MapTab(client: client, prefs: prefs, geo: geo, initialZoom: (8, -85, 39))),
                    NSSize(width: 1000, height: 640)
                ),
            ]
            let queue = PromptQueue()
            for p in sample.queue { queue.add(p) }
            queue.expanded = true
            let center = PromptCenterView(queue: queue, countryName: { geo.name($0) }, armDelay: 0) { _, _ in }
            var rangeDraft = RuleDraft()
            rangeDraft.kind = .range
            rangeDraft.text = "210.0.0.0/18"
            rangeDraft.app = Sample.curl.identity
            let apps = [
                (identity: Sample.curl.identity, name: "curl"), (identity: Sample.slack.identity, name: "Slack"),
            ]
            var appDraft = RuleDraft()
            appDraft.kind = .everything
            appDraft.app = Sample.slack.identity
            var backup = Backup()
            backup.settings = strictClient.config.settings
            backup.rules = sample.config.rules
            let pending = PendingImport(file: "Informant everything.json", backup: backup)
            let listPrefs = Preferences(store: nil)
            listPrefs.popoverConnections = true
            func popover(_ p: Preferences) -> (AnyView, NSSize) {
                (
                    AnyView(MapPopover(client: client, prefs: p, geo: geo, openMap: {}, showOptions: {})),
                    MapPopover.size(connections: p.popoverConnections)
                )
            }
            let more: [(String, AnyView, NSSize)] = [
                ("prompt-list", AnyView(center), NSSize(width: 460, height: 560)),
                (
                    "rule-editor", AnyView(RuleEditor(draft: rangeDraft, apps: apps, save: { _, _ in }, cancel: {})),
                    NSSize(width: 520, height: 470)
                ),
                (
                    "rule-editor-website",
                    AnyView(RuleEditor(draft: RuleDraft(), apps: apps, save: { _, _ in }, cancel: {})),
                    NSSize(width: 520, height: 380)
                ),
                (
                    "rule-editor-app",
                    AnyView(RuleEditor(draft: appDraft, apps: apps, save: { _, _ in }, cancel: {})),
                    NSSize(width: 520, height: 380)
                ),
                ("add-list", AnyView(AddListSheet(client: client) {}), NSSize(width: 520, height: 500)),
                (
                    "list-entries",
                    AnyView(
                        EntriesSheet(
                            client: client, list: sample.config.settings.customFeeds[0],
                            content: FeedParser.parse(
                                "45.9.148.1 # until 2099-01-31 SSH attacks on the honeypot\n45.9.149.0/24\nevil.example # until 2020-01-01 old campaign"
                            )
                        ) {}), NSSize(width: 640, height: 470)
                ),
                (
                    "past-contacts",
                    AnyView(
                        PastContactsSheet(
                            list: "My honeypot",
                            contacts: [
                                PastContact(
                                    app: "Slack", appID: Sample.slack.identity,
                                    address: SeenAddress(ip: IPAddress("45.9.148.1")!, host: "evil.example"),
                                    last: Date(timeIntervalSince1970: 1_765_800_000), count: 4)
                            ]
                        ) {}), NSSize(width: 600, height: 460)
                ),
                (
                    "import", AnyView(ImportSheet(client: client, prefs: prefs, pending: pending) {}),
                    NSSize(width: 500, height: 420)
                ),
                ("menu-map", popover(prefs).0, popover(prefs).1),
                ("menu-map-connections", popover(listPrefs).0, popover(listPrefs).1),
            ]
            let allScreens = screens + extra + more
            var failures = 0
            for appearance in [NSAppearance.Name.aqua, .darkAqua] {
                for (name, view, size) in allScreens {
                    let suffix = appearance == .aqua ? "light" : "dark"
                    let path = "\(dir)/\(name)-\(suffix).png"
                    if !render(view, size: size, appearance: appearance, to: path) {
                        FileHandle.standardError.write(Data("render: \(name) failed\n".utf8))
                        failures += 1
                    }
                }
            }
            for (name, alert) in [
                ("alert-fail-closed", AppDelegate.failClosedAlert()),
                ("alert-confirm", AppDelegate.confirmAlert(deadline: Date().addingTimeInterval(60))),
            ] {
                alert.layout()
                guard let view = alert.window.contentView else { failures += 1; continue }
                if !renderView(view, to: "\(dir)/\(name).png") { failures += 1 }
            }
            // Menus cannot be drawn offscreen, so save the status menu as text.
            // Kept until the menu is read, as its items point back to it.
            let delegate = AppDelegate(client: client)
            let items = withExtendedLifetime(delegate) {
                delegate.optionsMenu().items.map {
                    $0.isSeparatorItem ? "----" : ($0.state == .on ? "[x] " : "    ") + $0.title
                }
            }
            try? items.joined(separator: "\n").write(
                toFile: "\(dir)/status-menu.txt", atomically: true, encoding: .utf8)
            print("rendered \(allScreens.count * 2 + 2 - failures) screens to \(dir)")
            return failures == 0 ? 0 : 1
        }

        private static func renderView(_ view: NSView, to path: String) -> Bool {
            view.layoutSubtreeIfNeeded()
            guard let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return false }
            view.cacheDisplay(in: view.bounds, to: rep)
            guard let png = rep.representation(using: .png, properties: [:]) else { return false }
            return FileManager.default.createFile(atPath: path, contents: png)
        }

        private static func render(_ view: AnyView, size: NSSize, appearance: NSAppearance.Name, to path: String)
            -> Bool
        {
            let window = NSWindow(
                contentRect: NSRect(origin: NSPoint(x: -4000, y: -4000), size: size),
                styleMask: [.titled], backing: .buffered, defer: false)
            window.appearance = NSAppearance(named: appearance)
            // Draw the window background, or dark mode text is white on transparent.
            let host = NSHostingView(
                rootView: view.frame(width: size.width, height: size.height)
                    .background(Color(NSColor.windowBackgroundColor)))
            host.frame = NSRect(origin: .zero, size: size)
            window.contentView = host
            window.orderFrontRegardless()
            // Give SwiftUI time to lay out and load data.
            RunLoop.main.run(until: Date().addingTimeInterval(1.5))
            host.layoutSubtreeIfNeeded()
            host.display()
            guard let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { return false }
            host.cacheDisplay(in: host.bounds, to: rep)
            window.orderOut(nil)
            guard let png = rep.representation(using: .png, properties: [:]) else { return false }
            return FileManager.default.createFile(atPath: path, contents: png)
        }

        /// Sample data covering the main visual states.
        struct Sample {
            let status = DaemonStatus(
                version: "0.2.2", monitor: "NetworkStatistics", pfActive: true, pfError: nil,
                failClosedRevertDeadline: nil, dnsHelperRunning: true, droppedEvents: 0,
                countryEntries: 14_210, feedEntries: 1_342, dnsNames: 812)
            var config: Config {
                var c = Config()
                c.settings.blockedCountries = ["KP", "RU"]
                c.rules = [
                    Rule(
                        action: .block, target: .domain("doubleclick.net"), appIdentity: "apple:com.apple.Safari",
                        created: Date(timeIntervalSince1970: 1_765_000_000)),
                    Rule(
                        action: .block, target: .any, appIdentity: Sample.slack.identity, appName: "Slack",
                        appOnly: true, created: Date(timeIntervalSince1970: 1_765_000_000)),
                    Rule(
                        action: .allow, target: .network(CIDR("10.0.0.1")!), appIdentity: Sample.slack.identity,
                        appName: "Slack", appOnly: true, created: Date(timeIntervalSince1970: 1_765_000_001)),
                    Rule(
                        action: .allow, target: .domain("github.com"),
                        created: Date(timeIntervalSince1970: 1_765_100_000)),
                    Rule(
                        action: .block, target: .network(CIDR("203.0.113.0/24")!),
                        created: Date(timeIntervalSince1970: 1_765_200_000)),
                ]
                c.settings.customFeeds = [
                    FeedSource(importedAs: "My honeypot", info: "Imported. Never changes by itself.")
                ]
                c.settings.enabledFeeds = ["c2intel", "spamhaus-asndrop", "spamhaus-drop"]
                c.settings.flagOnly = ["c2intel"]
                c.settings.blockedASNs = [64495]
                return c
            }
            let feeds = [
                FeedStatus(
                    id: "c2intel", lastUpdated: Date(timeIntervalSince1970: 1_765_800_000), entries: 204, error: nil),
                FeedStatus(
                    id: "spamhaus-asndrop", lastUpdated: Date(timeIntervalSince1970: 1_765_800_000), entries: 497,
                    error: nil, networks: 497),
                FeedStatus(
                    id: "AS64495", lastUpdated: Date(timeIntervalSince1970: 1_765_800_000), entries: 12, error: nil,
                    name: "EXAMPLE-AS Example Hosting"),
                FeedStatus(
                    id: "feodo", lastUpdated: Date(timeIntervalSince1970: 1_765_800_000), entries: 342, error: nil),
                FeedStatus(
                    id: "spamhaus-drop", lastUpdated: Date(timeIntervalSince1970: 1_765_800_000), entries: 1_000,
                    error: "update refused, keeping previous list: feed grew from 1000 to 9000 entries at once"),
            ]

            private static func app(_ name: String, _ path: String, _ id: String, team: String?) -> AppInfo {
                AppInfo(
                    identity: team.map { "\($0):\(id)" } ?? "apple:\(id)", displayName: name, path: path,
                    teamID: team, signed: true, pid: 400 + Int32(name.count))
            }

            static let safari = app(
                "Safari", "/Applications/Safari.app/Contents/MacOS/Safari", "com.apple.Safari", team: nil)
            static let slack = app(
                "Slack", "/Applications/Slack.app/Contents/MacOS/Slack", "com.tinyspeck.slackmacgap", team: "BQR82RBBHL"
            )
            static let curl = AppInfo(
                identity: "apple:com.apple.curl", displayName: "curl", path: "/usr/bin/curl",
                teamID: nil, signed: true, pid: 9001)

            var flows: [FlowEvent] {
                let now = Date()
                let rows: [(AppInfo, String, String?, String?, UInt16, FlowState, Verdict)] = [
                    (
                        Sample.safari, "17.253.144.10", "www.apple.com", "US", 443, .established,
                        Verdict(allowed: true, reason: .defaultAllow)
                    ),
                    (
                        Sample.safari, "151.101.1.69", "news.ycombinator.com", "US", 443, .established,
                        Verdict(allowed: true, reason: .defaultAllow)
                    ),
                    (
                        Sample.safari, "142.250.74.46", "ad.doubleclick.net", "SE", 443, .connecting,
                        Verdict(allowed: false, reason: .blockRule(UUID()))
                    ),
                    (
                        Sample.slack, "52.29.10.7", "wss-primary.slack.com", "DE", 443, .established,
                        Verdict(allowed: true, reason: .defaultAllow)
                    ),
                    (
                        Sample.slack, "140.82.112.3", "github.com", "US", 443, .closed,
                        Verdict(allowed: true, reason: .allowRule(UUID()))
                    ),
                    (
                        Sample.curl, "77.88.55.60", "yandex.ru", "RU", 443, .connecting,
                        Verdict(allowed: false, reason: .country("RU"))
                    ),
                    (
                        Sample.curl, "185.199.108.133", "raw.githubusercontent.com", "NL", 443, .established,
                        Verdict(allowed: true, reason: .defaultAllow, flaggedBy: "c2intel")
                    ),
                    (
                        Sample.curl, "45.155.205.233", nil, "NL", 8080, .connecting,
                        Verdict(allowed: false, reason: .feed("feodo"))
                    ),
                    (
                        Sample.safari, "1.1.1.1", "one.one.one.one", "AU", 443, .established,
                        Verdict(allowed: true, reason: .defaultAllow)
                    ),
                    (
                        Sample.slack, "13.248.212.111", "slack.com", "JP", 443, .established,
                        Verdict(allowed: true, reason: .defaultAllow)
                    ),
                    (
                        Sample.safari, "200.147.67.142", "uol.com.br", "BR", 443, .established,
                        Verdict(allowed: true, reason: .defaultAllow)
                    ),
                    (
                        Sample.safari, "192.168.1.1", nil, nil, 53, .established,
                        Verdict(allowed: true, reason: .essential)
                    ),
                ]
                return rows.enumerated().map { i, r in
                    FlowEvent(
                        id: UInt64(i + 1), time: now.addingTimeInterval(Double(-i * 7)), app: r.0, proto: .tcp,
                        localPort: UInt16(50000 + i), remote: IPAddress(r.1)!, remotePort: r.4, hostname: r.2,
                        country: r.3, state: r.5, bytesIn: UInt64(1000 * (i + 1) * (i + 3)),
                        bytesOut: UInt64(400 * (i + 1)),
                        verdict: r.6)
                }
            }

            /// A week of made-up traffic with a daytime peak.
            var statistics: StatsSummary {
                var s = TrafficStats()
                let rows: [(AppInfo, String, UInt16, TransportProtocol, UInt64)] = [
                    (Sample.safari, "US", 443, .tcp, 900), (Sample.safari, "US", 443, .udp, 420),
                    (Sample.slack, "DE", 443, .tcp, 260), (Sample.curl, "NL", 80, .tcp, 90),
                    (Sample.slack, "JP", 3478, .udp, 70), (Sample.curl, "LAN", 22, .tcp, 40),
                    (Sample.safari, "BR", 443, .tcp, 25), (Sample.safari, "FR", 443, .tcp, 18),
                    (Sample.slack, "GB", 443, .tcp, 12), (Sample.curl, "AU", 53, .udp, 3),
                ]
                let start = Calendar.current.startOfDay(for: Date())
                for h in 0..<168 {
                    let busy = UInt64(
                        [1, 1, 1, 1, 1, 2, 4, 9, 14, 18, 20, 17, 13, 16, 19, 21, 18, 14, 11, 12, 15, 9, 4, 2][h % 24])
                    for r in rows {
                        s.record(
                            app: r.0, place: r.1, port: r.2, proto: r.3,
                            TrafficCounter(
                                connections: Int(busy), blocked: r.1 == "AU" ? 1 : 0, bytesIn: r.4 * busy * 9_000,
                                bytesOut: r.4 * busy * 800),
                            at: start.addingTimeInterval(Double(h - 144) * 3600))
                    }
                }
                return s.summary(hours: 168)
            }

            /// Arrows caught in flight.
            var lanes: [LiveLanes.Lane] {
                let ashburn = MapPlace(country: "US", state: "Virginia", town: "Ashburn", lon: -77.5, lat: 39.0)
                let frankfurt = MapPlace(country: "DE", state: "Hesse", town: "Frankfurt", lon: 8.7, lat: 50.1)
                let tokyo = MapPlace(country: "JP", state: "Tokyo", town: "Tokyo", lon: 139.7, lat: 35.7)
                let china = MapPlace(country: "CN", lon: 106.3, lat: 32.5)
                let saoPaulo = MapPlace(country: "BR", state: "São Paulo", town: "São Paulo", lon: -46.6, lat: -23.5)
                let moscow = MapPlace(country: "RU", state: "Moscow", town: "Moscow", lon: 37.6, lat: 55.8)
                let rows: [(MapPlace, TrafficDirection, Decision, Double, Double?)] = [
                    (ashburn, .inbound, .approved, 7, 0.55), (ashburn, .outbound, .approved, 3, 0.35),
                    (frankfurt, .inbound, .unasked, 4, 0.8), (tokyo, .outbound, .approved, 2, 0.6),
                    (china, .inbound, .unasked, 3, 0.4), (china, .outbound, .unasked, 5, 0.7),
                    (saoPaulo, .inbound, .unasked, 2, nil), (moscow, .outbound, .blocked, 2.5, 0.9),
                ]
                return rows.map {
                    LiveLanes.Lane(
                        key: LiveLanes.Key(place: $0.0, direction: $0.1, decision: $0.2), width: $0.3, opacity: 1,
                        progress: $0.4)
                }
            }

            /// Several waiting prompts from two apps, for the list view.
            var queue: [PromptRequest] {
                [prompt, heldPrompt]
                    + ["api.github.com", "objects.githubusercontent.com", "codeload.github.com"].map {
                        PromptRequest(
                            app: Sample.curl, remote: IPAddress("140.82.112.6")!, remotePort: 443, proto: .tcp,
                            hostname: $0, country: "US", held: false)
                    }
                    + [
                        PromptRequest(
                            app: Sample.slack, remote: IPAddress("3.120.0.17")!, remotePort: 443, proto: .tcp,
                            hostname: "edgeapi.slack.com", country: "DE", held: false)
                    ]
            }

            let prompt = PromptRequest(
                app: Sample.curl, remote: IPAddress("185.199.108.133")!, remotePort: 443, proto: .tcp,
                hostname: "raw.githubusercontent.com", country: "NL", held: false)
            let heldPrompt = PromptRequest(
                app: Sample.slack, remote: IPAddress("2a00:1450:4001:82b::200e")!, remotePort: 443,
                proto: .udp, hostname: nil, country: nil, held: true)
        }
    }
#endif
