#if os(macOS)
    import InformantCore
    import SwiftUI

    enum ConnectionFilter { case all, approved, blocked, unasked, listed }

    enum MainTab: Hashable { case connections, map, statistics, rules, blocklists, settings }

    struct MainView: View {
        /// Not observed: every page observes it, and redrawing them all for each
        /// connection would be slow and restart their timers.
        let client: DaemonClient
        @ObservedObject var prefs: Preferences
        let geo: GeoNames

        var body: some View {
            VStack(spacing: 0) {
                StatusBanner(client: client)
                UpdateBanner(prefs: prefs)
                if prefs.showWelcome { WelcomeCard(client: client) { prefs.showWelcome = false } }
                TabView(selection: $prefs.tab) {
                    ConnectionsView(client: client, prefs: prefs, geo: geo).tabItem { Text("Connections") }.tag(
                        MainTab.connections)
                    MapTab(client: client, prefs: prefs, geo: geo).tabItem { Text("Map") }.tag(MainTab.map)
                    StatisticsView(client: client, geo: geo).tabItem { Text("Statistics") }.tag(MainTab.statistics)
                    RulesView(client: client).tabItem { Text("Rules") }.tag(MainTab.rules)
                    BlocklistsView(client: client, geo: geo).tabItem { Text("Blocking & threat lists") }.tag(
                        MainTab.blocklists)
                    SettingsView(client: client, prefs: prefs).tabItem { Text("Settings") }.tag(MainTab.settings)
                }
                .padding(8)
            }
            .frame(minWidth: 820, minHeight: 520)
        }
    }

    /// Shown once, after the first install.
    struct WelcomeCard: View {
        @ObservedObject var client: DaemonClient
        let close: () -> Void

        var body: some View {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Image(nsImage: HatIcon.image(width: 30))
                    Text("Informant is running").font(.headline)
                }
                Text(
                    "Nothing is blocked yet. You can open this window from the hat icon in the menu bar. Should Informant ask you when an app connects somewhere new? Expect a lot of questions on the first day. You can change this in Settings."
                )
                .font(.callout).fixedSize(horizontal: false, vertical: true)
                HStack {
                    Button("Ask me", action: close)
                    Button("Just watch for now") { client.update { $0.mode = .silent } }
                    Text("Watching needs your password once, like every change that lowers protection.")
                        .font(.caption).foregroundColor(.secondary)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(12).background(Color.accentColor.opacity(0.12))
            // Stays open if the password was not given.
            .onChange(of: client.config.settings.mode) { if $0 == .silent { close() } }
        }
    }

    struct StatusBanner: View {
        @ObservedObject var client: DaemonClient

        var body: some View {
            VStack(spacing: 0) {
                if !client.connected {
                    banner(
                        "Not connected to Informant's background service. Trying again… If this stays, install Informant again.",
                        .red)
                } else if client.config.panic {
                    banner("Promiscuous mode: all filtering is off.", .orange)
                } else if client.config.paranoid {
                    banner("Paranoid mode: all traffic is blocked, even what you allowed.", .red)
                } else if let err = client.status?.pfError {
                    banner("Blocking unavailable: \(err)", .orange)
                }
                if let err = client.lastError {
                    HStack {
                        banner(err, .red)
                        Button("Dismiss") { client.lastError = nil }.padding(.trailing, 8)
                    }
                }
            }
        }

        private func banner(_ text: String, _ color: Color) -> some View {
            Text(text).font(.callout).frame(maxWidth: .infinity, alignment: .leading)
                .padding(8).background(color.opacity(0.18))
        }
    }

    struct UpdateBanner: View {
        @ObservedObject var prefs: Preferences

        var body: some View {
            if let v = prefs.newVersion {
                HStack {
                    Text("Informant \(v) is available.").font(.callout)
                    Spacer()
                    Button("See what's new") { UpdateCheck.openPage() }
                    Button("Skip this version") {
                        prefs.skippedVersion = v
                        prefs.newVersion = nil
                    }
                }
                .padding(8).background(Color.accentColor.opacity(0.12))
            }
        }
    }

    struct ConnectionsView: View {
        @ObservedObject var client: DaemonClient
        @ObservedObject var prefs: Preferences
        let geo: GeoNames
        @ViewState private var filter = ""
        @ViewState private var minutes = 0.0
        @ViewState private var country = ""
        @ViewState private var why = ""
        @ViewState private var sort = Sort.time
        @ViewState private var ascending = false

        enum Sort { case time, app, destination, country, reason, status }

        private var rows: [FlowEvent] {
            let f = filter.lowercased()
            let show = prefs.connectionFilter
            let since = minutes > 0 ? Date().addingTimeInterval(-minutes * 60) : .distantPast
            let found = client.flows.filter { e in
                e.time >= since && (country.isEmpty || e.country == country)
                    && (why.isEmpty || reason(e) == why)
                    && (show == .all || (show == .blocked && !e.verdict.allowed)
                        || (show == .approved && e.verdict.decision == .approved)
                        || (show == .unasked && e.verdict.decision == .unasked)
                        || (show == .listed && e.verdict.threatList != nil))
                    && (f.isEmpty || e.app.displayName.lowercased().contains(f) || (e.hostname ?? "").contains(f)
                        || e.remote.description.contains(f) || (e.country ?? "").lowercased() == f)
            }
            if sort == .time { return ascending ? found.reversed() : found }
            // Ties keep the newest first.
            let keyed = found.enumerated().map { ($0.offset, key($0.element)) }
            let order = keyed.sorted { a, b in
                let c = a.1.localizedStandardCompare(b.1)
                return c == .orderedSame ? a.0 < b.0 : (c == .orderedAscending) == ascending
            }
            return order.map { found[$0.0] }
        }

        private func key(_ e: FlowEvent) -> String {
            switch sort {
            case .time: return ""
            case .app: return e.app.displayName
            case .destination: return e.hostname ?? e.remote.description
            case .country: return e.country.map { geo.name($0) } ?? "~"
            case .reason: return reason(e)
            case .status: return e.state.rawValue
            }
        }

        var body: some View {
            let flows = client.flows
            let shown = rows
            return VStack(alignment: .leading) {
                HStack {
                    TextField("Filter by app, host, IP or country code", text: $filter)
                    Picker("Time", selection: $minutes) {
                        Text("Last 5 minutes").tag(5.0)
                        Text("Last hour").tag(60.0)
                        Text("Last 24 hours").tag(1440.0)
                        Text("Everything kept").tag(0.0)
                    }
                    .labelsHidden().frame(width: 140)
                    .help("Informant keeps the latest 5,000 connections here. The map uses the full history.")
                    Text("\(shown.count) shown").font(.caption).foregroundColor(.secondary)
                }
                HStack {
                    Picker("Show", selection: $prefs.connectionFilter) {
                        Text("Everything").tag(ConnectionFilter.all)
                        Text("Approved").tag(ConnectionFilter.approved)
                        Text("Blocked").tag(ConnectionFilter.blocked)
                        Text("No decision").tag(ConnectionFilter.unasked)
                        Text("On a threat list").tag(ConnectionFilter.listed)
                    }
                    .frame(width: 210)
                    Picker("Country", selection: $country) {
                        Text("All").tag("")
                        ForEach(Set(flows.compactMap(\.country)).sorted { geo.name($0) < geo.name($1) }, id: \.self) {
                            Text(geo.name($0)).tag($0)
                        }
                    }
                    .frame(width: 230)
                    Picker("Why", selection: $why) {
                        Text("All").tag("")
                        ForEach(Set(flows.map(reason)).sorted(), id: \.self) { Text($0).tag($0) }
                    }
                    .frame(width: 260)
                    Spacer()
                }
                // The titles are part of the list, so they line up with it, and
                // stay on top while it scrolls.
                ScrollView {
                    LazyVStack(spacing: 0, pinnedViews: [.sectionHeaders]) {
                        Section(header: titles) {
                            ForEach(shown.prefix(1000)) { e in
                                row(e)
                                Divider()
                            }
                        }
                    }
                }
            }
        }

        private var titles: some View {
            VStack(spacing: 0) {
                columns(
                    dot: title("", .time), app: title("App", .app), destination: title("Destination", .destination),
                    country: title("Country", .country), flag: EmptyView(), reason: title("Why", .reason),
                    state: title("Status", .status)
                )
                .font(.headline).padding(.vertical, 6)
                Divider()
            }
            .background(Color(NSColor.windowBackgroundColor))
        }

        /// A column title. Click to sort by it, and again to reverse.
        private func title(_ name: String, _ s: Sort) -> some View {
            Button(action: {
                if sort == s {
                    ascending.toggle()
                } else {
                    sort = s
                    ascending = s != .time
                }
            }) {
                HStack(spacing: 3) {
                    if name.isEmpty { Image(systemName: "clock") } else { Text(name).lineLimit(1) }
                    if sort == s && s != .time { Image(systemName: ascending ? "chevron.up" : "chevron.down") }
                }
            }
            .buttonStyle(PlainButtonStyle())
            .help(s == .time ? "Sort by time, newest first" : "Sort by \(name.lowercased())")
        }

        private func row(_ e: FlowEvent) -> some View {
            let d = e.verdict.decision
            return columns(
                dot: Circle().fill(prefs.mapColors.color(d).color)
                    .help(d == .approved ? "Approved" : d == .blocked ? "Blocked" : "No decision"),
                app: Text(e.app.displayName),
                destination: VStack(alignment: .leading, spacing: 1) {
                    Text(e.hostname ?? e.remote.description).lineLimit(1).truncationMode(.middle)
                    Text(verbatim: "\(e.remote.description):\(e.remotePort) \(e.proto.rawValue.uppercased())")
                        .font(.caption).foregroundColor(.secondary)
                },
                country: Text(e.country.map { geo.name($0) } ?? "—").font(.caption),
                flag: ThreatFlag(client: client, flow: e),
                reason: Text(reason(e)).font(.caption).foregroundColor(.secondary),
                state: Text(e.state.rawValue.capitalized).font(.caption)
            )
            .padding(.vertical, 4)
            .contentShape(Rectangle())
            .contextMenu { ConnectionMenu(client: client, flow: e) }
        }

        private func reason(_ e: FlowEvent) -> String {
            let names = client.config.settings.listNames
            if e.verdict.allowed, let id = e.verdict.flaggedBy { return "Flagged: \(names[id] ?? id)" }
            return e.verdict.reason.text(lists: names)
        }

        /// One layout for the titles and every row.
        private func columns<D: View, A: View, V: View, C: View, F: View, R: View, S: View>(
            dot: D, app: A, destination: V, country: C, flag: F, reason: R, state: S
        ) -> some View {
            HStack(spacing: 8) {
                dot.frame(width: 12, height: 8)
                app.lineLimit(1).frame(width: 150, alignment: .leading)
                destination.frame(maxWidth: .infinity, alignment: .leading)
                country.lineLimit(1).frame(width: 120, alignment: .leading)
                HStack(spacing: 4) {
                    flag
                    reason.lineLimit(1)
                }
                .frame(width: 190, alignment: .leading)
                state.lineLimit(1).frame(width: 80, alignment: .leading)
            }
            .padding(.horizontal, 8)
        }
    }

    struct BlocklistsView: View {
        @ObservedObject var client: DaemonClient
        let geo: GeoNames
        @ViewState private var countryFilter = ""

        var body: some View {
            HStack(alignment: .top, spacing: 16) {
                VStack(alignment: .leading) {
                    Text("Blocked countries").font(.headline)
                    Text(
                        "Traffic to and from these countries is dropped by the kernel. Your gateway, DNS and local network are always allowed."
                    )
                    .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                    HStack {
                        TextField("Search countries", text: $countryFilter)
                        Button("Unblock all") { setCountries([]) }
                            .disabled(client.config.settings.blockedCountries.isEmpty)
                    }
                    List(
                        geo.allCodes.filter {
                            countryFilter.isEmpty || geo.name($0).lowercased().contains(countryFilter.lowercased())
                        }, id: \.self
                    ) { code in
                        Toggle(
                            "\(geo.name(code)) (\(code))",
                            isOn: Binding(
                                get: { client.config.settings.blockedCountries.contains(code) },
                                set: { on in
                                    var s = Set(client.config.settings.blockedCountries)
                                    if on { s.insert(code) } else { s.remove(code) }
                                    setCountries(s)
                                }))
                    }
                    if let n = client.status?.countryEntries, n > 0 {
                        Text("\(n) network ranges loaded").font(.caption)
                    }
                }
                ThreatListsView(client: client)
            }
        }

        private func setCountries(_ s: Set<String>) { client.update { $0.blockedCountries = s.sorted() } }
    }

    struct UpdateSettings: View {
        @ObservedObject var prefs: Preferences
        @ViewState private var answer: String?
        @ViewState private var asking = false

        var body: some View {
            HStack {
                Toggle("Tell me when a new version is out", isOn: $prefs.checksForUpdates)
                Button("Check now", action: check).disabled(asking)
                if let a = answer { Text(a).font(.caption).foregroundColor(.secondary) }
            }
            Text(
                "Asks GitHub once a day for the newest version number. Nothing is installed by itself, and nothing about this Mac is sent."
            )
            .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
        }

        private func check() {
            asking = true
            answer = nil
            UpdateCheck.ask { result in
                asking = false
                switch result {
                case .success(let v?):
                    prefs.newVersion = v
                    answer = "Version \(v) is available."
                case .success(nil): answer = "You have the newest version, \(UpdateCheck.current)."
                case .failure(let e): answer = (e as? ValidationError)?.description ?? e.localizedDescription
                }
            }
        }
    }

    struct SettingsView: View {
        @ObservedObject var client: DaemonClient
        @ObservedObject var prefs: Preferences
        @ViewState private var advanced = false

        var body: some View {
            let s = client.config.settings
            ScrollView {
                VStack(alignment: .leading, spacing: 22) {
                    group("Appearance") {
                        row("Theme") {
                            Picker("Theme", selection: $prefs.theme) {
                                Text("Same as macOS").tag(AppTheme.system)
                                Text("Light").tag(AppTheme.light)
                                Text("Dark").tag(AppTheme.dark)
                            }
                            .pickerStyle(SegmentedPickerStyle())
                        }
                    }
                    group("Mode") {
                        row("When an app makes a new connection") {
                            Picker(
                                "When an app makes a new connection",
                                selection: Binding(get: { s.mode }, set: { m in client.update { $0.mode = m } })
                            ) {
                                Text("Ask me").tag(PromptMode.ask)
                                Text("Don't ask (monitor only)").tag(PromptMode.silent)
                            }
                        }
                        row("Enforcement") {
                            Picker(
                                "Enforcement",
                                selection: Binding(
                                    get: { s.enforcement }, set: { e in client.update { $0.enforcement = e } })
                            ) {
                                Text("Fail-open: block only what I block (default)").tag(Enforcement.failOpen)
                                Text("Fail-closed: block everything not allowed").tag(Enforcement.failClosed)
                            }
                        }
                        row("When you allow a destination, open it for") {
                            Picker(
                                "When you allow a destination, open it for",
                                selection: Binding(
                                    get: { s.approvalsPerApp }, set: { v in client.update { $0.approvalsPerApp = v } })
                            ) {
                                Text("Every app (default)").tag(false)
                                Text("Only the app that asked").tag(true)
                            }
                        }
                        Text(strictness(s)).font(.caption).foregroundColor(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    group("Popups start with") {
                        row("Applies to") {
                            Picker("Applies to", selection: $prefs.promptDefaults.scope) {
                                ForEach(PromptDefaults.scopes, id: \.self) { Text($0.defaultTitle).tag($0) }
                            }
                        }
                        row("Blocks apply to") {
                            Picker("Blocks apply to", selection: $prefs.promptDefaults.onlyThisApp) {
                                Text("Every app").tag(false)
                                Text("Only the app that asked").tag(true)
                            }
                        }
                        row("For") {
                            HStack {
                                Picker("For", selection: $prefs.promptDefaults.time) {
                                    ForEach(AnswerTime.allCases, id: \.self) { Text($0.title).tag($0) }
                                }
                                if prefs.promptDefaults.time == .custom {
                                    Stepper(value: $prefs.promptDefaults.customCount, in: 1...999) {
                                        Text(verbatim: "\(prefs.promptDefaults.customCount)")
                                    }
                                    .fixedSize()
                                    Picker("Unit", selection: $prefs.promptDefaults.customUnit) {
                                        ForEach(AnswerTime.Unit.allCases, id: \.self) { Text($0.title).tag($0) }
                                    }
                                    .fixedSize()
                                }
                            }
                        }
                        Text(
                            "Each popup still shows these and can change them before you answer. If a connection does not offer the choice, such as a website for an address without a name, the nearest one is used. Whether an allow covers every app is set under Mode."
                        )
                        .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                        Button("Reset") { prefs.promptDefaults = PromptDefaults() }
                            .disabled(prefs.promptDefaults == PromptDefaults())
                    }
                    group("Never block") {
                        Text(
                            "All off by default. Turn on what you use, especially a VPN before you choose fail-closed. Your router, DNS servers and the network you are on always stay reachable."
                        )
                        .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                        Toggle(
                            "Private networks (LAN, Tailscale 100.64/10, IPv6 ULA)",
                            isOn: Binding(
                                get: { s.allowPrivateNetworks },
                                set: { v in client.update { $0.allowPrivateNetworks = v } }
                            ))
                        ForEach(VPNPreset.allCases, id: \.self) { p in
                            Toggle(
                                "VPN: \(p.title)",
                                isOn: Binding(
                                    get: { s.vpnPresets.contains(p) },
                                    set: { on in
                                        client.update { st in
                                            if on {
                                                st.vpnPresets.append(p)
                                            } else {
                                                st.vpnPresets.removeAll { $0 == p }
                                            }
                                        }
                                    }))
                        }
                        Toggle(
                            "Everything inside VPN tunnels (utun/ipsec) in fail-closed mode",
                            isOn: Binding(
                                get: { s.allowVPNInterfaces }, set: { v in client.update { $0.allowVPNInterfaces = v } }
                            ))
                    }
                    group("Notifications and updates") {
                        Toggle("Notify me when an app contacts a server on a threat list", isOn: $prefs.threatAlerts)
                        if prefs.threatAlerts && prefs.notificationsOff {
                            Text(
                                "macOS is not showing them. Allow them in System Settings under Notifications, Informant."
                            )
                            .font(.caption).foregroundColor(.orange).fixedSize(horizontal: false, vertical: true)
                        }
                        UpdateSettings(prefs: prefs)
                    }
                    group("Export and import") {
                        BackupView(client: client, prefs: prefs)
                    }
                    DisclosureGroup(isExpanded: $advanced) {
                        LogExportView(history: client.history).padding(.top, 8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    } label: {
                        Text("Advanced").font(.headline)
                    }
                    group("Status") {
                        if let st = client.status {
                            Text(
                                "Daemon \(st.version) · monitor: \(st.monitor) · pf: \(st.pfActive ? "active" : "inactive")"
                            )
                            Text("DNS name capture: \(st.dnsHelperRunning ? "running" : "not running")")
                            if st.droppedEvents > 0 { Text("Dropped events: \(st.droppedEvents)") }
                        }
                        HStack {
                            Button("Uninstall Informant…") { uninstall() }
                            Button("Clear history and statistics") {
                                client.clearHistory()
                                client.send(.clearStatistics)
                            }
                            Text("Both stay on this Mac. History is kept for 7 days, statistics for 30.").font(.caption)
                                .foregroundColor(
                                    .secondary)
                        }
                    }
                }
                .padding().frame(maxWidth: .infinity, alignment: .leading)
            }
        }

        private func group<V: View>(_ title: String, @ViewBuilder _ content: () -> V) -> some View {
            VStack(alignment: .leading, spacing: 8) {
                Text(title).font(.headline)
                content()
            }
        }

        /// A label and its menu. A `Form` would line these up too, but it grows
        /// wider than the window when a text is long.
        private func row<V: View>(_ title: String, @ViewBuilder _ menu: () -> V) -> some View {
            HStack {
                Text(title).frame(width: 270, alignment: .leading)
                menu().labelsHidden().frame(maxWidth: 400)
            }
        }

        private func strictness(_ s: InformantCore.Settings) -> String {
            switch (s.approvalsPerApp, s.enforcement) {
            case (false, _):
                return "Once one app is allowed, others can use the same destination without asking."
            case (true, .failOpen):
                return
                    "Each app is asked about separately, but connects while you decide. For strict mode, choose fail-closed too."
            case (true, .failClosed):
                return
                    "Strict mode: nothing gets out until you allow it for that app. New connections can take about a second longer, even for allowed apps."
            }
        }

        /// Runs the root-owned uninstaller after the standard macOS admin prompt.
        private func uninstall() {
            let script =
                "do shell script quoted form of \"/Library/Application Support/Informant/uninstall.sh\" with administrator privileges"
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            p.arguments = ["-e", script]
            try? p.run()
        }
    }
#endif
