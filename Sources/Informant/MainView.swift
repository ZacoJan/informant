#if os(macOS)
    import InformantCore
    import SwiftUI

    struct MainView: View {
        @ObservedObject var client: DaemonClient
        let geo: GeoNames

        var body: some View {
            VStack(spacing: 0) {
                StatusBanner(client: client)
                TabView {
                    ConnectionsView(client: client, geo: geo).tabItem { Text("Connections") }
                    MapTab(client: client, geo: geo).tabItem { Text("Map") }
                    RulesView(client: client).tabItem { Text("Rules") }
                    BlocklistsView(client: client, geo: geo).tabItem { Text("Blocklists") }
                    SettingsView(client: client).tabItem { Text("Settings") }
                }
                .padding(8)
            }
            .frame(minWidth: 820, minHeight: 520)
        }
    }

    struct StatusBanner: View {
        @ObservedObject var client: DaemonClient

        var body: some View {
            VStack(spacing: 0) {
                if !client.connected {
                    banner("Not connected to informantd. Is it installed? Run scripts/install.sh.", .red)
                } else if client.config.panic {
                    banner("Panic mode: all filtering is off.", .orange)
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

    struct ConnectionsView: View {
        @ObservedObject var client: DaemonClient
        let geo: GeoNames
        @State private var filter = ""
        @State private var onlyBlocked = false

        private var rows: [FlowEvent] {
            let f = filter.lowercased()
            return client.flows.filter { e in
                (!onlyBlocked || !e.verdict.allowed)
                    && (f.isEmpty || e.app.displayName.lowercased().contains(f) || (e.hostname ?? "").contains(f)
                        || e.remote.description.contains(f) || (e.country ?? "").lowercased() == f)
            }
        }

        var body: some View {
            VStack(alignment: .leading) {
                HStack {
                    TextField("Filter by app, host, IP or country code", text: $filter)
                    Toggle("Blocked only", isOn: $onlyBlocked)
                    Text("\(rows.count) shown").font(.caption).foregroundColor(.secondary)
                }
                List(rows.prefix(1000)) { e in
                    HStack(spacing: 8) {
                        Circle().fill(e.verdict.allowed ? Color.green : Color.red).frame(width: 8, height: 8)
                        Text(e.app.displayName).frame(width: 150, alignment: .leading).lineLimit(1)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(e.hostname ?? e.remote.description).lineLimit(1).truncationMode(.middle)
                            Text(verbatim: "\(e.remote.description):\(e.remotePort) \(e.proto.rawValue.uppercased())")
                                .font(.caption).foregroundColor(.secondary)
                        }
                        Spacer()
                        Text(e.country.map { geo.name($0) } ?? "—").font(.caption).frame(
                            width: 110, alignment: .trailing)
                        Text(e.verdict.reason.label).font(.caption).foregroundColor(.secondary).frame(
                            width: 160, alignment: .trailing)
                        Text(e.state.rawValue).font(.caption).frame(width: 80, alignment: .trailing)
                    }
                    .contextMenu {
                        Button("Block \(e.hostname ?? e.remote.description)") {
                            let target: RuleTarget = e.hostname.map { .domain($0) } ?? .network(CIDR(host: e.remote))
                            client.send(.addRule(Rule(action: .block, target: target, appIdentity: e.app.identity)))
                        }
                        Button("Block IP \(e.remote.description)") {
                            client.send(
                                .addRule(
                                    Rule(
                                        action: .block, target: .network(CIDR(host: e.remote)),
                                        appIdentity: e.app.identity)))
                        }
                        Button("Allow \(e.hostname ?? e.remote.description)") {
                            let target: RuleTarget = e.hostname.map { .domain($0) } ?? .network(CIDR(host: e.remote))
                            client.send(.addRule(Rule(action: .allow, target: target, appIdentity: e.app.identity)))
                        }
                    }
                }
            }
        }
    }

    struct RulesView: View {
        @ObservedObject var client: DaemonClient
        @State private var newTarget = ""
        @State private var newAction = RuleAction.block

        var body: some View {
            VStack(alignment: .leading) {
                HStack {
                    Picker("", selection: $newAction) {
                        Text("Block").tag(RuleAction.block)
                        Text("Allow").tag(RuleAction.allow)
                    }.frame(width: 100)
                    TextField("domain, IP or CIDR (e.g. example.com, 203.0.113.0/24)", text: $newTarget)
                    Button("Add") { add() }.disabled(newTarget.isEmpty)
                }
                List(client.config.rules.sorted { $0.created > $1.created }) { r in
                    HStack {
                        Text(r.action == .allow ? "Allow" : "Block")
                            .foregroundColor(r.action == .allow ? .green : .red).frame(width: 50, alignment: .leading)
                        Text(r.target.description).font(.system(.body, design: .monospaced))
                        Spacer()
                        Text(r.appIdentity.map { "from " + $0 } ?? "all apps").font(.caption).foregroundColor(
                            .secondary
                        ).lineLimit(1)
                        Button("Remove") { client.send(.removeRule(r.id)) }
                    }
                }
                Text(
                    "Rules apply to destinations for all apps. The app shown only stops that app from being asked again."
                )
                .font(.caption).foregroundColor(.secondary)
            }
        }

        private func add() {
            let text = newTarget.trimmingCharacters(in: .whitespaces)
            let target: RuleTarget
            if let c = CIDR(text) {
                target = .network(c)
            } else if let d = Domain.normalize(text) {
                target = .domain(d)
            } else {
                client.lastError = "Not a valid domain, IP address or CIDR: \(text)"
                return
            }
            client.send(.addRule(Rule(action: newAction, target: target)))
            newTarget = ""
        }
    }

    struct BlocklistsView: View {
        @ObservedObject var client: DaemonClient
        let geo: GeoNames
        @State private var countryFilter = ""

        var body: some View {
            HStack(alignment: .top, spacing: 16) {
                VStack(alignment: .leading) {
                    Text("Blocked countries").font(.headline)
                    Text(
                        "Traffic to and from these countries is dropped by the kernel. Your gateway, DNS and local network are always allowed."
                    )
                    .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                    HStack {
                        Button("Block Russia + North Korea") {
                            setCountries(Set(client.config.settings.blockedCountries).union(["RU", "KP"]))
                        }
                        Button("Clear") { setCountries([]) }
                    }
                    TextField("Search countries", text: $countryFilter)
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
                VStack(alignment: .leading) {
                    Text("Threat feeds").font(.headline)
                    Text(
                        "Off by default. When enabled, Informant downloads these public lists every 12 hours through a sandboxed, unprivileged helper. This is the only network traffic Informant itself makes."
                    )
                    .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                    List(client.config.settings.allFeeds) { feed in
                        VStack(alignment: .leading, spacing: 2) {
                            Toggle(
                                feed.name,
                                isOn: Binding(
                                    get: { client.config.settings.enabledFeeds.contains(feed.id) },
                                    set: { on in
                                        client.update { s in
                                            if on {
                                                s.enabledFeeds.append(feed.id)
                                            } else {
                                                s.enabledFeeds.removeAll { $0 == feed.id }
                                            }
                                        }
                                    }))
                            Text(feed.info).font(.caption).foregroundColor(.secondary)
                            if let st = client.feeds.first(where: { $0.id == feed.id }) {
                                Text(feedLine(st)).font(.caption2).foregroundColor(
                                    st.error == nil ? .secondary : .orange)
                            }
                        }
                    }
                    Button("Update enabled feeds now") { client.send(.refreshFeeds) }
                }
            }
        }

        private func setCountries(_ s: Set<String>) { client.update { $0.blockedCountries = s.sorted() } }

        private func feedLine(_ s: FeedStatus) -> String {
            var parts = ["\(s.entries) entries"]
            if let d = s.lastUpdated {
                parts.append("updated " + DateFormatter.localizedString(from: d, dateStyle: .short, timeStyle: .short))
            }
            if let e = s.error { parts.append(e) }
            return parts.joined(separator: " · ")
        }
    }

    struct SettingsView: View {
        @ObservedObject var client: DaemonClient

        var body: some View {
            let s = client.config.settings
            Form {
                Section(header: Text("Mode").font(.headline)) {
                    Picker(
                        "When an app makes a new connection",
                        selection: Binding(get: { s.mode }, set: { m in client.update { $0.mode = m } })
                    ) {
                        Text("Ask me").tag(PromptMode.ask)
                        Text("Don't ask (monitor only)").tag(PromptMode.silent)
                    }
                    Picker(
                        "Enforcement",
                        selection: Binding(get: { s.enforcement }, set: { e in client.update { $0.enforcement = e } })
                    ) {
                        Text("Fail-open: block only what I block (default)").tag(Enforcement.failOpen)
                        Text("Fail-closed: block everything not allowed").tag(Enforcement.failClosed)
                    }
                }
                Section(header: Text("Never block").font(.headline)) {
                    Toggle(
                        "Private networks (LAN, Tailscale 100.64/10, IPv6 ULA)",
                        isOn: Binding(
                            get: { s.allowPrivateNetworks }, set: { v in client.update { $0.allowPrivateNetworks = v } }
                        ))
                    ForEach(VPNPreset.allCases, id: \.self) { p in
                        Toggle(
                            "VPN: \(p.title)",
                            isOn: Binding(
                                get: { s.vpnPresets.contains(p) },
                                set: { on in
                                    client.update { st in
                                        if on { st.vpnPresets.append(p) } else { st.vpnPresets.removeAll { $0 == p } }
                                    }
                                }))
                    }
                    Toggle(
                        "Everything inside VPN tunnels (utun/ipsec) in fail-closed mode",
                        isOn: Binding(
                            get: { s.allowVPNInterfaces }, set: { v in client.update { $0.allowVPNInterfaces = v } }))
                }
                Section(header: Text("Status").font(.headline)) {
                    if let st = client.status {
                        Text(
                            "Daemon \(st.version) · monitor: \(st.monitor) · pf: \(st.pfActive ? "active" : "inactive")"
                        )
                        Text("DNS name capture: \(st.dnsHelperRunning ? "running" : "not running")")
                        if st.droppedEvents > 0 { Text("Dropped events: \(st.droppedEvents)") }
                    }
                    HStack {
                        Button("Uninstall Informant…") { uninstall() }
                        Button("Clear local history") { client.history.clear() }
                        Text("History stays on this Mac and is deleted after 7 days.").font(.caption).foregroundColor(
                            .secondary)
                    }
                }
            }
            .padding()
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
