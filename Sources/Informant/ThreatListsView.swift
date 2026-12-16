#if os(macOS)
    import AppKit
    import InformantCore
    import SwiftUI

    /// Threat feeds, the user's own lists, and networks blocked by number.
    struct ThreatListsView: View {
        @ObservedObject var client: DaemonClient
        @ViewState private var adding: ListDraft?
        @ViewState private var number = ""
        @ViewState private var problem: String?
        /// A network much of the internet depends on, waiting for a second click.
        @ViewState private var confirming: UInt32?

        var body: some View {
            VStack(alignment: .leading) {
                HStack {
                    Text("Lists").font(.headline)
                    Spacer()
                    Button("Add a list…") { adding = ListDraft() }
                    Button("Update now") { client.send(.refreshFeeds) }
                }
                Text(
                    "Known bad servers and networks, blocked for every app, plus lists of your own. All off by default. Lists you turn on are downloaded every 12 hours by a sandboxed helper. Your own allow rules and allow lists win over them."
                )
                .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                // The user's own lists come first.
                List(client.config.settings.customFeeds + FeedCatalog.builtIn) { feed in row(feed) }
                networks
            }
            .sheet(item: $adding) { _ in AddListSheet(client: client) { adding = nil } }
        }

        private func status(_ id: String) -> FeedStatus? { client.feeds.first { $0.id == id } }

        private func row(_ feed: FeedSource) -> some View {
            HStack(alignment: .top) {
                VStack(alignment: .leading, spacing: 2) {
                    Toggle(
                        feed.isAllowList ? "Allow: \(feed.name)" : feed.name,
                        isOn: Binding(
                            get: { client.config.settings.enabledFeeds.contains(feed.id) },
                            set: { on in
                                client.update { s in
                                    s.enabledFeeds.removeAll { $0 == feed.id }
                                    if on { s.enabledFeeds.append(feed.id) }
                                }
                            }))
                    Text(feed.info.isEmpty ? feed.url : feed.info).font(.caption).foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    if client.config.settings.enabledFeeds.contains(feed.id), let st = status(feed.id) {
                        Text(line(st)).font(.caption2).foregroundColor(st.error == nil ? .secondary : .orange)
                    }
                }
                if client.config.settings.customFeeds.contains(where: { $0.id == feed.id }) {
                    Spacer()
                    Button("Remove") {
                        client.update { s in
                            s.customFeeds.removeAll { $0.id == feed.id }
                            s.enabledFeeds.removeAll { $0 == feed.id }
                        }
                    }
                }
            }
        }

        private func line(_ s: FeedStatus) -> String {
            let asns = s.networks ?? 0
            var parts = [String]()
            if asns < s.entries || asns == 0 { parts.append("\(s.entries - asns) addresses or ranges") }
            if asns > 0 { parts.append(asns == 1 ? "1 whole network" : "\(asns) whole networks") }
            if let d = s.lastUpdated {
                parts.append("updated " + DateFormatter.localizedString(from: d, dateStyle: .short, timeStyle: .short))
            }
            if let e = s.error { parts.append(e) }
            return parts.joined(separator: " · ")
        }

        // MARK: Networks by number

        private var networks: some View {
            VStack(alignment: .leading, spacing: 6) {
                Text("Blocked networks").font(.headline)
                Text(
                    "Block everything one provider runs, by its network number (ASN). Your Mac downloads a public table once a week to find its addresses."
                )
                .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                let blocked = client.config.settings.blockedASNs
                if !blocked.isEmpty {
                    List(blocked, id: \.self) { n in
                        HStack {
                            Text(verbatim: "AS\(n)").bold()
                            Text(detail(n)).font(.caption).foregroundColor(.secondary).lineLimit(1)
                            Spacer()
                            Button("Unblock") { client.update { $0.blockedASNs.removeAll { $0 == n } } }
                        }
                    }
                    .frame(height: CGFloat(min(blocked.count, 4)) * 30 + 12)
                }
                HStack {
                    TextField("Network number, for example AS64495", text: $number).frame(maxWidth: 260)
                    if let n = confirming {
                        Button("Block \(ASN.shared[n] ?? "it") anyway") { block(n) }
                        Button("Cancel") { reset() }
                    } else {
                        Button("Block") { submit() }.disabled(number.isEmpty)
                    }
                }
                if let p = problem {
                    Text(p).font(.caption).foregroundColor(.orange).fixedSize(horizontal: false, vertical: true)
                }
            }
            .onChange(of: number) { _ in
                confirming = nil
                problem = nil
            }
        }

        private func detail(_ n: UInt32) -> String {
            guard let s = status("AS\(n)") else { return "" }
            if let e = s.error { return e }
            guard let name = s.name else { return "Looking up its addresses…" }
            return (name.isEmpty ? "Unknown name" : name) + " · "
                + (s.entries == 0 ? "no addresses in use" : "\(s.entries) ranges")
        }

        private func submit() {
            guard let n = ASN.parse(number.trimmingCharacters(in: .whitespaces)) else {
                problem = "Enter a public network number such as AS64495."
                return
            }
            if let owner = ASN.shared[n] {
                problem =
                    "AS\(n) belongs to \(owner). Many unrelated websites and apps run there and would stop working."
                confirming = n
            } else {
                block(n)
            }
        }

        private func block(_ n: UInt32) {
            client.update { if !$0.blockedASNs.contains(n) { $0.blockedASNs.append(n) } }
            number = ""
            reset()
        }

        private func reset() {
            confirming = nil
            problem = nil
        }
    }

    struct ListDraft: Identifiable { let id = UUID() }

    /// Adds a list from a link, a file or pasted text.
    struct AddListSheet: View {
        @ObservedObject var client: DaemonClient
        let close: () -> Void
        @ViewState private var fromLink = false
        @ViewState private var allow = false
        @ViewState private var name = ""
        @ViewState private var link = ""
        @ViewState private var text = ""
        @ViewState private var pasted = FeedParseResult()
        @ViewState private var file: (name: String, list: FeedParseResult)?
        @ViewState private var problem: String?
        @ViewState private var reading = false

        private var found: FeedParseResult { file?.list ?? pasted }

        var body: some View {
            VStack(alignment: .leading, spacing: 10) {
                Text("Add a list of addresses").font(.headline)
                Picker("", selection: $fromLink) {
                    Text("File or text").tag(false)
                    Text("Website or link").tag(true)
                }
                .pickerStyle(SegmentedPickerStyle()).labelsHidden()
                Picker("", selection: $allow) {
                    Text("Block them").tag(false)
                    Text("Allow them").tag(true)
                }
                .pickerStyle(SegmentedPickerStyle()).labelsHidden()
                if allow {
                    Text(
                        "Opens these addresses for every app without asking, even if a country, network or threat list would block them. Your own block rules still win."
                            + (fromLink ? " Only use a site you trust: whoever runs it decides what gets through." : "")
                    )
                    .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                TextField("Name", text: $name)
                if fromLink {
                    TextField("https://example.com/addresses.txt", text: $link)
                    Text(
                        "A list, or any web page that shows IP addresses. Informant reads that one page every 12 hours and uses every address on it. Pages that need a sign-in, or that load their content later, don't work."
                    )
                    .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                } else {
                    HStack {
                        Button("Choose a file…", action: chooseFile).disabled(reading)
                        Text(file.map { "Using \($0.name)" } ?? "or paste below").font(.caption).foregroundColor(
                            .secondary)
                    }
                    TextEditor(text: $text).font(.system(.body, design: .monospaced)).frame(height: 150)
                    Text(summary).font(.caption).foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let p = problem {
                    Text(p).font(.caption).foregroundColor(.orange).fixedSize(horizontal: false, vertical: true)
                }
                HStack {
                    Spacer()
                    Button("Cancel", action: close).keyboardShortcut(.cancelAction)
                    Button(allow ? "Add and allow" : "Add and block", action: add).keyboardShortcut(.defaultAction)
                        .disabled(fromLink ? link.isEmpty : found.count == 0 || reading)
                }
            }
            .padding(16).frame(width: 520)
            .onChange(of: text) { t in
                guard !t.isEmpty || file == nil else { return }
                problem = nil
                file = nil
                guard t.utf8.count <= FeedCatalog.maxDownloadBytes else {
                    pasted = FeedParseResult()
                    problem = "That is more than 5 MB of text."
                    return
                }
                pasted = FeedParser.read(t)
            }
        }

        private var summary: String {
            if found.count == 0 {
                if found.rejected > 0 {
                    return "Nothing here can be used. Private addresses such as 192.168.1.5 belong in the Rules tab."
                }
                return
                    "IP addresses, ranges and network numbers (AS64495), as plain text, CSV, JSON or STIX. Domain names and file hashes are not used."
            }
            var parts = [String]()
            if !found.entries.isEmpty { parts.append("\(found.entries.count) addresses or ranges") }
            if !found.asns.isEmpty { parts.append("\(found.asns.count) whole networks") }
            var s = "Found " + parts.joined(separator: " and ") + "."
            if found.rejected > 0 {
                s +=
                    " \(found.rejected) entries can't be used, such as private addresses or networks that much of the internet depends on."
            }
            return s
        }

        private func chooseFile() {
            let panel = NSOpenPanel()
            panel.canChooseDirectories = false
            panel.allowsMultipleSelection = false
            guard panel.runModal() == .OK, let url = panel.url else { return }
            reading = true
            problem = nil
            DispatchQueue.global(qos: .userInitiated).async {
                let result = Result { FeedParser.read(try ListSource.readFile(url.path)) }
                DispatchQueue.main.async {
                    reading = false
                    switch result {
                    case .failure(let e): problem = "\(e)"
                    case .success(let list) where list.count == 0:
                        problem = "No IP addresses or network numbers that can be used were found in that file."
                    case .success(let list):
                        text = ""
                        file = (url.lastPathComponent, list)
                        if name.isEmpty { name = url.deletingPathExtension().lastPathComponent }
                    }
                }
            }
        }

        private func add() {
            if fromLink {
                let address = link.trimmingCharacters(in: .whitespacesAndNewlines)
                let title = name.isEmpty ? URL(string: address)?.host ?? "My list" : name
                var feed = FeedSource(id: FeedSource.newID("link"), name: title, url: address, info: "")
                feed.isAllowList = allow
                do { _ = try feed.validated() } catch {
                    problem = "\(error)"
                    return
                }
                client.update { s in
                    s.customFeeds.append(feed)
                    s.enabledFeeds.append(feed.id)
                }
                close()
            } else {
                client.send(.importList(name: name, text: found.text, allow: allow)) { resp in
                    if case .error(let e) = resp { problem = e } else { close() }
                }
            }
        }
    }
#endif
