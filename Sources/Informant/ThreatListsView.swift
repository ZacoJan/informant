#if os(macOS)
    import AppKit
    import InformantCore
    import SwiftUI

    /// Threat feeds, the user's own lists, and networks blocked by number.
    struct ThreatListsView: View {
        @ObservedObject var client: DaemonClient
        @ViewState private var adding: ListDraft?
        @ViewState private var open: OpenList?
        @ViewState private var number = ""
        @ViewState private var problem: String?
        /// A network much of the internet depends on, waiting for a second click.
        @ViewState private var confirming: UInt32?

        var body: some View {
            VStack(alignment: .leading) {
                let own = client.config.settings.customFeeds
                HStack {
                    Text("Your own threat lists").font(.headline)
                    Spacer()
                    Button("Add your own list…") { adding = ListDraft() }
                }
                Text(
                    "Addresses and domains from your honeypot, your own research or a feed you trust. Paste them, choose a file, or give a link that is read again every 12 hours. Each list can block for every app, or only flag: matches get a flag in Connections and still go through."
                )
                .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                if own.isEmpty {
                    Text("None yet.").foregroundColor(.secondary).padding(.vertical, 4)
                } else {
                    List(own) { feed in row(feed) }.frame(height: CGFloat(min(own.count, 3)) * 66 + 12)
                }
                HStack {
                    Text("Ready-made threat lists").font(.headline)
                    Spacer()
                    Button("Update now") { client.send(.refreshFeeds) }
                }
                Text(
                    "Known bad servers and networks. All off by default. Lists you turn on are downloaded every 12 hours by a sandboxed helper. Your own allow rules and allow lists win over them."
                )
                .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                List(FeedCatalog.builtIn) { feed in row(feed) }
                networks.sheet(item: $open) { o in
                    if o.history {
                        PastContactsSheet(
                            list: o.feed.name, contacts: client.pastContacts[o.feed.id] ?? []
                        ) { open = nil }
                    } else {
                        EntriesSheet(client: client, list: o.feed) { open = nil }
                    }
                }
            }
            .sheet(item: $adding) { d in AddListSheet(client: client, target: d.target) { adding = nil } }
        }

        /// What a second sheet shows about one list.
        private struct OpenList: Identifiable {
            let feed: FeedSource
            let history: Bool
            var id: String { feed.id }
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
                    if let past = client.pastContacts[feed.id], !past.isEmpty {
                        HStack(spacing: 6) {
                            Text(
                                past.count == 1
                                    ? "Your Mac used 1 server on it in the last 7 days"
                                    : "Your Mac used \(past.count) servers on it in the last 7 days"
                            )
                            .font(.caption2).foregroundColor(.orange)
                            Button("Show") { open = OpenList(feed: feed, history: true) }.controlSize(.small)
                        }
                    }
                }
                if client.config.settings.enabledFeeds.contains(feed.id), !feed.isAllowList {
                    Spacer()
                    Picker(
                        "What this list does",
                        selection: Binding(
                            get: { client.config.settings.use(of: feed.id) },
                            set: { use in
                                client.update { s in
                                    s.flagOnly.removeAll { $0 == feed.id }
                                    if use == .flag { s.flagOnly.append(feed.id) }
                                }
                            })
                    ) {
                        Text("Block").tag(ListUse.block)
                        Text("Only flag").tag(ListUse.flag)
                    }
                    .labelsHidden().frame(width: 105)
                } else {
                    Spacer()
                }
                if client.config.settings.customFeeds.contains(where: { $0.id == feed.id }) {
                    if feed.isImported {
                        Button("Add…") { adding = ListDraft(target: feed) }
                        Button("Entries…") { open = OpenList(feed: feed, history: false) }
                    }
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
            let domains = s.domains ?? 0
            let addresses = s.entries - asns - domains
            if addresses > 0 || s.entries == 0 { parts.append("\(addresses) addresses or ranges") }
            if domains > 0 { parts.append(domains == 1 ? "1 domain" : "\(domains) domains") }
            if asns > 0 { parts.append(asns == 1 ? "1 whole network" : "\(asns) whole networks") }
            if let n = s.expired { parts.append("\(n) expired") }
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

    struct ListDraft: Identifiable {
        let id = UUID()
        /// The list to add to. Nil makes a new one.
        var target: FeedSource?
    }

    /// Adds a list from a link, a file or pasted text.
    struct AddListSheet: View {
        @ObservedObject var client: DaemonClient
        var target: FeedSource?
        let close: () -> Void
        @ViewState private var fromLink = false
        @ViewState private var use = ListUse.block
        @ViewState private var name = ""
        @ViewState private var link = ""
        @ViewState private var text = ""
        @ViewState private var note = ""
        @ViewState private var expiry = Expiry.never
        @ViewState private var pasted = FeedParseResult()
        @ViewState private var file: (name: String, list: FeedParseResult)?
        @ViewState private var problem: String?
        @ViewState private var reading = false

        private var allow: Bool { target?.isAllowList ?? (use == .allow) }
        /// What of it can be used. Worked out once, since the lists can be long.
        @ViewState private var found = FeedParseResult()
        private func findUsable() {
            let list = file?.list ?? pasted
            found = allow ? list : list.forBlocking()
        }

        var body: some View {
            VStack(alignment: .leading, spacing: 10) {
                if let t = target {
                    Text("Add entries to \(t.name)").font(.headline)
                    Text(targetUse(t))
                        .font(.caption).foregroundColor(.secondary)
                } else {
                    Text("Add your own list").font(.headline)
                    Picker("", selection: $fromLink) {
                        Text("File or text").tag(false)
                        Text("Website or link").tag(true)
                    }
                    .pickerStyle(SegmentedPickerStyle()).labelsHidden()
                    Picker("", selection: $use) {
                        Text("Block them").tag(ListUse.block)
                        Text("Only flag them").tag(ListUse.flag)
                        Text("Allow them").tag(ListUse.allow)
                    }
                    .pickerStyle(SegmentedPickerStyle()).labelsHidden()
                }
                if target == nil, use == .flag {
                    Text(
                        "Connections to them get a flag in Connections and in the exported log, and still go through. Good for trying out a list. You can switch it to blocking at any time."
                    )
                    .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                if target == nil, allow {
                    Text(
                        "Opens these addresses for every app without asking, even if a country, network or threat list would block them. Your own block rules still win."
                            + (fromLink ? " Only use a site you trust: whoever runs it decides what gets through." : "")
                    )
                    .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                if target == nil { TextField("Name, for example My honeypot", text: $name) }
                if fromLink {
                    TextField("https://example.com/addresses.txt", text: $link)
                    Text(
                        "A list, or any web page that shows IP addresses. Informant reads that one page every 12 hours and uses every address on it, and domains written as evil[.]example. Pages that need a sign-in, or that load their content later, don't work."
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
                    HStack {
                        TextField("Note for these entries (optional)", text: $note)
                        ExpiryPicker(expiry: $expiry)
                    }
                    Text("An entry can have its own: 45.9.148.1 # until 2027-01-31 where I saw it").font(.caption)
                        .foregroundColor(.secondary)
                }
                if let p = problem {
                    Text(p).font(.caption).foregroundColor(.orange).fixedSize(horizontal: false, vertical: true)
                }
                HStack {
                    Spacer()
                    Button("Cancel", action: close).keyboardShortcut(.cancelAction)
                    Button(addTitle, action: add)
                        .keyboardShortcut(.defaultAction)
                        .disabled(fromLink ? link.isEmpty : found.count == 0 || reading)
                }
            }
            .padding(16).frame(width: 520)
            .onChange(of: use) { _ in findUsable() }
            .onChange(of: text) { t in
                guard !t.isEmpty || file == nil else { return }
                defer { findUsable() }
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

        private var addTitle: String {
            guard target == nil else { return "Add" }
            switch use {
            case .block: return "Add and block"
            case .flag: return "Add and flag"
            case .allow: return "Add and allow"
            }
        }

        private func targetUse(_ t: FeedSource) -> String {
            switch client.config.settings.use(of: t.id) {
            case .block: return "This list blocks what is on it."
            case .flag: return "This list only flags what is on it."
            case .allow: return "This list allows what is on it."
            }
        }

        private var summary: String {
            if found.count == 0 {
                if found.rejected > 0 {
                    return
                        "Nothing here can be used. Private addresses such as 192.168.1.5, and domains that much of the internet depends on, belong in the Rules tab."
                }
                return
                    "IP addresses, ranges, network numbers (AS64495) and domains, as plain text, CSV, JSON, STIX or a hosts file. File hashes and links to single pages are not used."
            }
            var parts = [String]()
            if !found.entries.isEmpty { parts.append("\(found.entries.count) addresses or ranges") }
            if !found.asns.isEmpty { parts.append("\(found.asns.count) whole networks") }
            if !found.domains.isEmpty {
                let some = found.domains.prefix(3).joined(separator: ", ")
                parts.append("\(found.domains.count) domains (\(some)\(found.domains.count > 3 ? ", …" : ""))")
            }
            var s = "Found " + parts.joined(separator: " and ") + "."
            if found.rejected > 0 {
                s +=
                    " \(found.rejected) entries can't be used, such as private addresses, or networks and domains that much of the internet depends on."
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
                        problem =
                            "No IP addresses, network numbers or domains that can be used were found in that file."
                    case .success(let list):
                        text = ""
                        file = (url.lastPathComponent, list)
                        findUsable()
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
                feed.isAllowList = use == .allow
                do { _ = try feed.validated() } catch {
                    problem = "\(error)"
                    return
                }
                client.update { s in
                    s.customFeeds.append(feed)
                    s.enabledFeeds.append(feed.id)
                    if use == .flag { s.flagOnly.append(feed.id) }
                }
                close()
            } else {
                reading = true
                let (list, note, until) = (found, note, expiry.day)
                DispatchQueue.global(qos: .userInitiated).async {
                    let entries = list.annotated(note: note, until: until).text
                    DispatchQueue.main.async {
                        reading = false
                        send(entries)
                    }
                }
            }
        }

        private func send(_ entries: String) {
            guard entries.utf8.count <= Backup.maxListBytes else {
                problem = "That is too much with a note on every entry. Use a shorter note, or none."
                return
            }
            let request: DaemonRequest =
                target.map { .extendList(id: $0.id, text: entries) }
                ?? .importList(name: name, text: entries, use: use)
            client.send(request) { resp in
                if case .error(let e) = resp { problem = e } else { close() }
            }
        }
    }
#endif
