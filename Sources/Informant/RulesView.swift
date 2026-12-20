#if os(macOS)
    import InformantCore
    import SwiftUI

    /// Rules, grouped by the app they were made for.
    struct RulesView: View {
        @ObservedObject var client: DaemonClient
        @ViewState private var editing: RuleDraft?

        private struct Group {
            let key: String?
            let name: String
            let rules: [Rule]
        }

        private var groups: [Group] {
            var out = [Group]()
            for (key, rules) in Dictionary(grouping: client.config.effectiveRules, by: { $0.appIdentity }) {
                let name = key.map { appName(for: $0, in: rules) } ?? "All apps"
                let sorted = rules.sorted { $0.created > $1.created }
                out.append(Group(key: key, name: name, rules: sorted))
            }
            return out.sorted { a, b in
                if a.key == nil { return true }
                if b.key == nil { return false }
                return a.name.lowercased() < b.name.lowercased()
            }
        }

        /// Rules from older versions carry no app name: use a recent connection's,
        /// or the last part of the identifier.
        private func appName(for identity: String, in rules: [Rule]) -> String {
            rules.compactMap { $0.appName }.first
                ?? client.flows.first { $0.app.identity == identity }?.app.displayName
                ?? AppInfo.shortName(identity: identity)
        }

        /// The app's name, with what happens to traffic no other rule covers.
        @ViewBuilder private func header(_ group: Group) -> some View {
            if let app = group.key {
                let current = group.rules.first { $0.target == .any }
                HStack {
                    Text(group.name)
                    Spacer()
                    Picker(
                        "Everything else",
                        selection: Binding(
                            get: { current?.action },
                            set: { setDefault($0, app: app, name: group.name, current: current) })
                    ) {
                        Text("No rule").tag(RuleAction?.none)
                        Text("Allow").tag(Optional(RuleAction.allow))
                        Text("Block").tag(Optional(RuleAction.block))
                    }
                    .frame(width: 230)
                }
                .padding(.vertical, 2)
            } else {
                Text(group.name)
            }
        }

        private func setDefault(_ action: RuleAction?, app: String, name: String, current: Rule?) {
            guard action != current?.action else { return }
            if let a = action {
                let r = Rule(
                    id: current?.id ?? UUID(), action: a, target: .any, appIdentity: app, appName: name, appOnly: true)
                client.send(current == nil ? .addRule(r) : .replaceRule(r))
            } else if let c = current {
                client.send(.removeRule(c.id))
            }
        }

        var body: some View {
            VStack(alignment: .leading) {
                HStack {
                    Text("\(client.config.rules.count) rules").foregroundColor(.secondary)
                    Spacer()
                    Button("Add Rule…") { editing = RuleDraft() }
                }
                if client.config.rules.isEmpty && ignored.isEmpty {
                    Spacer()
                    Text("No rules yet. Answer a prompt, or click Add Rule.").foregroundColor(.secondary)
                        .frame(maxWidth: .infinity)
                    Spacer()
                } else {
                    List {
                        ForEach(groups, id: \.key) { group in
                            Section(header: header(group)) {
                                ForEach(group.rules) { r in
                                    RuleRow(rule: r, edit: { editing = RuleDraft(r) }) {
                                        client.send(.removeRule(r.id))
                                    }
                                }
                            }
                        }
                        if !ignored.isEmpty {
                            Section(header: Text("Not asking about")) {
                                ForEach(ignored, id: \.key) { item in
                                    HStack {
                                        VStack(alignment: .leading, spacing: 1) {
                                            Text(item.destination).font(.system(.body, design: .monospaced))
                                                .lineLimit(1).truncationMode(.middle)
                                            Text("\(item.app) · until \(Self.endText(item.until))")
                                                .font(.caption).foregroundColor(.secondary).lineLimit(1)
                                        }
                                        Spacer()
                                        Button("Ask Again") { client.send(.stopIgnoring(item.key)) }
                                    }
                                }
                            }
                        }
                    }
                }
                Text(
                    "Rules marked \"this app only\" are applied to each connection as it opens, so a very short one can finish first. Other blocks apply to every app."
                )
                .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            .sheet(item: $editing) { draft in
                RuleEditor(draft: draft, apps: knownApps) { old, new in
                    client.send(old == nil ? .addRule(new) : .replaceRule(new))
                    editing = nil
                } cancel: {
                    editing = nil
                }
            }
        }

        /// Destinations a prompt was told to ignore for a while, soonest end first.
        private var ignored: [(key: String, app: String, destination: String, until: Date)] {
            let now = Date()
            return client.config.ignored.filter { $0.value > now }.sorted { $0.value < $1.value }.map { key, until in
                // The key is the app's identity, then "|" and the website or address.
                let i = key.lastIndex(of: "|") ?? key.endIndex
                let app = String(key[..<i])
                let dest = i < key.endIndex ? String(key[key.index(after: i)...]) : key
                return (key, appName(for: app, in: []), dest, until)
            }
        }

        static func endText(_ date: Date) -> String {
            let f = DateFormatter()
            f.dateStyle = Calendar.current.isDateInToday(date) ? .none : .medium
            f.timeStyle = .short
            return f.string(from: date)
        }

        /// Apps seen recently or named in rules, for the app picker.
        private var knownApps: [(identity: String, name: String)] {
            var seen = [String: String]()
            for f in client.flows { seen[f.app.identity] = f.app.displayName }
            for r in client.config.rules {
                if let id = r.appIdentity { seen[id] = seen[id] ?? appName(for: id, in: [r]) }
            }
            // Processes that could not be identified cannot have rules.
            let usable = seen.filter { !$0.key.hasPrefix("exited:") && !$0.key.hasPrefix("pid:") }
            let names = Dictionary(grouping: usable.values, by: { $0 })
            return usable.map { id, name in
                (identity: id, name: names[name]!.count > 1 ? "\(name) (\(AppInfo.cleanName(id, limit: 200)))" : name)
            }
            .sorted { $0.name.lowercased() < $1.name.lowercased() }
        }
    }

    private struct RuleRow: View {
        let rule: Rule
        let edit: () -> Void
        let remove: () -> Void

        private var reach: String {
            if rule.isAppOnly { return rule.target == .any ? "" : " · this app only" }
            guard rule.appIdentity != nil else { return "" }
            if rule.action == .block { return " · blocked for every app" }
            return " · allowed for every app"
        }

        var body: some View {
            let f = rule.target.friendly
            HStack {
                Text(rule.action == .allow ? "Allow" : "Block").bold()
                    .foregroundColor(rule.action == .allow ? .green : .red).frame(width: 50, alignment: .leading)
                VStack(alignment: .leading, spacing: 1) {
                    Text(f.title).font(.system(.body, design: .monospaced)).lineLimit(1).truncationMode(.middle)
                    Text(f.detail + reach + (rule.expires.map { " · until \(RulesView.endText($0))" } ?? ""))
                        .font(.caption).foregroundColor(.secondary).lineLimit(1)
                }
                Spacer()
                Button("Edit", action: edit)
                Button("Remove", action: remove)
            }
            .contentShape(Rectangle())
            .onTapGesture(count: 2, perform: edit)
        }
    }

    /// What the rule editor is working on.
    struct RuleDraft: Identifiable {
        enum Kind: String, CaseIterable {
            case website = "A website"
            case address = "One IP address"
            case range = "A range of IP addresses"
            case everything = "Everything an app connects to"
        }

        enum Size: Hashable {
            case nearby, wide
        }

        let id = UUID()
        var original: Rule?
        var action = RuleAction.block
        var kind = Kind.website
        var text = ""
        var size = Size.nearby
        var app: String?

        init() {}

        init(_ rule: Rule) {
            original = rule
            action = rule.action
            // Answers to prompts name the app that asked but can apply to all of them.
            app = rule.isAppOnly ? rule.appIdentity : nil
            switch rule.target {
            case .domain(let d):
                kind = .website
                text = d
            case .network(let c) where c.isHost:
                kind = .address
                text = c.network.description
            case .network(let c):
                kind = .range
                text = c.description
            case .any:
                kind = .everything
            }
        }

        /// The target described by the draft, or an explanation of what is wrong.
        var target: Result<RuleTarget, ValidationError> {
            let t = text.trimmingCharacters(in: .whitespaces)
            if kind == .everything {
                return app == nil ? .failure(ValidationError("Choose the app this rule is for.")) : .success(.any)
            }
            if t.isEmpty { return .failure(ValidationError("")) }
            switch kind {
            case .everything:
                return .success(.any)
            case .website:
                var host = t.lowercased()
                if let u = URL(string: host), let h = u.host { host = h }  // pasted links
                if CIDR(host) != nil {
                    return .failure(ValidationError("That's an IP address. Choose \"One IP address\"."))
                }
                guard let d = Domain.normalize(host) else {
                    return .failure(ValidationError("Enter a website such as example.com"))
                }
                return .success(.domain(d))
            case .address:
                guard let ip = IPAddress(t) else {
                    return .failure(ValidationError("Enter an address such as 203.0.113.7 or 2001:db8::1"))
                }
                return .success(.network(CIDR(host: ip.unmapped)))
            case .range:
                if t.contains("/") {
                    guard let c = CIDR(t) else {
                        return .failure(ValidationError("Enter a range such as 210.0.0.0/18"))
                    }
                    return .success(.network(c))
                }
                guard let ip = IPAddress(t)?.unmapped else {
                    return .failure(ValidationError("Enter an address in the range, such as 210.0.0.1"))
                }
                let scope: PromptScope = size == .nearby ? .nearby : .wide
                return .success(.network(CIDR(address: ip, prefix: scope.prefix(for: ip.family)!)!))
            }
        }

        func rule(appName: String?) throws -> Rule {
            let t = try target.get()
            return try Rule(
                id: original?.id ?? UUID(), action: action, target: t, appIdentity: app,
                appName: app == nil ? nil : appName, appOnly: app != nil, created: original?.created ?? Date(),
                expires: original?.expires
            ).validated()
        }
    }

    struct RuleEditor: View {
        @ViewState var draft: RuleDraft
        let apps: [(identity: String, name: String)]
        let save: (Rule?, Rule) -> Void
        let cancel: () -> Void

        private var appName: String? { apps.first { $0.identity == draft.app }?.name }
        private var error: String? {
            if case .failure(let e) = draft.target { return e.description.isEmpty ? nil : e.description }
            do { _ = try draft.rule(appName: appName) } catch let e as ValidationError { return e.description } catch {
                return "\(error)"
            }
            return nil
        }

        var body: some View {
            VStack(alignment: .leading, spacing: 14) {
                Text(draft.original == nil ? "Add Rule" : "Edit Rule").font(.title2)
                Picker("", selection: $draft.action) {
                    Text("Block").tag(RuleAction.block)
                    Text("Allow").tag(RuleAction.allow)
                }
                .pickerStyle(SegmentedPickerStyle()).labelsHidden().frame(width: 200)

                Picker("What", selection: $draft.kind) {
                    ForEach(RuleDraft.Kind.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }

                if draft.kind != .everything {
                    TextField(placeholder, text: $draft.text)
                        .font(.system(.body, design: .monospaced))
                }

                if draft.kind == .range && !draft.text.contains("/") {
                    Picker("How many addresses", selection: $draft.size) {
                        Text("Nearby: 256 addresses (like 1.2.3.0 – 1.2.3.255)").tag(RuleDraft.Size.nearby)
                        Text("Wider: 65,536 addresses (like 1.2.0.0 – 1.2.255.255)").tag(RuleDraft.Size.wide)
                    }
                    Text("Technical users can type a range in CIDR notation instead, such as 210.0.0.0/18.")
                        .font(.caption).foregroundColor(.secondary)
                }

                preview

                Picker("For", selection: $draft.app) {
                    Text(draft.kind == .everything ? "Choose an app" : "All apps").tag(String?.none)
                    ForEach(apps, id: \.identity) { Text($0.name).tag(Optional($0.identity)) }
                }
                Text(appNote).font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)

                HStack {
                    Spacer()
                    Button("Cancel", action: cancel).keyboardShortcut(.cancelAction)
                    Button(draft.original == nil ? "Add Rule" : "Save") {
                        if let r = try? draft.rule(appName: appName) { save(draft.original, r) }
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(error != nil || (try? draft.target.get()) == nil)
                }
            }
            .padding(20)
            .frame(width: 520)
        }

        private var placeholder: String {
            switch draft.kind {
            case .website: return "example.com"
            case .address: return "203.0.113.7"
            case .range: return "210.0.0.1 or 210.0.0.0/18"
            case .everything: return ""
            }
        }

        @ViewBuilder private var preview: some View {
            if let e = error {
                Text(e).font(.callout).foregroundColor(.orange)
            } else if case .success(let t) = draft.target {
                let f = t.friendly
                HStack(alignment: .top, spacing: 6) {
                    Image(systemName: draft.action == .block ? "hand.raised.fill" : "checkmark.circle.fill")
                        .foregroundColor(draft.action == .block ? .red : .green)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(draft.action == .block ? "Blocks" : "Allows") \(f.title)").font(.callout)
                        Text(f.detail).font(.caption).foregroundColor(.secondary)
                    }
                }
            }
        }

        private var appNote: String {
            if draft.app == nil {
                return "Applies to every app."
            }
            let name = appName ?? "This app"
            if draft.kind == .everything {
                return draft.action == .block
                    ? "Only affects \(name). Add Allow rules for the places it may still reach."
                    : "Only affects \(name), which is no longer asked about. Blocklists and Block rules still apply."
            }
            return draft.action == .block
                ? "Only affects \(name). Informant stops each connection as it opens; a very short one can finish first."
                : "Only affects \(name). Other apps are still asked."
        }
    }
#endif
