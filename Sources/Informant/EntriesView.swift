#if os(macOS)
    import InformantCore
    import SwiftUI

    /// How long an entry counts.
    enum Expiry: Hashable {
        case never
        case days(Int)
        /// A date that is already set.
        case on(String)

        var day: String? {
            switch self {
            case .never: return nil
            case .days(let n): return EntryNote.day(n)
            case .on(let d): return d
            }
        }
    }

    struct ExpiryPicker: View {
        @Binding var expiry: Expiry
        var current: String?

        var body: some View {
            Picker("Expires", selection: $expiry) {
                Text("Never expires").tag(Expiry.never)
                if let c = current { Text("Until \(c)").tag(Expiry.on(c)) }
                Text("Expires in 1 week").tag(Expiry.days(7))
                Text("Expires in 30 days").tag(Expiry.days(30))
                Text("Expires in 90 days").tag(Expiry.days(90))
                Text("Expires in 1 year").tag(Expiry.days(365))
            }
            .labelsHidden().frame(width: 180)
        }
    }

    /// What is on one of the user's own lists, with notes and expiry dates.
    struct EntriesSheet: View {
        @ObservedObject var client: DaemonClient
        let list: FeedSource
        let close: () -> Void
        @ViewState private var content: FeedParseResult?
        @ViewState private var search = ""
        @ViewState private var editing: String?
        @ViewState private var note = ""
        @ViewState private var expiry = Expiry.never
        @ViewState private var problem: String?
        private let limit = 300

        init(client: DaemonClient, list: FeedSource, content: FeedParseResult? = nil, close: @escaping () -> Void) {
            self.client = client
            self.list = list
            self.close = close
            _content = ViewState(initialValue: content)
        }

        private var shown: [String] {
            guard let c = content else { return [] }
            let s = search.lowercased()
            guard !s.isEmpty else { return c.entryTexts }
            return c.entryTexts.filter {
                $0.lowercased().contains(s) || c.notes[$0]?.note.lowercased().contains(s) == true
            }
        }

        var body: some View {
            let rows = shown
            VStack(alignment: .leading, spacing: 10) {
                Text("Entries of \(list.name)").font(.headline)
                TextField("Search entries and notes", text: $search)
                if content == nil && problem == nil { Text("Loading…").foregroundColor(.secondary) }
                List(Array(rows.prefix(limit)), id: \.self) { e in row(e) }.frame(height: 280)
                if rows.count > limit {
                    Text("Showing the first \(limit) of \(rows.count). Search to find the others.").font(.caption)
                        .foregroundColor(.secondary)
                }
                if let e = editing {
                    HStack {
                        Text(e).bold().lineLimit(1).truncationMode(.middle).frame(maxWidth: 170, alignment: .leading)
                        TextField("Note", text: $note)
                        ExpiryPicker(expiry: $expiry, current: content?.notes[e]?.until)
                        Button("Save") { change(e, .annotate(EntryNote(note: note, until: expiry.day))) }
                        Button("Cancel") { editing = nil }
                    }
                }
                if let p = problem {
                    Text(p).font(.caption).foregroundColor(.orange).fixedSize(horizontal: false, vertical: true)
                }
                HStack {
                    Text("An entry counts through its last day. After that it stays here, but does nothing.")
                        .font(.caption).foregroundColor(.secondary)
                    Spacer()
                    Button("Done", action: close).keyboardShortcut(.defaultAction)
                }
            }
            .padding(16).frame(width: 640)
            .onAppear { if content == nil { load() } }
        }

        private func row(_ e: String) -> some View {
            let n = content?.notes[e]
            let expired = n?.isExpired(on: EntryNote.day()) == true
            return HStack {
                VStack(alignment: .leading, spacing: 1) {
                    Text(e).lineLimit(1).truncationMode(.middle)
                    if let text = n?.note, !text.isEmpty {
                        Text(text).font(.caption).foregroundColor(.secondary).lineLimit(1).help(text)
                    }
                }
                Spacer()
                if let until = n?.until {
                    Text(expired ? "Expired \(until)" : "Until \(until)").font(.caption)
                        .foregroundColor(expired ? .orange : .secondary)
                }
                Button("Edit") {
                    note = n?.note ?? ""
                    expiry = n?.until.map { Expiry.on($0) } ?? .never
                    editing = e
                }
                .controlSize(.small)
                Button("Remove") { change(e, .remove) }.controlSize(.small)
            }
        }

        private func load() {
            client.send(.listText(id: list.id)) { resp in
                switch resp {
                case .listText(let text): content = FeedParser.parse(text)
                case .error(let e): problem = e
                default: break
                }
            }
        }

        private func change(_ entry: String, _ change: EntryChange) {
            problem = nil
            client.send(.changeEntries(id: list.id, entries: [entry], change: change)) { resp in
                if case .error(let e) = resp {
                    problem = e
                    return
                }
                if editing == entry { editing = nil }
                content = content?.changed([entry], change)
            }
        }
    }

    /// Servers on a list that this Mac was connected to before the list had them.
    struct PastContactsSheet: View {
        let list: String
        let contacts: [PastContact]
        let close: () -> Void
        private let limit = 300

        var body: some View {
            VStack(alignment: .leading, spacing: 10) {
                Text("Earlier connections to \(list)").font(.headline)
                Text(
                    "In the last 7 days, before this list could catch them, these apps connected to servers that are on it. That is a reason to look closer, not proof of a problem: several websites can share one address, and addresses change hands."
                )
                .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                List(Array(contacts.prefix(limit))) { c in
                    HStack {
                        Text(c.app).bold().lineLimit(1).frame(width: 150, alignment: .leading).help(c.appID)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(c.address.host ?? c.address.ip.description).lineLimit(1).truncationMode(.middle)
                            if c.address.host != nil {
                                Text(c.address.ip.description).font(.caption).foregroundColor(.secondary)
                            }
                        }
                        Spacer()
                        VStack(alignment: .trailing, spacing: 1) {
                            Text(DateFormatter.localizedString(from: c.last, dateStyle: .short, timeStyle: .short))
                                .font(.caption)
                            Text(c.count == 1 ? "once" : "\(c.count) times").font(.caption)
                                .foregroundColor(.secondary)
                        }
                    }
                }
                .frame(height: 280)
                HStack {
                    if contacts.count > limit {
                        Text("Showing the latest \(limit) of \(contacts.count).").font(.caption)
                            .foregroundColor(.secondary)
                    }
                    Spacer()
                    Button("Done", action: close).keyboardShortcut(.defaultAction)
                }
            }
            .padding(16).frame(width: 600)
        }
    }
#endif
