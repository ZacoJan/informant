#if os(macOS)
    import AppKit
    import InformantCore
    import SwiftUI

    /// Pending prompts, in arrival order, and the one being shown.
    final class PromptQueue: ObservableObject {
        /// Whether approving a destination opens it for this app only.
        @Published var approvalsPerApp = false
        /// What each prompt starts with.
        @Published var defaults = PromptDefaults()
        @Published private(set) var prompts: [PromptRequest] = []
        @Published var currentID: UUID?
        @Published var expanded = false
        /// True when the user picked the current prompt from the list, so its
        /// buttons can be used straight away.
        private(set) var pickedByUser = false

        var current: PromptRequest? { prompts.first { $0.id == currentID } }
        var isEmpty: Bool { prompts.isEmpty }

        /// Apps whose place in the list changed within the last second. Their buttons do nothing
        /// yet: a click could be meant for what was there before.
        @Published private(set) var moved = Set<String>()
        private var places: [String: Int] = [:]
        private var movedAt: [String: Date] = [:]
        private var arrived: [UUID: Date] = [:]

        /// The prompts of one app that could be seen for a second.
        func settled(_ prompts: [PromptRequest], now: Date = Date()) -> [PromptRequest] {
            prompts.filter { arrived[$0.id].map { now.timeIntervalSince($0) >= 1 } ?? false }
        }

        /// Notes which apps are in another place now. `all` if what is above the list changed.
        private func listChanged(all: Bool = false) {
            var place = 0
            var new: [String: Int] = [:]
            for g in groups {
                new[g.app.identity] = place
                place += g.prompts.count + 2
            }
            let now = Date()
            let changed = new.keys.filter { all || places[$0] != new[$0] }
            places = new
            movedAt = movedAt.filter { new[$0.key] != nil }
            arrived = arrived.filter { id, _ in prompts.contains { $0.id == id } }
            guard !changed.isEmpty else { return }
            for app in changed { movedAt[app] = now }
            moved = moved.union(changed).intersection(new.keys)
            DispatchQueue.main.asyncAfter(deadline: .now() + 1) { [weak self] in
                guard let self = self else { return }
                self.moved = self.moved.filter { self.movedAt[$0].map { $0 > now } ?? false }
            }
        }

        /// Waiting prompts grouped by app, in order of each app's first prompt.
        var groups: [(app: AppInfo, prompts: [PromptRequest])] {
            var order = [String]()
            var byApp = [String: [PromptRequest]]()
            for p in prompts {
                if byApp[p.app.identity] == nil { order.append(p.app.identity) }
                byApp[p.app.identity, default: []].append(p)
            }
            return order.map { (byApp[$0]![0].app, byApp[$0]!) }
        }

        func add(_ p: PromptRequest) {
            if let i = prompts.firstIndex(where: { $0.id == p.id }) {
                prompts[i] = p
                return
            }
            prompts.append(p)
            arrived[p.id] = Date()
            listChanged()
            if currentID == nil { show(p.id, byUser: false) }
        }

        func remove(_ id: UUID) {
            guard let i = prompts.firstIndex(where: { $0.id == id }) else { return }
            let app = prompts[i].app.identity
            prompts.remove(at: i)
            listChanged()
            guard currentID == id else { return }
            // Next, prefer another prompt from the same app.
            let next = prompts.first { $0.app.identity == app } ?? prompts.first
            currentID = nil
            if let n = next { show(n.id, byUser: false) }
            if prompts.count < 2 { expanded = false }
        }

        func show(_ id: UUID, byUser: Bool) {
            pickedByUser = byUser
            currentID = id
            listChanged(all: true)
        }
    }

    /// The prompt window: one prompt, and on request a compact list of all
    /// waiting prompts grouped by app.
    struct PromptCenterView: View {
        @ObservedObject var queue: PromptQueue
        let countryName: (String) -> String
        var armDelay: TimeInterval = 1
        let decide: (PromptRequest, PromptDecision?) -> Void

        var body: some View {
            VStack(alignment: .leading, spacing: 0) {
                if let p = queue.current {
                    PromptView(
                        prompt: p, countryName: p.country.map(countryName), queued: queue.prompts.count - 1,
                        expanded: queue.expanded, approvalsPerApp: queue.approvalsPerApp, defaults: queue.defaults,
                        armDelay: queue.pickedByUser ? 0 : armDelay,
                        toggleList: { queue.expanded.toggle() },
                        decide: { decide(p, $0) }
                    )
                    .id(p.id)
                }
                if queue.expanded && queue.prompts.count > 1 {
                    Divider()
                    PendingList(queue: queue, decide: decide)
                }
            }
            .frame(width: 460)
        }
    }

    private struct PendingList: View {
        @ObservedObject var queue: PromptQueue
        let decide: (PromptRequest, PromptDecision?) -> Void

        var body: some View {
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    ForEach(queue.groups, id: \.app.identity) { group in
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Image(nsImage: NSWorkspace.shared.icon(forFile: group.app.path))
                                    .resizable().frame(width: 16, height: 16)
                                Text(group.app.displayName).font(.subheadline).bold()
                                Text("\(group.prompts.count)").font(.caption).foregroundColor(.secondary)
                                Spacer()
                                Button("Allow all") { decideAll(group.prompts, allow: true) }
                                    .controlSize(.small).disabled(queue.moved.contains(group.app.identity))
                                Button("Block all") { decideAll(group.prompts, allow: false) }
                                    .controlSize(.small).disabled(queue.moved.contains(group.app.identity))
                            }
                            ForEach(group.prompts) { p in
                                Row(prompt: p, selected: p.id == queue.currentID)
                                    .contentShape(Rectangle())
                                    .onTapGesture {
                                        queue.show(p.id, byUser: !queue.moved.contains(group.app.identity))
                                    }
                            }
                        }
                    }
                }
                .padding(12)
            }
            .frame(height: min(280, CGFloat(queue.prompts.count) * 24 + CGFloat(queue.groups.count) * 30 + 24))
        }

        /// Answers every prompt of one app for its website, or its address if it has no name.
        private func decideAll(_ prompts: [PromptRequest], allow: Bool) {
            for p in queue.settled(prompts) {
                let scope: PromptScope = p.hostname == nil ? .ip : .host
                decide(p, allow ? .allowAlways(scope) : .block(scope))
            }
        }

        private struct Row: View {
            let prompt: PromptRequest
            let selected: Bool

            var body: some View {
                HStack(spacing: 6) {
                    Circle().fill(prompt.held ? Color.orange : Color.secondary.opacity(0.5))
                        .frame(width: 6, height: 6)
                    Text(prompt.hostname ?? prompt.remote.description).lineLimit(1).truncationMode(.middle)
                    Spacer()
                    Text(verbatim: "\(prompt.proto.rawValue.uppercased()) \(prompt.remotePort)")
                        .font(.caption).foregroundColor(.secondary)
                    if let c = prompt.country { Text(c).font(.caption).foregroundColor(.secondary) }
                }
                .padding(.vertical, 3).padding(.horizontal, 6)
                .background(selected ? Color.accentColor.opacity(0.18) : Color.clear)
                .cornerRadius(4)
            }
        }
    }

    struct PromptView: View {
        let prompt: PromptRequest
        let countryName: String?
        let queued: Int
        var expanded = false
        var approvalsPerApp = false
        var defaults = PromptDefaults()
        var armDelay: TimeInterval = 1
        var toggleList: () -> Void = {}
        /// Nil when dismissed without a decision.
        let decide: (PromptDecision?) -> Void

        @ViewState private var scope: PromptScope = .host
        @ViewState private var onlyThisApp = false
        @ViewState private var time = AnswerTime.always
        @ViewState private var customCount = 2
        @ViewState private var customUnit = AnswerTime.Unit.hours
        /// Buttons start disabled so a click meant for another window cannot
        /// answer a prompt that just appeared.
        @ViewState private var armed = false

        private var destination: String { prompt.hostname ?? prompt.remote.description }
        private var choices: [PromptChoice] { prompt.choices(countryName: countryName) }
        private var choice: PromptChoice? { choices.first { $0.scope == scope } }
        private func decision(_ answer: PromptAnswer) -> PromptDecision? {
            prompt.decision(
                answer, for: time, scope: scope, onlyThisApp: onlyThisApp && prompt.app.isIdentified,
                until: time.until(custom: customCount, customUnit))
        }
        private var blockDecision: PromptDecision? { decision(.block) }
        /// What the chosen time means.
        private func note(for time: AnswerTime) -> String {
            switch time {
            case .once:
                return "Once: just this time. Allow lets this app reach it for now, Block closes this address "
                    + "to \(prompt.app.displayName) for 15 minutes, and Ignore asks again next time."
            case .always: return "Always: until you change it under Rules. Ignore asks again next time."
            default:
                return "The answer ends after that, and Informant asks again. Ignore asks nothing until then. "
                    + "Countries can only be blocked for good."
            }
        }
        private var allowReach: String {
            scope == .everything || approvalsPerApp
                ? "Allowing applies to \(prompt.app.displayName) only. "
                : "Allowing applies to every app on this Mac. "
        }
        private var reach: String {
            switch blockDecision {
            case .blockForApp?, .blockUntil(_, true, _)?,
                .blockOnce? where prompt.app.isIdentified:
                return
                    "Informant stops each of this app's connections as it opens. A very short one can finish first."
            default: return "Blocking applies to every app."
            }
        }

        /// New text, such as a threat-list warning, can move the buttons: wait again before they work.
        private func rearm() {
            guard armed, armDelay > 0 else { return }
            armed = false
            DispatchQueue.main.asyncAfter(deadline: .now() + armDelay) { armed = true }
        }

        /// A button that sends its decision for the chosen time, or is greyed out if there is none.
        /// Ignoring once works before the buttons are armed: it changes nothing.
        private func answerButton(_ title: String, _ answer: PromptAnswer) -> some View {
            let d = decision(answer)
            // Worked out again on the click, so a timed answer starts then.
            return Button(title) { if let d = decision(answer) { decide(d) } }
                .disabled((!armed && d != .ignoreOnce) || d == nil)
        }

        var body: some View {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 10) {
                    Image(nsImage: NSWorkspace.shared.icon(forFile: prompt.app.path))
                        .resizable().frame(width: 40, height: 40)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(prompt.app.displayName).font(.headline)
                        Text(prompt.app.origin).font(.caption).foregroundColor(.secondary)
                            .lineLimit(2).truncationMode(.middle).help(AppInfo.cleanName(prompt.app.path, limit: 300))
                    }
                    Spacer()
                    if queued > 0 {
                        Button(expanded ? "Hide list" : "+\(queued) more", action: toggleList)
                            .help("Show every connection waiting for an answer")
                    }
                }
                VStack(alignment: .leading, spacing: 3) {
                    Text("wants to connect to").font(.caption).foregroundColor(.secondary)
                    Text(destination).font(.system(.title3, design: .monospaced)).lineLimit(1).truncationMode(.middle)
                    Text(
                        "\(prompt.remote.description) · \(prompt.proto.rawValue.uppercased()) \(prompt.remotePort)"
                            + (countryName.map { " · \($0)" } ?? "")
                    )
                    .font(.caption).foregroundColor(.secondary)
                    if let list = prompt.flaggedBy {
                        Text("Warning: this is on the threat list \"\(list)\".").font(.caption).foregroundColor(.orange)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if prompt.held {
                        Text("Held by fail-closed mode until you decide.").font(.caption).foregroundColor(.orange)
                    }
                }
                VStack(alignment: .leading, spacing: 4) {
                    Picker("Applies to", selection: $scope) {
                        ForEach(choices, id: \.scope) { c in Text(c.title).tag(c.scope) }
                    }
                    if let c = choice {
                        Text(c.detail).font(.caption).foregroundColor(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                if scope != .everything && scope != .country && prompt.app.isIdentified {
                    Picker("Block for", selection: $onlyThisApp) {
                        Text("Every app").tag(false)
                        Text("Only \(prompt.app.displayName)").tag(true)
                    }
                }
                Text((choice?.blockOnly == true ? "" : allowReach) + reach).font(.caption2).foregroundColor(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Picker("For", selection: $time) {
                            ForEach(AnswerTime.allCases, id: \.self) { Text($0.title).tag($0) }
                        }
                        if time == .custom {
                            Stepper(value: $customCount, in: 1...999) { Text(verbatim: "\(customCount)") }
                                .fixedSize()
                            Picker("Unit", selection: $customUnit) {
                                ForEach(AnswerTime.Unit.allCases, id: \.self) { Text($0.title).tag($0) }
                            }
                            .labelsHidden().fixedSize()
                        }
                    }
                    // Every note is laid out, so the window keeps its height when the time changes.
                    ZStack(alignment: .topLeading) {
                        ForEach(AnswerTime.allCases, id: \.self) { t in
                            Text(note(for: t)).font(.caption).foregroundColor(.secondary)
                                .fixedSize(horizontal: false, vertical: true).opacity(t == time ? 1 : 0)
                        }
                    }
                }
                HStack {
                    answerButton("Ignore", .ignore)
                    Spacer()
                    answerButton("Allow", .allow)
                    answerButton("Block", .block)
                }
            }
            .padding(16)
            .frame(width: 460)
            .onChange(of: prompt.hostname) { host in
                // Never change the selection once the buttons can be clicked.
                if host != nil && !armed { scope = defaults.scope(in: choices) }
                rearm()
            }
            .onChange(of: prompt.flaggedBy) { _ in rearm() }
            .onAppear {
                scope = defaults.scope(in: choices)
                onlyThisApp = defaults.onlyThisApp
                time = defaults.time
                customCount = defaults.customCount
                customUnit = defaults.customUnit
                if armDelay <= 0 {
                    armed = true
                } else {
                    DispatchQueue.main.asyncAfter(deadline: .now() + armDelay) { armed = true }
                }
            }
        }
    }
#endif
