#if os(macOS)
    import Foundation
    import InformantCore
    import Security

    /// Runs `work` on the main thread even while a menu is open, when the main
    /// dispatch queue can be held up until the menu closes.
    func onMainRunLoop(_ work: @escaping () -> Void) {
        RunLoop.main.perform(inModes: [.common], block: work)
        CFRunLoopWakeUp(CFRunLoopGetMain())
    }

    /// Talks to informantd over XPC and publishes its state to the UI.
    final class DaemonClient: NSObject, ObservableObject, ClientXPCProtocol {
        @Published private(set) var connected = false
        @Published private(set) var status: DaemonStatus?
        @Published private(set) var config = Config()
        @Published private(set) var flows: [FlowEvent] = []
        @Published private(set) var prompts: [PromptRequest] = []
        @Published private(set) var feeds: [FeedStatus] = []
        @Published var lastError: String?

        /// Called on the main queue for each new prompt, and again if its details change.
        var onPrompt: ((PromptRequest) -> Void)?
        var onPromptResolved: ((UUID) -> Void)?
        /// Called with every new report of connections, and the names of the lists.
        var onFlows: (([FlowEvent], [String: String]) -> Void)?
        /// Called when a list turns out to have servers on it that apps used before.
        var onPastContacts: ((_ list: String, [PastContact]) -> Void)?

        /// By list: what apps connected to before the list had it.
        @Published private(set) var pastContacts: [String: [PastContact]] = [:]
        private var lookBackPending = false
        /// False until the first look back, which only brings old results back.
        private var lookedBack = false

        let history: HistoryStore
        /// Sample statistics for `--cli render`; nil in normal use.
        var previewStatistics: StatsSummary?
        /// Sample arrows for `--cli render`; nil in normal use.
        var previewLanes: [LiveLanes.Lane]?
        private var connection: NSXPCConnection?
        private var authRef: AuthorizationRef?
        private let maxFlows = 5000
        /// True once a snapshot has arrived. Until then `config` is a placeholder
        /// that must not be sent back to the daemon.
        private var haveSnapshot = false

        /// A preview shows sample data and leaves the saved history alone.
        init(preview: Bool = false) {
            history = HistoryStore(inMemory: preview)
            super.init()
            AuthorizationCreate(nil, nil, [], &authRef)
        }

        /// Loads sample data instead of connecting (used by `--cli render`).
        func loadPreview(
            status: DaemonStatus?, config: Config, flows: [FlowEvent], prompts: [PromptRequest],
            feeds: [FeedStatus], connected: Bool = true
        ) {
            self.connected = connected
            self.status = status
            self.config = config
            self.flows = flows
            self.prompts = prompts
            self.feeds = feeds
            haveSnapshot = connected
        }

        func connect() {
            let c = NSXPCConnection(machServiceName: IPC.machServiceName, options: .privileged)
            c.remoteObjectInterface = NSXPCInterface(with: DaemonXPCProtocol.self)
            c.exportedInterface = NSXPCInterface(with: ClientXPCProtocol.self)
            c.exportedObject = self
            c.invalidationHandler = { [weak self] in
                DispatchQueue.main.async {
                    self?.connected = false
                    self?.haveSnapshot = false
                    self?.connection = nil
                    DispatchQueue.main.asyncAfter(deadline: .now() + 3) { self?.connect() }
                }
            }
            // The daemon restarted and no longer knows this app, so connect again.
            c.interruptionHandler = { [weak c] in c?.invalidate() }
            c.resume()
            connection = c
            // Quiet: the window already says when there is no connection.
            send(.snapshot(flowLimit: 2000), quiet: true) { [weak self] resp in
                guard let self = self, case .snapshot(let s) = resp else { return }
                self.connected = true
                self.haveSnapshot = true
                self.status = s.status
                self.config = s.config
                self.feeds = s.feeds
                self.flows = FlowEvent.latestPerFlow(s.flows).reversed()
                self.lookBackSoon()
                self.history.record(s.flows, lists: s.config.settings.listNames)
                let known = Set(self.prompts.map(\.id))
                self.prompts = s.prompts
                for id in known.subtracting(s.prompts.map(\.id)) { self.onPromptResolved?(id) }
                for p in s.prompts where !known.contains(p.id) { self.onPrompt?(p) }
            }
        }

        // MARK: ClientXPCProtocol (called on an XPC queue)

        func event(_ data: Data) {
            guard let e = try? IPC.decode(DaemonEvent.self, from: data) else { return }
            DispatchQueue.main.async { self.apply(e) }
        }

        private func apply(_ e: DaemonEvent) {
            switch e {
            case .flows(let batch):
                history.record(batch, lists: config.settings.listNames)
                flows = FlowEvent.merge(flows, batch, limit: maxFlows)
                onFlows?(batch, config.settings.listNames)
            case .prompt(let p):
                // Sent again when the website's name becomes known.
                if let i = prompts.firstIndex(where: { $0.id == p.id }) { prompts[i] = p } else { prompts.append(p) }
                onPrompt?(p)
            case .promptResolved(let id):
                prompts.removeAll { $0.id == id }
                onPromptResolved?(id)
            case .status(let s):
                status = s
            case .config(let c):
                config = c
            case .feeds(let f):
                feeds = f
                lookBackSoon()
            }
        }

        func clearHistory() {
            history.clear()
            pastContacts = [:]
        }

        // MARK: Looking back

        private var watchedLists: [String] {
            config.settings.enabledFeeds.filter { config.settings.use(of: $0) != .allow }
        }

        /// Checks the history against the lists, once after several changes in a row.
        private func lookBackSoon() {
            guard !lookBackPending else { return }
            lookBackPending = true
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) { [weak self] in
                self?.lookBackPending = false
                self?.lookBack()
            }
        }

        private func lookBack() {
            guard connected else { return }
            guard !watchedLists.isEmpty else {
                pastContacts = [:]
                lookedBack = true
                return
            }
            history.contacts { [weak self] contacts in self?.match(contacts[...], found: [:]) }
        }

        /// Asks the daemon, which has the lists, in as many parts as needed.
        private func match(_ rest: ArraySlice<PastContact>, found: [String: [PastContact]]) {
            guard !rest.isEmpty else { return finishLookBack(found) }
            let part = Array(rest.prefix(SeenAddress.maxPerRequest))
            send(.matchLists(part.map(\.address)), quiet: true) { [weak self] resp in
                guard case .listMatches(let matches) = resp else { return }
                var found = found
                for (list, positions) in matches {
                    found[list, default: []] += positions.filter(part.indices.contains).map { part[$0] }
                }
                self?.match(rest.dropFirst(part.count), found: found)
            }
        }

        private func finishLookBack(_ found: [String: [PastContact]]) {
            let watched = Set(watchedLists)
            let found = found.filter { watched.contains($0.key) }
            let before = pastContacts
            pastContacts = found
            defer { lookedBack = true }
            guard lookedBack else { return }
            for (list, contacts) in found {
                let known = Set((before[list] ?? []).map(\.id))
                let new = contacts.filter { !known.contains($0.id) }
                if !new.isEmpty { onPastContacts?(list, new) }
            }
        }

        // MARK: Requests

        /// `quiet` leaves failures out of the window, for requests made in the background.
        func send(_ req: DaemonRequest, quiet: Bool = false, completion: ((DaemonResponse) -> Void)? = nil) {
            var authData: Data? = nil
            if req.requiresAuthorization {
                guard let ext = authorize() else {
                    lastError = "Administrator authorization was not granted."
                    return
                }
                authData = ext
            }
            guard let data = try? IPC.encode(req),
                let proxy = connection?.remoteObjectProxyWithErrorHandler({ [weak self] err in
                    DispatchQueue.main.async { if !quiet { self?.lastError = err.localizedDescription } }
                }) as? DaemonXPCProtocol
            else {
                if !quiet { lastError = "Not connected to informantd." }
                return
            }
            proxy.request(data, authorization: authData) { [weak self] reply in
                let resp = (try? IPC.decode(DaemonResponse.self, from: reply)) ?? .error("bad reply")
                DispatchQueue.main.async {
                    // Another answer already covered this prompt: nothing went wrong.
                    if case .error(let msg) = resp, msg != IPC.promptNotPending, !quiet { self?.lastError = msg }
                    completion?(resp)
                }
            }
        }

        func answer(_ p: PromptRequest, _ d: PromptDecision) {
            prompts.removeAll { $0.id == p.id }
            send(.answerPrompt(id: p.id, decision: d))
        }

        func statistics(hours: Int, completion: @escaping (StatsSummary) -> Void) {
            if let s = previewStatistics { return completion(s) }
            guard connected else { return }
            send(.statistics(hours: hours)) { resp in
                if case .statistics(let s) = resp { completion(s) }
            }
        }

        func liveTraffic(completion: @escaping ([String: PlaceTraffic]) -> Void) {
            guard connected, let data = try? IPC.encode(DaemonRequest.liveTraffic),
                let proxy = connection?.remoteObjectProxyWithErrorHandler({ _ in }) as? DaemonXPCProtocol
            else { return }
            proxy.request(data, authorization: nil) { reply in
                guard case .liveTraffic(let t)? = try? IPC.decode(DaemonResponse.self, from: reply) else { return }
                onMainRunLoop { completion(t) }
            }
        }

        func update(_ change: (inout Settings) -> Void) {
            guard haveSnapshot else {
                lastError = "Not connected to informantd yet; settings were not changed."
                return
            }
            var s = config.settings
            change(&s)
            send(.updateSettings(s))
        }

        /// Asks for an admin password or Touch ID and returns the authorization
        /// the daemon checks. macOS caches it briefly to avoid repeated prompts.
        private func authorize() -> Data? {
            guard let auth = authRef else { return nil }
            let ok = IPC.authorizationRight.withCString { name -> Bool in
                var item = AuthorizationItem(name: name, valueLength: 0, value: nil, flags: 0)
                return withUnsafeMutablePointer(to: &item) { ptr -> Bool in
                    var rights = AuthorizationRights(count: 1, items: ptr)
                    return AuthorizationCopyRights(
                        auth, &rights, nil, [.interactionAllowed, .extendRights, .preAuthorize], nil)
                        == errAuthorizationSuccess
                }
            }
            guard ok else { return nil }
            var ext = AuthorizationExternalForm()
            guard AuthorizationMakeExternalForm(auth, &ext) == errAuthorizationSuccess else { return nil }
            return withUnsafeBytes(of: &ext) { Data($0) }
        }
    }
#endif
