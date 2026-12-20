#if os(macOS)
    import Foundation
    import GeoIP
    import InformantCore
    import os.log

    private let log = OSLog(subsystem: "com.informant.daemon", category: "daemon")

    /// The daemon's state. Everything here runs on `Daemon.queue`.
    final class Daemon {
        static let queue = DispatchQueue(label: "com.informant.daemon")
        static let version = "0.2.2"

        private(set) var config = Config()
        private let pf = PFController()
        private var geo: CountryTable?
        private let identity = ProcIdentity()
        private var monitor: FlowMonitor!
        private var dnsHelper: DNSHelperSupervisor!
        private var watcher: NetworkWatcher?
        private var server: XPCServer!

        private var network = NetworkState()
        private var policy = PolicySnapshot()
        private var dns = DNSCache(capacity: 20_000)
        private var countrySets: [String: CIDRSet] = [:]
        private struct LoadedList {
            var set: CIDRSet
            var asns: [UInt32]
            var domains: DomainSet
            var use: ListUse
            /// The last day of the entry that expires first.
            var firstExpiry: String?
        }
        /// The lists that are on. The others stay on disk.
        private var lists: [String: LoadedList] = [:]
        /// The addresses each list covers, including those of the networks it names.
        private var feedSets: [String: CIDRSet] = [:]
        /// Address ranges of the networks that the user or a list names by number.
        private var networkRanges: [UInt32: ASNetwork] = [:]
        private var networkSets: [UInt32: CIDRSet] = [:]
        private var networksUpdated: Date?
        private var networksTried = Date.distantPast
        private var networksInFlight = false
        private var networksError: String?
        private var feedStatus: [String: FeedStatus] = [:]
        private var tempAllow: [IPAddress: Date] = [:]
        /// "Allow once" answers that count for one app only.
        private var tempRules: [(rule: Rule, until: Date)] = []
        private var allowOnce: [String: Date] = [:]
        private var snoozed: [String: Date] = [:]

        private struct Tracked {
            var event: FlowEvent
            var prompted: Bool
            var interface: String?
            /// Bytes already added to the statistics.
            var countedIn: UInt64 = 0
            var countedOut: UInt64 = 0
        }
        private var flows: [String: Tracked] = [:]
        private static let maxFlows = 50_000
        /// Connections left out because the table was full, so they are not counted again
        /// as new on every refresh.
        private var overflow = Set<String>()
        /// What the live map shows.
        private var live = ActiveTraffic()
        private var recent = Ring<FlowEvent>(capacity: 4096)
        private var recentlyClosed = RecentKeys(capacity: 4096)
        private var outbox: [FlowEvent] = []
        private var dropped: UInt64 = 0
        /// Starts at the current time in microseconds, so ids stay unique across restarts.
        private var nextFlowID = UInt64(max(1, Date().timeIntervalSince1970 * 1_000_000))

        /// Connections whose app rule differs from the general policy, by flow key.
        private var overrides: [String: AppOverride] = [:]
        /// UDP sockets that are not connected, by flow key.
        private var unconnected: [String: (app: String, port: UInt16)] = [:]
        private var overridesDirty = false

        private var stats = TrafficStats()
        /// Connections open before the daemon started were counted before.
        private var statsBaselineUntil = Date.distantPast

        private var prompts: [PromptRequest] = []
        private var unnamed = UnnamedFlows()
        private var failClosedDeadline: Date?
        private var policyDirty = false
        private var domainAddresses = DomainAddresses()
        private var listedNames = ListedNames()
        private var lastForcedFeedRefresh: Date?
        private var timers: [DispatchSourceTimer] = []

        // MARK: Lifecycle

        func start() {
            umask(0o077)
            config = loadConfig()
            geo = try? CountryTable(path: Paths.countries)
            if geo == nil { os_log("country table unavailable", log: log, type: .error) }
            loadSavedNetworks()
            removeOldLists()
            loadLists()
            loadStatistics()

            pf.start()
            pf.applyOverrides([])
            watcher = NetworkWatcher(queue: Daemon.queue) { [weak self] in self?.networkChanged() }
            network = NetworkState.current(store: watcher?.store)
            rebuildCountries()
            rebuildPolicy(now: true)

            dnsHelper = DNSHelperSupervisor(queue: Daemon.queue) { [weak self] records in
                self?.dnsRecords(records)
            }
            dnsHelper.run(interfaces: network.interfaces)

            statsBaselineUntil = Date().addingTimeInterval(3)
            monitor = FlowMonitor(queue: Daemon.queue) { [weak self] e in self?.monitorEvent(e) }
            monitor.start()

            server = XPCServer(daemon: self)
            server.start()

            every(30) { [weak self] in self?.housekeeping() }
            every(600) { [weak self] in
                self?.refreshFeeds(force: false)
                self?.refreshNetworks()
                self?.saveStatistics()
            }
            refreshFeeds(force: false)
            refreshNetworks()

            // Nobody could confirm it across a restart, and a daemon that keeps crashing would
            // otherwise never reach the 60 seconds.
            if config.settings.enforcement == .failClosed && !config.failClosedConfirmed {
                revertFailClosed(reason: "restarted before fail-closed was confirmed")
            }
            os_log(
                "informantd %{public}@ started (monitor: %{public}@)", log: log, type: .info, Daemon.version,
                monitor.backend)
        }

        /// Clean shutdown. Fail-open removes all rules; fail-closed leaves them in place once confirmed.
        func shutdown() {
            dnsHelper?.stop()
            saveStatistics()
            // Fail-closed that nobody confirmed may have cut the connection. Paranoid mode
            // must not outlive Informant.
            if config.settings.enforcement == .failOpen || config.panic || config.paranoid
                || !config.failClosedConfirmed
            {
                pf.flush()
                pf.releaseToken()
            } else {
                // Exceptions for single connections must not outlive them.
                pf.applyOverrides([])
            }
        }

        // MARK: Requests

        func handle(_ req: DaemonRequest) -> DaemonResponse {
            do {
                switch req {
                case .snapshot(let limit):
                    return .snapshot(snapshot(flowLimit: max(0, min(limit, 4096))))

                case .answerPrompt(let id, let decision):
                    guard let prompt = prompts.first(where: { $0.id == id }) else {
                        return .error(IPC.promptNotPending)
                    }
                    try apply(decision, to: prompt)
                    resolvePrompts { $0.id == id || $0.coalescingKey == prompt.coalescingKey }

                case .stopIgnoring(let key):
                    try mutateConfig { $0.ignored[key] = nil }

                case .addRule(let rule):
                    let r = try rule.validated()
                    try mutateConfig { try $0.addRule(r) }
                    killStates(for: r)

                case .replaceRule(let rule):
                    let r = try rule.validated()
                    try mutateConfig { try $0.replaceRule(r) }
                    killStates(for: r)

                case .removeRule(let id):
                    try mutateConfig { $0.rules.removeAll { $0.id == id } }

                case .updateSettings(let s):
                    let validated = try s.validated()
                    let old = config.settings
                    let enteringFailClosed = validated.enforcement == .failClosed && old.enforcement != .failClosed
                    try mutateConfig { c in
                        c.settings = validated
                        if enteringFailClosed { c.failClosedConfirmed = false }
                    }
                    settingsChanged(from: old, confirm: enteringFailClosed)

                // These need no admin prompt, so accept them only while the
                // "is your internet still working?" question is open.
                case .confirmFailClosed:
                    guard failClosedDeadline != nil, config.settings.enforcement == .failClosed else {
                        return .error("fail-closed is not waiting for confirmation")
                    }
                    failClosedDeadline = nil
                    try mutateConfig { $0.failClosedConfirmed = true }

                case .revertFailClosed:
                    guard config.settings.enforcement == .failClosed else { return .ok }
                    guard failClosedDeadline != nil else {
                        return .error("fail-closed is already confirmed; change it in Settings")
                    }
                    revertFailClosed(reason: "reverted by user")

                // Promiscuous and paranoid mode cannot both be on.
                case .setPanic(let on):
                    try mutateConfig {
                        $0.panic = on
                        if on { $0.paranoid = false }
                    }

                case .setParanoid(let on):
                    try mutateConfig {
                        $0.paranoid = on
                        if on { $0.panic = false }
                    }

                case .refreshFeeds:
                    if let last = lastForcedFeedRefresh, Date().timeIntervalSince(last) < 60 {
                        return .error("feeds were refreshed less than a minute ago")
                    }
                    lastForcedFeedRefresh = Date()
                    refreshFeeds(force: true)
                    networksTried = .distantPast
                    refreshNetworks()

                case .importList(let name, let text, let use):
                    try importList(name: name, text: text, use: use)

                case .extendList(let id, let text):
                    try extendList(id: id, text: text)

                case .listText(let id):
                    return .listText(String(decoding: try savedText(id), as: UTF8.self))

                case .changeEntries(let id, let entries, let change):
                    let all = FeedParser.parse(String(decoding: try savedText(id), as: UTF8.self))
                        .changed(Set(entries), change)
                    guard all.count > 0 else {
                        throw ValidationError("That would leave the list empty. Remove the whole list instead.")
                    }
                    try saveEntries(all, of: id)

                case .matchLists(let seen):
                    return .listMatches(try matches(seen))

                case .exportBackup(let settings, let rules):
                    return .backup(try backup(settings: settings, rules: rules))

                case .importBackup(let b, let replaceRules):
                    try importBackup(b, replaceRules: replaceRules)

                case .statistics(let hours):
                    return .statistics(stats.summary(hours: hours))

                case .liveTraffic:
                    return .liveTraffic(live.totals(now: ProcessInfo.processInfo.systemUptime))

                case .clearStatistics:
                    stats = TrafficStats()
                    live = ActiveTraffic()
                    recent = Ring(capacity: recent.capacity)
                    let files = try? FileManager.default.contentsOfDirectory(atPath: Paths.statistics)
                    for f in files ?? [] { unlink(Paths.statistics + "/" + f) }
                }
                return .ok
            } catch {
                return .error("\(error)")
            }
        }

        /// What follows from new settings, once they are saved. With `confirm`,
        /// fail-closed goes back to fail-open unless the user confirms it.
        private func settingsChanged(from old: Settings, confirm: Bool) {
            let new = config.settings
            if confirm {
                armFailClosedRevert()
            } else if new.enforcement == .failOpen {
                failClosedDeadline = nil
            }
            if new.enabledFeeds != old.enabledFeeds || new.customFeeds != old.customFeeds {
                removeOldLists()
                refreshFeeds(force: false)
            }
            if new.blockedASNs != old.blockedASNs { networksTried = .distantPast }
            refreshNetworks()
            server?.broadcast(.feeds(feedStatuses()))
            server?.broadcast(.status(status()))
        }

        private func snapshot(flowLimit: Int) -> DaemonSnapshot {
            DaemonSnapshot(
                status: status(), config: config, prompts: prompts,
                flows: Array(FlowEvent.latestPerFlow(recent.elements).suffix(flowLimit)),
                feeds: feedStatuses())
        }

        private var listEntries = Memo<PolicySnapshot.Lists, (countries: Int, feeds: Int)>()

        private func status() -> DaemonStatus {
            let entries = listEntries.value(for: policy.lists()) {
                (
                    policy.countries.reduce(0) { $0 + $1.set.cidrs.count },
                    policy.feeds.reduce(0) { $0 + $1.set.cidrs.count }
                        + policy.networks.reduce(0) { $0 + $1.set.cidrs.count }
                )
            }
            return DaemonStatus(
                version: Daemon.version, monitor: monitor?.backend ?? "none", pfActive: pf.active,
                pfError: pf.lastError, failClosedRevertDeadline: failClosedDeadline,
                dnsHelperRunning: dnsHelper?.running ?? false, droppedEvents: dropped,
                countryEntries: entries.countries, feedEntries: entries.feeds,
                dnsNames: dns.count, dnsHelperRestarts: dnsHelper?.restarts ?? 0, pfRepairs: pf.repairs,
                trackedFlows: flows.count)
        }

        /// Cuts connections that were open before a single-address block.
        private func killStates(for r: Rule) {
            if r.action == .block, !r.isAppOnly, case .network(let c) = r.target, c.isHost {
                pf.killStates(to: c.network)
            }
        }

        // MARK: Prompts

        /// Drops waiting prompts that need no answer any more and tells the app.
        private func resolvePrompts(where done: (PromptRequest) -> Bool) {
            let resolved = prompts.filter(done)
            guard !resolved.isEmpty else { return }
            prompts.removeAll { p in resolved.contains { $0.id == p.id } }
            for p in resolved { server?.broadcast(.promptResolved(p.id)) }
        }

        private func apply(_ decision: PromptDecision, to p: PromptRequest) throws {
            let destKey = "\(p.app.pid)|\(p.hostname.map(Domain.registrable) ?? p.remote.description)"
            try checkOpensNothingBlocked(decision, p)
            if !p.app.isIdentified {
                switch decision {
                case .blockForApp, .blockUntil(_, true, _), .allowAlways(.everything), .allowUntil(.everything, _):
                    throw ValidationError(
                        "This program could not be identified, so a rule for it alone could match any other.")
                case .allowAlways, .allowUntil:
                    if config.settings.approvalsPerApp {
                        throw ValidationError(
                            "This program could not be identified, so its approval could go to any other.")
                    }
                default: break
                }
            }
            if let until = decision.until {
                let wait = until.timeIntervalSinceNow
                guard wait >= PromptDecision.shortest - 5, wait <= PromptDecision.longest + 60 else {
                    throw ValidationError("choose a time between a minute and a year")
                }
            }
            switch decision {
            case .ignoreOnce:
                break
            case .ignoreUntil(let until):
                try mutateConfig { c in
                    c.ignored = c.ignored.filter { $0.value > Date() }
                    guard c.ignored.count < Config.maxIgnored || c.ignored[p.coalescingKey] != nil else {
                        throw ValidationError("too many ignored destinations")
                    }
                    c.ignored[p.coalescingKey] = until
                }
            case .blockOnce:
                // For one app if it is known, otherwise for every app.
                let known = p.app.isIdentified
                let rule = Rule(
                    action: .block, target: .network(CIDR(host: p.remote.unmapped)),
                    appIdentity: known ? p.app.identity : nil, appName: known ? p.app.displayName : nil, appOnly: known)
                guard !Rule.protectedApps.contains(p.app.identity) else {
                    throw ValidationError("macOS needs this service for every app's network access")
                }
                tempRules.append((rule, Date().addingTimeInterval(15 * 60)))
                // Answering many at once then costs one reload.
                rebuildPolicy(now: false)
            case .allowUntil(let scope, let until):
                guard let target = p.target(for: scope) else { throw ValidationError("scope not valid for allow") }
                let rule = try Rule(
                    action: .allow, target: target, appIdentity: p.app.identity, appName: p.app.displayName,
                    expires: until, fromPrompt: true
                ).validated()
                try mutateConfig { try $0.addRule(rule) }
            case .blockUntil(let scope, let appOnly, let until):
                // A blocked country has no end time.
                guard scope != .country, let target = p.target(for: scope) else {
                    throw ValidationError("invalid scope")
                }
                let rule = try Rule(
                    action: .block, target: target, appIdentity: p.app.identity, appName: p.app.displayName,
                    appOnly: appOnly || scope == .everything, expires: until
                ).validated()
                try mutateConfig { try $0.addRule(rule) }
                if scope != .everything && !rule.isAppOnly { pf.killStates(to: p.remote) }
            case .allowOnce:
                allowOnce[destKey] = Date().addingTimeInterval(3600)
                if !policy.evaluate(
                    app: p.app.identity, hostname: p.hostname, ip: p.remote, port: p.remotePort, proto: p.proto
                ).allowed {
                    let until = Date().addingTimeInterval(15 * 60)
                    if config.settings.approvalsPerApp {
                        let rule = Rule(
                            action: .allow, target: .network(CIDR(host: p.remote.unmapped)),
                            appIdentity: p.app.identity, appName: p.app.displayName, appOnly: true, fromPrompt: true)
                        tempRules.append((rule, until))
                    } else {
                        tempAllow[p.remote] = until
                    }
                    rebuildPolicy(now: true)
                }
            case .allowAlways(let scope):
                guard let target = p.target(for: scope) else { throw ValidationError("scope not valid for allow") }
                let rule = try Rule(
                    action: .allow, target: target, appIdentity: p.app.identity, appName: p.app.displayName,
                    fromPrompt: true
                ).validated()
                try mutateConfig { try $0.addRule(rule) }
            case .blockForApp(let scope):
                guard let target = p.target(for: scope) else { throw ValidationError("invalid scope") }
                let rule = try Rule(
                    action: .block, target: target, appIdentity: p.app.identity, appName: p.app.displayName,
                    appOnly: true
                ).validated()
                try mutateConfig { try $0.addRule(rule) }
            case .block(let scope):
                if scope == .country {
                    guard let code = p.country else { throw ValidationError("destination country unknown") }
                    try mutateConfig { c in
                        if !c.settings.blockedCountries.contains(code) { c.settings.blockedCountries.append(code) }
                    }
                } else {
                    guard let target = p.target(for: scope) else { throw ValidationError("invalid scope") }
                    let rule = try Rule(
                        action: .block, target: target, appIdentity: p.app.identity, appName: p.app.displayName
                    ).validated()
                    try mutateConfig { try $0.addRule(rule) }
                }
                if scope != .everything { pf.killStates(to: p.remote) }
            }
            // Asks again after a minute, or once the address is open to the app again.
            let quiet: TimeInterval = decision == .blockOnce ? 15 * 60 : 60
            snoozed[p.coalescingKey] = Date().addingTimeInterval(quiet)
        }

        /// An answer needs no administrator, so it must not open what a rule or list blocks: not
        /// the server itself, and not others in a wide range around it.
        private func checkOpensNothingBlocked(_ decision: PromptDecision, _ p: PromptRequest) throws {
            let range: CIDR
            switch decision {
            case .block, .blockForApp, .blockOnce, .blockUntil, .ignoreOnce, .ignoreUntil: return
            case .allowOnce: range = CIDR(host: p.remote.unmapped)
            case .allowAlways(let scope), .allowUntil(let scope, _):
                if case .network(let c)? = p.target(for: scope) {
                    range = c
                } else {
                    range = CIDR(host: p.remote.unmapped)
                }
            }
            guard
                policy.blocks(range)
                    || config.effectiveRules.contains(where: {
                        guard $0.action == .block, $0.isAppOnly, $0.appIdentity == p.app.identity,
                            case .network(let c) = $0.target
                        else { return false }
                        return c.overlaps(range)
                    })
            else { return }
            throw ValidationError(
                range.isHost
                    ? "A rule or list blocks \(p.remote). Change that in Informant's window first."
                    : "A rule or list blocks part of \(range). Allow only the address or website, or add a rule in Informant's window."
            )
        }

        /// Whether the user wants to be asked now.
        private var asks: Bool { config.settings.mode == .ask && !config.panic && !config.paranoid }

        private func maybePrompt(_ e: FlowEvent) {
            guard asks else { return }
            switch e.verdict.reason {
            case .defaultAllow, .defaultBlock, .allowRule, .temporaryAllow: break
            default: return
            }
            let ip = e.remote
            // Wait briefly for the DNS name so the prompt can show it.
            Daemon.queue.asyncAfter(deadline: .now() + 0.3) { [weak self] in
                // The mode can have changed since.
                guard let self = self, self.asks else { return }
                let hostname = e.hostname ?? self.dns.name(for: ip)
                let destKey = "\(e.app.pid)|\(hostname.map(Domain.registrable) ?? ip.description)"
                if self.allowOnce[destKey] != nil { return }
                if self.config.settles(app: e.app.identity, ip: ip, hostname: hostname, country: e.country) { return }
                let v = self.policy.evaluate(
                    app: e.app.identity, hostname: hostname, ip: ip, port: e.remotePort, proto: e.proto)
                // Its name may have turned out to be on a list.
                if self.isSettledByList(v) { return }
                let req = PromptRequest(
                    app: e.app, remote: ip, remotePort: e.remotePort, proto: e.proto,
                    hostname: hostname, country: e.country, held: !e.verdict.allowed,
                    flaggedBy: v.flaggedBy.map { self.config.settings.listNames[$0] ?? $0 })
                if let until = self.snoozed[req.coalescingKey], until > Date() { return }
                if let until = self.config.ignored[req.coalescingKey], until > Date() { return }
                guard !self.prompts.contains(where: { $0.coalescingKey == req.coalescingKey }) else { return }
                if self.prompts.count >= 50 { self.dropPrompt() }
                self.prompts.append(req)
                self.server?.broadcast(.prompt(req))
            }
        }

        /// Drops the oldest prompt of the app that has the most, so that one app cannot push out
        /// what others ask. Tells the app too, or it would keep the prompt.
        private func dropPrompt() {
            let counts = Dictionary(grouping: prompts, by: \.app.identity).mapValues(\.count)
            let most = counts.values.max()
            guard let i = prompts.firstIndex(where: { counts[$0.app.identity] == most }) else { return }
            server?.broadcast(.promptResolved(prompts.remove(at: i).id))
        }

        // MARK: Flow events

        private func monitorEvent(_ e: FlowMonitor.Event) {
            switch e {
            case .removed(let key):
                overflow.remove(key)
                unconnected[key] = nil
                setOverride(key, nil)
                _ = finish(key)
            case .update(let s):
                if s.remote.isUnspecified || s.remotePort == 0 {
                    // A UDP socket can be disconnected and then send anywhere.
                    if s.proto == .udp, flows[s.key] != nil { _ = finish(s.key) }
                    // Not connected yet: look up the app now, while the process exists.
                    if flows[s.key] == nil {
                        let app = identity.info(pid: s.pid, fallbackName: s.processName, creator: s.creator).identity
                        if s.proto == .udp, s.localPort != 0,
                            unconnected.count < 10_000 || (policy.appRules[app] != nil && unconnected.count < 20_000),
                            unconnected[s.key]?.port != s.localPort
                        {
                            unconnected[s.key] = (app, s.localPort)
                            setOverride(s.key, policy.unconnectedOverride(app: app, localPort: s.localPort))
                        }
                    }
                    return
                }
                unconnected[s.key] = nil
                if s.remote.isLoopback {
                    setOverride(s.key, nil)
                    return
                }
                // Built only when needed: this runs for every socket every two seconds.
                var closedKey: String { "\(s.key)|\(s.localPort)|\(s.remote)|\(s.remotePort)" }
                // A UDP socket can be pointed at another address: a new connection,
                // though its byte counts carry on.
                var counted: (UInt64, UInt64) = (0, 0)
                if let e = flows[s.key]?.event, e.remote != s.remote || e.remotePort != s.remotePort,
                    let old = finish(s.key)
                {
                    counted = (old.countedIn, old.countedOut)
                }
                if var t = flows[s.key] {
                    if t.event.localPort != s.localPort || t.interface != s.interface {
                        t.event.localPort = s.localPort
                        t.interface = s.interface
                        updateOverride(s.key, t)
                    }
                    let stateChanged = t.event.state != s.state
                    t.event.bytesIn = max(t.event.bytesIn, s.bytesIn)
                    t.event.bytesOut = max(t.event.bytesOut, s.bytesOut)
                    t.event.state = s.state
                    count(&t)
                    flows[s.key] = t
                    if stateChanged {
                        t.event.time = Date()
                        emit(t.event)
                    }
                    if s.state == .closed {
                        flows[s.key] = nil
                        setOverride(s.key, nil)
                        // Later reports about it are not a new connection.
                        _ = recentlyClosed.insert(closedKey)
                    }
                    return
                }
                // A short connection may already be closed when first seen.
                // Record it once and still prompt for it.
                if s.state == .closed {
                    guard recentlyClosed.insert(closedKey) else { return }
                }
                if overflow.contains(s.key) { return }
                let app = identity.info(pid: s.pid, fallbackName: s.processName, creator: s.creator)
                // A full table takes in only apps with rules of their own, so their rules still
                // apply, up to twice the size. The rest are left out, and stay out until they close.
                if flows.count >= Daemon.maxFlows,
                    policy.appRules[app.identity] == nil || flows.count >= 2 * Daemon.maxFlows
                {
                    if overflow.count >= 4 * Daemon.maxFlows { overflow.removeAll() }
                    overflow.insert(s.key)
                    return
                }
                let hostname = dns.name(for: s.remote)
                // The app may use an older DNS answer, from before the list was turned on.
                if let h = hostname { learnListed([DNSRecord(ip: s.remote.unmapped, name: h)]) }
                let ev = FlowEvent(
                    id: nextFlowID, time: Date(), app: app, proto: s.proto, localPort: s.localPort,
                    remote: s.remote, remotePort: s.remotePort, hostname: hostname,
                    country: geo?.countryCode(s.remote), state: s.state, bytesIn: s.bytesIn,
                    bytesOut: s.bytesOut,
                    verdict: policy.evaluate(
                        app: app.identity, hostname: hostname, ip: s.remote, port: s.remotePort, proto: s.proto,
                        interface: s.interface))
                nextFlowID += 1
                var t = Tracked(
                    event: ev, prompted: true, interface: s.interface, countedIn: counted.0, countedOut: counted.1)
                countNew(&t)
                if s.state != .closed {
                    flows[s.key] = t
                    updateOverride(s.key, t)
                }
                if hostname == nil { unnamed.add(ip: s.remote.unmapped, key: s.key, id: ev.id) }
                emit(ev)
                maybePrompt(ev)
            }
        }

        /// Ends a connection in the records and returns it.
        private func finish(_ key: String) -> Tracked? {
            guard var t = flows.removeValue(forKey: key) else { return nil }
            t.event.state = .closed
            t.event.time = Date()
            emit(t.event)
            return t
        }

        // MARK: App rules

        private func updateOverride(_ key: String, _ t: Tracked) {
            let e = t.event
            setOverride(
                key,
                policy.override(
                    app: e.app.identity, hostname: e.hostname, proto: e.proto, localPort: e.localPort,
                    remote: e.remote, remotePort: e.remotePort, interface: t.interface))
        }

        /// Records what pf must do with one connection. Changes made in one go
        /// are loaded together.
        private func setOverride(_ key: String, _ o: AppOverride?) {
            guard overrides[key] != o else { return }
            overrides[key] = o
            guard !overridesDirty else { return }
            overridesDirty = true
            Daemon.queue.async { [weak self] in self?.loadOverrides() }
        }

        private func loadOverrides() {
            guard overridesDirty else { return }
            overridesDirty = false
            pf.applyOverrides(Array(overrides.values))
        }

        /// Applies a changed policy to connections that are already open.
        private func reevaluateFlows() {
            for (key, var t) in flows {
                updateOverride(key, t)
                let e = t.event
                let v = policy.evaluate(
                    app: e.app.identity, hostname: e.hostname, ip: e.remote, port: e.remotePort, proto: e.proto,
                    interface: t.interface)
                guard v != e.verdict else { continue }
                t.event.verdict = v
                flows[key] = t
                emit(t.event)
            }
            for (key, u) in unconnected {
                setOverride(key, policy.unconnectedOverride(app: u.app, localPort: u.port))
            }
            loadOverrides()
        }

        // MARK: Statistics

        private func countNew(_ t: inout Tracked) {
            if Date() < statsBaselineUntil {
                t.countedIn = t.event.bytesIn
                t.countedOut = t.event.bytesOut
                return
            }
            let e = t.event
            stats.record(
                app: e.app, place: TrafficStats.place(country: e.country, ip: e.remote), port: e.remotePort,
                proto: e.proto, TrafficCounter(connections: 1, blocked: e.verdict.allowed ? 0 : 1))
            if !e.verdict.allowed { addLive(e) { $0.blocked += 1 } }
            count(&t)
        }

        /// Adds the bytes transferred since the last call.
        private func count(_ t: inout Tracked) {
            let e = t.event
            guard e.bytesIn > t.countedIn || e.bytesOut > t.countedOut else { return }
            let new = TrafficCounter(
                bytesIn: e.bytesIn - min(t.countedIn, e.bytesIn),
                bytesOut: e.bytesOut - min(t.countedOut, e.bytesOut))
            stats.record(
                app: e.app, place: TrafficStats.place(country: e.country, ip: e.remote), port: e.remotePort,
                proto: e.proto, new)
            if e.verdict.allowed {
                addLive(e) {
                    $0.bytesIn &+= new.bytesIn
                    $0.bytesOut &+= new.bytesOut
                    guard e.verdict.decision == .approved else { return }
                    $0.approvedIn &+= new.bytesIn
                    $0.approvedOut &+= new.bytesOut
                }
            }
            t.countedIn = max(t.countedIn, e.bytesIn)
            t.countedOut = max(t.countedOut, e.bytesOut)
        }

        private func addLive(_ e: FlowEvent, _ change: (inout PlaceTraffic) -> Void) {
            live.add(e.remote.unmapped, country: e.country, now: ProcessInfo.processInfo.systemUptime, change)
        }

        private func loadStatistics() {
            let files = (try? FileManager.default.contentsOfDirectory(atPath: Paths.statistics)) ?? []
            for f in files where f.hasSuffix(".json") {
                guard let day = Int(f.dropLast(5)),
                    let data = FileManager.default.contents(atPath: Paths.statistics + "/" + f),
                    let saved = try? JSONDecoder().decode(TrafficStats.Day.self, from: data)
                else { continue }
                stats.load(day: day, saved)
            }
        }

        private func saveStatistics() {
            for day in stats.prune() { unlink(Paths.statistics + "/\(day).json") }
            for day in stats.unsaved {
                guard let d = stats.days[day], let data = try? JSONEncoder().encode(d) else { continue }
                do {
                    try FileSecurity.writeAtomically(data, to: Paths.statistics + "/\(day).json")
                    stats.markSaved(day)
                } catch {
                    os_log("could not save statistics: %{public}@", log: log, type: .error, "\(error)")
                }
            }
        }

        private func emit(_ e: FlowEvent) {
            recent.append(e)
            // A timer runs only while there is something to send.
            if outbox.isEmpty {
                Daemon.queue.asyncAfter(deadline: .now() + 0.5) { [weak self] in self?.flushOutbox() }
            }
            if outbox.count < 2000 { outbox.append(e) } else { dropped += 1 }
        }

        private func flushOutbox() {
            guard !outbox.isEmpty else { return }
            let batch = outbox
            outbox.removeAll(keepingCapacity: true)
            if server.hasClients { server.broadcast(.flows(batch)) }
        }

        // MARK: DNS

        /// Each answer can need pf, so those that arrive together share one
        /// pfctl call per table.
        private func dnsRecords(_ all: [DNSRecord]) {
            let records = all.filter { $0.server.map(network.trusts) ?? false }
            guard !records.isEmpty else { return }
            for r in records { dns.insert(ip: r.ip, name: r.name) }
            learnListed(records)
            var block = [IPAddress](), allow = [IPAddress](), answers = [IPAddress]()
            var changed = false
            let rules = config.effectiveRules
            for r in records where domainAddresses.learn(ip: r.ip, name: r.name) {
                for rule in rules {
                    guard case .domain(let d) = rule.target, Domain.matches(host: r.name, domain: d) else { continue }
                    changed = true
                    // Rules for one app match the name at once; the rebuild adds the address.
                    if rule.isAppOnly { continue }
                    if rule.action == .block {
                        block.append(r.ip)
                    } else if !rule.isFromPrompt {
                        allow.append(r.ip)
                    } else if !policy.blocks(CIDR(host: r.ip.unmapped))
                        && (config.settings.allowPrivateNetworks || !SpecialRanges.reserved.contains(r.ip.unmapped))
                    {
                        answers.append(r.ip)
                    }
                }
            }
            // The app connects as soon as it gets this answer, so add the address
            // to pf right away, then rebuild the full policy.
            if !config.panic && !config.paranoid {
                addToTable(PFCompiler.Table.allow, allow)
                addToTable(PFCompiler.Table.answers, answers)
                addToTable(PFCompiler.Table.block, block)
            }
            for r in records { nameRecentFlows(to: r.ip, r.name) }
            if changed { rebuildPolicy(now: false) }
        }

        /// If a name is on a list, applies the list to its address at once: the
        /// app connects as soon as it has the DNS answer.
        private func learnListed(_ records: [DNSRecord]) {
            var block = [IPAddress](), allow = [IPAddress]()
            var changed = false
            for r in records {
                for id in listedNames.learn(ip: r.ip, name: r.name, ttl: r.ttl) {
                    changed = true
                    switch config.settings.use(of: id) {
                    case .allow: allow.append(r.ip)
                    case .block: block.append(r.ip)
                    case .flag: break
                    }
                }
            }
            guard changed else { return }
            policy.setListNames(listedNames.sets, config.settings)
            if !config.panic && !config.paranoid {
                addToTable(PFCompiler.Table.allowListNames, allow)
                addToTable(PFCompiler.Table.feedNames, block)
            }
            rebuildPolicy(now: false)
        }

        /// pfctl calls for single DNS answers in the last second, and addresses waiting for the
        /// next shared call.
        private var quickAdds: (second: Int, count: Int) = (0, 0)
        private var waitingAdds: [String: [IPAddress]] = [:]

        /// Adds addresses to a pf table at once, as the app connects right after its DNS answer.
        /// Whoever runs a listed domain can send endless answers, so past 50 calls a second
        /// they wait a moment and go together.
        private func addToTable(_ table: String, _ ips: [IPAddress]) {
            guard !ips.isEmpty else { return }
            let second = Int(ProcessInfo.processInfo.systemUptime)
            if quickAdds.second != second { quickAdds = (second, 0) }
            if quickAdds.count < 50 && waitingAdds.isEmpty {
                quickAdds.count += 1
                pf.addToTable(table, ips)
                return
            }
            if waitingAdds.isEmpty {
                Daemon.queue.asyncAfter(deadline: .now() + 0.2) { [weak self] in
                    guard let self = self else { return }
                    let waiting = self.waitingAdds
                    self.waitingAdds = [:]
                    guard !self.config.panic && !self.config.paranoid else { return }
                    for (t, list) in waiting { self.pf.addToTable(t, Array(Set(list).prefix(10_000))) }
                }
            }
            if waitingAdds[table, default: []].count < 10_000 { waitingAdds[table, default: []] += ips }
        }

        /// Names connections and prompts that were seen just before their DNS answer.
        private func nameRecentFlows(to ip: IPAddress, _ name: String) {
            // Looked up once, not for each connection: a list can name thousands.
            var recentByID: [UInt64: FlowEvent]?
            for u in unnamed.take(ip: ip) {
                if var t = flows[u.key], t.event.id == u.id {
                    t.event.hostname = name
                    t.event.verdict = policy.evaluate(
                        app: t.event.app.identity, hostname: name, ip: t.event.remote, port: t.event.remotePort,
                        proto: t.event.proto, interface: t.interface)
                    flows[u.key] = t
                    updateOverride(u.key, t)
                    emit(t.event)
                } else if var e = {
                    if recentByID == nil {
                        recentByID = Dictionary(recent.elements.map { ($0.id, $0) }, uniquingKeysWith: { _, b in b })
                    }
                    return recentByID?[u.id]
                }() {
                    e.hostname = name
                    emit(e)
                }
            }
            let now = Date()
            for p in prompts
            where p.hostname == nil && p.remote.unmapped == ip && now.timeIntervalSince(p.created) <= unnamed.window {
                var named = p
                named.hostname = name
                let flaggedBy = policy.evaluate(
                    app: p.app.identity, hostname: name, ip: p.remote, port: p.remotePort, proto: p.proto
                ).flaggedBy
                named.flaggedBy = flaggedBy.map { config.settings.listNames[$0] ?? $0 }
                // Already asking this app about the same website, or a rule covers it.
                if prompts.contains(where: { $0.id != p.id && $0.coalescingKey == named.coalescingKey })
                    || config.settles(app: p.app.identity, ip: p.remote, hostname: name, country: p.country)
                {
                    resolvePrompts { $0.id == p.id }
                } else if let i = prompts.firstIndex(where: { $0.id == p.id }) {
                    prompts[i] = named
                    server?.broadcast(.prompt(named))
                }
            }
        }

        // MARK: Policy

        private func rebuildPolicy(now: Bool) {
            if !now {
                guard !policyDirty else { return }
                policyDirty = true
                Daemon.queue.asyncAfter(deadline: .now() + 0.3) { [weak self] in self?.rebuildPolicy(now: true) }
                return
            }
            policyDirty = false
            let domains = config.rules.compactMap { r -> String? in
                if case .domain(let d) = r.target { return d }; return nil
            }
            domainAddresses.track(Set(domains), known: dns.entries)
            var current = config
            current.rules += tempRules.map(\.rule)
            // Addresses opened for every app before the setting was turned on.
            if config.settings.approvalsPerApp { tempAllow = [:] }
            let inputs = PolicyInputs(
                config: current, dynamicEssentials: network.essentials, resolutions: domainAddresses.resolutions,
                countrySets: countrySets, networkSets: networkSets, feedSets: feedSets,
                listNameSets: listedNames.sets,
                temporaryAllow: Array(tempAllow.keys), vpnInterfaces: network.vpnInterfaces)
            policy = inputs.build()
            pf.apply(policy)
            reevaluateFlows()
            // A list that just arrived may have settled waiting questions.
            resolvePrompts {
                let v = policy.evaluate(
                    app: $0.app.identity, hostname: $0.hostname, ip: $0.remote, port: $0.remotePort, proto: $0.proto)
                return isSettledByList(v)
            }
        }

        private func isSettledByList(_ v: Verdict) -> Bool {
            switch v.reason {
            case .allowList, .country, .network, .feed: return true
            default: return false
            }
        }

        private func rebuildCountries() {
            let wanted = Set(config.settings.blockedCountries)
            let missing = wanted.subtracting(countrySets.keys)
            countrySets = countrySets.filter { wanted.contains($0.key) }
            guard !missing.isEmpty, let geo = geo else { return }
            let found = geo.addresses(of: missing)
            for code in missing { countrySets[code] = found[code] ?? CIDRSet() }
        }

        private func networkChanged() {
            let n = NetworkState.current(store: watcher?.store)
            guard n != network else { return }
            network = n
            dnsHelper.run(interfaces: n.interfaces)
            rebuildPolicy(now: false)
        }

        // MARK: Fail-closed safety

        private func armFailClosedRevert() {
            let deadline = Date().addingTimeInterval(60)
            failClosedDeadline = deadline
            Daemon.queue.asyncAfter(deadline: .now() + 60) { [weak self] in
                guard let self = self, self.failClosedDeadline == deadline, !self.config.failClosedConfirmed else {
                    return
                }
                self.revertFailClosed(reason: "not confirmed within 60 seconds")
            }
        }

        /// Always reverts in memory and in pf, even if the config cannot be saved.
        private func revertFailClosed(reason: String) {
            os_log("reverting to fail-open: %{public}@", log: log, type: .info, reason)
            failClosedDeadline = nil
            do {
                try mutateConfig { c in
                    c.settings.enforcement = .failOpen
                    c.failClosedConfirmed = false
                }
            } catch {
                config.settings.enforcement = .failOpen
                config.failClosedConfirmed = false
                rebuildPolicy(now: true)
                server?.broadcast(.config(config))
            }
            server?.broadcast(.status(status()))
        }

        // MARK: Config

        private func loadConfig() -> Config {
            guard let data = FileManager.default.contents(atPath: Paths.config) else { return Config() }
            do {
                var c = try IPC.decode(Config.self, from: data)
                c.settings.dropInvalidLists()
                return try c.validated()
            } catch {
                // Never fail closed because of a bad file. Keep it and start with defaults.
                os_log(
                    "config invalid (%{public}@); starting with fail-open defaults", log: log, type: .error, "\(error)")
                rename(Paths.config, Paths.config + ".invalid-\(Int(Date().timeIntervalSince1970))")
                return Config()
            }
        }

        /// Applies a change to a copy of the config, validates and saves it, and
        /// only then makes it live. A failed change leaves everything as it was.
        private func mutateConfig(_ change: (inout Config) throws -> Void) throws {
            var c = config
            try change(&c)
            c = try c.validated()
            try FileSecurity.writeAtomically(try IPC.encode(c), to: Paths.config)
            let countriesChanged = c.settings.blockedCountries != config.settings.blockedCountries
            let listsChanged =
                c.settings.enabledFeeds != config.settings.enabledFeeds
                || c.settings.customFeeds != config.settings.customFeeds
            config = c
            if countriesChanged { rebuildCountries() }
            if listsChanged { loadLists() }
            rebuildPolicy(now: true)
            // One answer can cover other waiting prompts, such as a whole country. Monitoring only
            // promiscuous and paranoid mode ask nothing, so all of them go.
            resolvePrompts {
                !asks
                    || config.settles(app: $0.app.identity, ip: $0.remote, hostname: $0.hostname, country: $0.country)
            }
            server?.broadcast(.config(config))
            server?.broadcast(.status(status()))
            scheduleNextEnd()
        }

        // MARK: Feeds

        private func listPath(_ id: String) -> String { Paths.feeds + "/\(id).txt" }

        private func modified(_ path: String) -> Date? {
            (try? FileManager.default.attributesOfItem(atPath: path)[.modificationDate]) as? Date
        }

        private func loadSavedNetworks() {
            guard let data = FileManager.default.contents(atPath: Paths.networks),
                let saved = ASNRanges.parse(String(decoding: data, as: UTF8.self))
            else { return }
            networkRanges = saved
            networksUpdated = modified(Paths.networks)
        }

        /// Reads lists that were turned on, and lets go of those turned off.
        private func loadLists() {
            let enabled = Set(config.settings.enabledFeeds)
            lists = lists.filter { enabled.contains($0.key) && $0.value.use == savedUse($0.key) }
            feedStatus = feedStatus.filter { enabled.contains($0.key) }
            feedsTried = feedsTried.filter { enabled.contains($0.key) }
            for id in enabled where lists[id] == nil {
                let path = listPath(id)
                guard let data = FileManager.default.contents(atPath: path) else { continue }
                setList(FeedParser.parse(String(decoding: data, as: UTF8.self)), for: id, updated: modified(path))
            }
            rebuildListSets()
        }

        /// Allow lists may name shared services. For the others it makes no
        /// difference here whether they block or only flag.
        private func savedUse(_ id: String) -> ListUse {
            config.settings.use(of: id) == .allow ? .allow : .block
        }

        private func setList(_ all: FeedParseResult, for id: String, updated: Date?) {
            let use = savedUse(id)
            let allowed = use == .allow ? all : all.forBlocking()
            let list = allowed.current()
            lists[id] = LoadedList(
                set: CIDRSet(list.entries), asns: list.asns, domains: DomainSet(list.domains), use: use,
                firstExpiry: list.firstExpiry)
            feedStatus[id] = FeedStatus(
                id: id, lastUpdated: updated, entries: list.count, error: nil,
                networks: list.asns.isEmpty ? nil : list.asns.count,
                domains: list.domains.isEmpty ? nil : list.domains.count,
                expired: allowed.count == list.count ? nil : allowed.count - list.count)
        }

        /// Puts together what each list blocks: its addresses and those of its networks.
        private func rebuildListSets() {
            var partlyUsed = Set<String>()
            feedSets = [:]
            for (id, list) in lists {
                let networks = list.asns.flatMap { networkRanges[$0]?.cidrs ?? [] }
                let all = networks.isEmpty ? list.set : list.set.union(CIDRSet(networks))
                feedSets[id] = list.use == .allow ? all : FeedSanity.withoutShared(all)
                if feedSets[id] != all { partlyUsed.insert(id) }
            }
            networkSets = networkRanges.mapValues { CIDRSet($0.cidrs) }
            // However it got there, a list never blocks a large part of the internet.
            let tooMuch = "not used: it covers too much of the internet"
            let shared = "partly used: addresses of providers that much of the internet runs on are left out"
            for (id, set) in feedSets {
                if FeedSanity.coversTooMuch(set) {
                    feedSets[id] = nil
                    feedStatus[id]?.error = tooMuch
                } else if partlyUsed.contains(id) {
                    feedStatus[id]?.error = shared
                } else if let e = feedStatus[id]?.error, e == tooMuch || e == shared {
                    feedStatus[id]?.error = nil
                }
            }
            listedNames.setLists(lists.filter { feedSets[$0.key] != nil }.mapValues(\.domains))
            for t in flows.values {
                if let h = t.event.hostname { _ = listedNames.learn(ip: t.event.remote.unmapped, name: h) }
            }
        }

        /// The state of every list, and of every network the user blocked.
        private func feedStatuses() -> [FeedStatus] {
            config.settings.allFeeds.map { feed in
                var s = feedStatus[feed.id] ?? FeedStatus(id: feed.id, lastUpdated: nil, entries: 0, error: nil)
                if s.error == nil, s.networks != nil, config.settings.enabledFeeds.contains(feed.id) {
                    s.error = networksError
                }
                return s
            }
                + config.settings.blockedASNs.map { n in
                    let net = networkRanges[n]
                    return FeedStatus(
                        id: "AS\(n)", lastUpdated: net == nil ? nil : networksUpdated, entries: net?.cidrs.count ?? 0,
                        error: networksError, name: net?.name)
                }
        }

        private func importList(name: String, text: String, use: ListUse) throws {
            let list = try usableList(text, allow: use == .allow)
            let title = AppInfo.cleanName(name.trimmingCharacters(in: .whitespacesAndNewlines), limit: 64)
            var feed = FeedSource(
                importedAs: title.isEmpty ? "My list" : title, info: "Imported. Never changes by itself.")
            feed.isAllowList = use == .allow
            try FileSecurity.writeAtomically(Data(list.text.utf8), to: listPath(feed.id))
            do {
                try mutateConfig {
                    $0.settings.customFeeds.append(feed)
                    $0.settings.enabledFeeds.append(feed.id)
                    if use == .flag { $0.settings.flagOnly.append(feed.id) }
                }
            } catch {
                removeOldLists()
                throw error
            }
            refreshNetworks()
            server?.broadcast(.feeds(feedStatuses()))
        }

        private func extendList(id: String, text: String) throws {
            let saved = try savedText(id)
            // Checks the new part first, so that a paste without addresses is an error.
            let allow = savedUse(id) == .allow
            let new = try usableList(text, allow: allow)
            try saveEntries(FeedParser.parse(String(decoding: saved, as: UTF8.self)).adding(new), of: id)
        }

        /// The saved entries of one of the user's own lists.
        private func savedText(_ id: String) throws -> Data {
            guard config.settings.customFeeds.contains(where: { $0.id == id && $0.isImported }),
                let saved = FileManager.default.contents(atPath: listPath(id))
            else { throw ValidationError("That list no longer exists.") }
            return saved
        }

        private func saveEntries(_ list: FeedParseResult, of id: String) throws {
            let all = try usableList(list.text, allow: savedUse(id) == .allow)
            try FileSecurity.writeAtomically(Data(all.text.utf8), to: listPath(id))
            guard config.settings.enabledFeeds.contains(id) else { return }
            setList(all, for: id, updated: Date())
            rebuildListSets()
            rebuildPolicy(now: true)
            refreshNetworks()
            server?.broadcast(.feeds(feedStatuses()))
        }

        private func matches(_ seen: [SeenAddress]) throws -> [String: [Int]] {
            guard seen.count <= SeenAddress.maxPerRequest else { throw ValidationError("too many addresses") }
            // Names this long in total do not occur, and would hold up everything else.
            guard seen.reduce(0, { $0 + ($1.host?.utf8.count ?? 0) }) <= 4 << 20 else {
                throw ValidationError("names too long")
            }
            let names = seen.map { $0.host.map(DomainSet.Name.init) ?? DomainSet.Name("") }
            var out: [String: [Int]] = [:]
            for (id, set) in feedSets where config.settings.use(of: id) != .allow {
                let domains = lists[id]?.domains ?? DomainSet()
                let found = seen.indices.filter { i in
                    set.contains(seen[i].ip.unmapped) || domains.covers(names[i])
                }
                if !found.isEmpty { out[id] = found }
            }
            return out
        }

        /// Reads lists again in which an entry's last day is over.
        /// Removes rules and ignored destinations whose time is up. The policy already skips
        /// ended rules; this rebuilds pf without them and keeps the saved file small.
        private func dropEndedAnswers(now: Date) {
            guard
                config.rules.contains(where: { $0.hasEnded(at: now) })
                    || config.ignored.values.contains(where: { $0 <= now })
            else { return }
            do {
                try mutateConfig { c in
                    c.rules.removeAll { $0.hasEnded(at: now) }
                    c.ignored = c.ignored.filter { $0.value > now }
                }
            } catch {
                // They stop counting anyway: the policy leaves ended rules out.
                os_log("could not remove ended rules: %{public}@", log: log, type: .error, "\(error)")
                rebuildPolicy(now: true)
            }
        }

        /// The next time a rule or ignored destination ends, and the wait set up for it.
        private var nextEnd: Date?

        /// Ends timed answers on time, not at the next housekeeping.
        private func scheduleNextEnd() {
            let now = Date()
            let ends = config.rules.compactMap(\.expires) + Array(config.ignored.values)
            guard let next = ends.filter({ $0 > now }).min(), nextEnd.map({ next < $0 || $0 <= now }) ?? true else {
                return
            }
            nextEnd = next
            Daemon.queue.asyncAfter(deadline: .now() + min(next.timeIntervalSince(now), 3600) + 0.5) { [weak self] in
                guard let self = self else { return }
                self.nextEnd = nil
                self.dropEndedAnswers(now: Date())
                self.scheduleNextEnd()
            }
        }

        private func dropExpired() {
            let today = EntryNote.day()
            let due = lists.filter { $0.value.firstExpiry.map { $0 < today } ?? false }.keys
            guard !due.isEmpty else { return }
            for id in due { lists[id] = nil }
            loadLists()
            rebuildPolicy(now: false)
            server?.broadcast(.feeds(feedStatuses()))
        }

        private func backup(settings: Bool, rules: Bool) throws -> Backup {
            var b = Backup()
            if rules { b.rules = config.rules }
            guard settings else { return b }
            b.settings = config.settings
            var size = 0
            b.lists = try config.settings.customFeeds.filter(\.isImported).map { feed in
                guard let data = FileManager.default.contents(atPath: listPath(feed.id)) else {
                    throw ValidationError(
                        "The addresses of the list \"\(feed.name)\" are missing. Remove it and try again.")
                }
                size += data.count
                guard size <= Backup.maxListBytes else {
                    throw ValidationError("Your lists are too large to export. Export only the rules instead.")
                }
                return Backup.SavedList(id: feed.id, text: String(decoding: data, as: UTF8.self))
            }
            return b
        }

        /// Checks everything again, whatever the app did, and applies all of it or nothing.
        private func importBackup(_ raw: Backup, replaceRules: Bool) throws {
            let b = try raw.checked().withFreshListIDs()
            let lists = try (b.lists ?? []).map { saved -> (id: String, text: String) in
                (saved.id, try usableList(saved.text, allow: b.settings?.use(of: saved.id) == .allow).text)
            }
            let old = config.settings
            let confirm = b.settings?.enforcement == .failClosed
            do {
                for l in lists { try FileSecurity.writeAtomically(Data(l.text.utf8), to: listPath(l.id)) }
                try mutateConfig { c in
                    if let s = b.settings { c.settings = s }
                    // Even if it was on already: other settings may have cut the connection.
                    if confirm { c.failClosedConfirmed = false }
                    if let r = b.rules { try c.addRules(r, replacingAll: replaceRules) }
                }
            } catch {
                removeOldLists()
                throw error
            }
            if b.settings != nil { settingsChanged(from: old, confirm: confirm) }
        }

        /// Reads an imported list. Refuses it if it is empty, too long or covers too much.
        private func usableList(_ text: String, allow: Bool) throws -> FeedParseResult {
            let parsed = FeedParser.parse(text)
            let list = allow ? parsed : parsed.forBlocking()
            switch FeedSanity.check(newCount: list.count, previousCount: nil, set: CIDRSet(list.entries)) {
            case .reject(let why): throw ValidationError(why)
            case .accept:
                guard list.notes.isEmpty || list.text.utf8.count <= Backup.maxListBytes else {
                    throw ValidationError("This list is too large with its notes. Use shorter ones, or none.")
                }
                return list
            }
        }

        /// Deletes the saved entries of lists that were removed.
        private func removeOldLists() {
            let known = Set(config.settings.allFeeds.map { $0.id + ".txt" } + ["_networks.txt"])
            for file in (try? FileManager.default.contentsOfDirectory(atPath: Paths.feeds)) ?? []
            where !known.contains(file) {
                unlink(Paths.feeds + "/" + file)
            }
        }

        // MARK: Networks

        private var wantedByLists: Set<UInt32> {
            Set(config.settings.enabledFeeds.flatMap { lists[$0]?.asns ?? [] })
        }

        /// Looks up the addresses of blocked networks: at once when the user adds
        /// one or turns on a list, at most daily when a list grows, and weekly to
        /// stay current.
        private func refreshNetworks() {
            let byHand = Set(config.settings.blockedASNs)
            let wanted = byHand.union(wantedByLists)
            guard !wanted.isEmpty, !networksInFlight else { return }
            let age = Date().timeIntervalSince(networksUpdated ?? .distantPast)
            let missing = wanted.subtracting(networkRanges.keys)
            // A list that was just turned on. One that only gained a few networks can wait.
            let newList = config.settings.enabledFeeds.contains { id in
                let asns = lists[id]?.asns ?? []
                return asns.filter { missing.contains($0) }.count * 10 > asns.count
            }
            let urgent = newList || !missing.isDisjoint(with: byHand) || networkRanges.isEmpty
            guard urgent || age > FeedCatalog.networkRefreshInterval || (!missing.isEmpty && age > 86400) else {
                return
            }
            // After a failure, wait before trying again.
            guard Date().timeIntervalSince(networksTried) > 3000 else { return }
            networksTried = Date()
            networksInFlight = true
            downloads.addOperation { [weak self] in
                let outcome = Result { try FeedFetcher.fetchNetworks(wanted) }
                Daemon.queue.async { self?.finishNetworks(outcome) }
            }
        }

        private func finishNetworks(_ outcome: Result<[UInt32: ASNetwork], Error>) {
            networksInFlight = false
            switch outcome {
            case .failure(let e):
                networksError = "could not look up networks: \(e)"
            case .success(let found):
                if let (n, _) = found.first(where: { FeedSanity.isTooLargeForANetwork(CIDRSet($0.value.cidrs)) }) {
                    networksError = "the routing table was refused: AS\(n) covers too much of the internet"
                    break
                }
                do {
                    try FileSecurity.writeAtomically(Data(ASNRanges.text(found).utf8), to: Paths.networks)
                    networkRanges = found
                    networksUpdated = Date()
                    networksTried = .distantPast
                    networksError = nil
                    rebuildListSets()
                    rebuildPolicy(now: false)
                } catch {
                    networksError = "could not save networks: \(error)"
                }
            }
            server?.broadcast(.feeds(feedStatuses()))
            // More may have been added in the meantime.
            if networksError == nil { refreshNetworks() }
        }

        private var feedsInFlight = Set<String>()
        private var feedsTried: [String: Date] = [:]
        /// Two at a time, so that many lists do not mean many helpers at once.
        private let downloads: OperationQueue = {
            let q = OperationQueue()
            q.maxConcurrentOperationCount = 2
            q.qualityOfService = .utility
            return q
        }()

        private func refreshFeeds(force: Bool) {
            let enabled = Set(config.settings.enabledFeeds)
            for feed in config.settings.allFeeds
            where enabled.contains(feed.id) && !feed.isImported && !feedsInFlight.contains(feed.id) {
                let last = feedStatus[feed.id]?.lastUpdated ?? .distantPast
                // Every 12 to 13 hours, so installs don't all fetch at once.
                let interval = FeedCatalog.refreshInterval + Double(abs(feed.id.hashValue % 3600))
                // After a failure, wait: some publishers block clients that ask too often.
                let tried = feedsTried[feed.id] ?? .distantPast
                guard force || (Date().timeIntervalSince(last) > interval && Date().timeIntervalSince(tried) > 3000)
                else { continue }
                feedsTried[feed.id] = Date()
                feedsInFlight.insert(feed.id)
                let previous = feedStatus[feed.id]
                downloads.addOperation { [weak self] in
                    let outcome = Result { try FeedFetcher.fetch(feed) }
                    Daemon.queue.async { self?.finishFeed(feed, previous: previous, outcome) }
                }
            }
        }

        private func finishFeed(_ feed: FeedSource, previous: FeedStatus?, _ outcome: Result<FeedParseResult, Error>) {
            feedsInFlight.remove(feed.id)
            // Removed or turned off while it was downloading.
            guard config.settings.allFeeds.contains(feed), config.settings.enabledFeeds.contains(feed.id) else {
                return
            }
            var status = feedStatus[feed.id] ?? FeedStatus(id: feed.id, lastUpdated: nil, entries: 0, error: nil)
            switch outcome {
            case .failure(let e):
                status.error = "\(e)"
            case .success(let all):
                var r = savedUse(feed.id) == .allow ? all : all.forBlocking()
                // Notes are for lists the user keeps. Others come with thousands.
                r.notes = [:]
                // Older versions did not save domains, so the first
                // download that has them may be much larger.
                let firstDomains = !r.domains.isEmpty && previous?.domains == nil
                switch FeedSanity.check(
                    newCount: r.count, previousCount: firstDomains ? nil : previous?.entries, set: CIDRSet(r.entries))
                {
                case .reject(let why):
                    status.error = "update refused, keeping previous list: \(why)"
                case .accept:
                    do {
                        try FileSecurity.writeAtomically(Data(r.text.utf8), to: listPath(feed.id))
                        setList(r, for: feed.id, updated: Date())
                        rebuildListSets()
                        rebuildPolicy(now: false)
                        refreshNetworks()
                        status = feedStatus[feed.id] ?? status
                    } catch {
                        status.error = "could not save feed: \(error)"
                    }
                }
            }
            feedStatus[feed.id] = status
            server?.broadcast(.feeds(feedStatuses()))
        }

        // MARK: Housekeeping

        private func housekeeping() {
            let now = Date()
            let before = tempAllow.count + tempRules.count
            // These last minutes to an hour. One that ends later than that is from a clock
            // that was set back, so it ends now.
            let latest = now.addingTimeInterval(3600 + 60)
            tempRules.removeAll { $0.until <= now || $0.until > latest }
            tempAllow = tempAllow.filter { $0.value > now && $0.value <= latest }
            allowOnce = allowOnce.filter { $0.value > now && $0.value <= latest }
            snoozed = snoozed.filter { $0.value > now && $0.value <= latest }
            unnamed.prune(now: now)
            let domainsChanged = domainAddresses.prune(now: now)
            if listedNames.prune(now: now) || domainsChanged { rebuildPolicy(now: false) }
            // Unanswered prompts expire. In fail-open mode the connection continues.
            // Either way: a prompt from the future is from a clock that was set back.
            let expired = prompts.filter { abs(now.timeIntervalSince($0.created)) > 120 }
            for p in expired {
                snoozed[p.coalescingKey] = now.addingTimeInterval(600)
                server?.broadcast(.promptResolved(p.id))
            }
            prompts.removeAll { abs(now.timeIntervalSince($0.created)) > 120 }
            if tempAllow.count + tempRules.count != before { rebuildPolicy(now: false) }
            dropExpired()
            dropEndedAnswers(now: now)
            scheduleNextEnd()
            pf.verify()
            // Loads them again if pf was unavailable or refused them; otherwise a no-op.
            pf.applyOverrides(Array(overrides.values))
            if !(dnsHelper?.running ?? true) { dnsHelper.run(interfaces: network.interfaces) }
            server?.broadcast(.status(status()))
        }

        private func every(_ seconds: Int, _ block: @escaping () -> Void) {
            let t = DispatchSource.makeTimerSource(queue: Daemon.queue)
            t.schedule(deadline: .now() + .seconds(seconds), repeating: .seconds(seconds), leeway: .seconds(1))
            t.setEventHandler(handler: block)
            t.resume()
            timers.append(t)
        }
    }

#endif
