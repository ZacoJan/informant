#if os(macOS)
    import Foundation
    import GeoIP
    import InformantCore
    import os.log

    private let log = OSLog(subsystem: "com.informant.daemon", category: "daemon")

    /// The daemon's state. Everything here runs on `Daemon.queue`.
    final class Daemon {
        static let queue = DispatchQueue(label: "com.informant.daemon")
        static let version = "0.1.0"

        private(set) var config = Config()
        private let pf = PFController()
        private var geo: MMDBReader?
        private let identity = ProcIdentity()
        private var monitor: FlowMonitor!
        private var dnsHelper: DNSHelperSupervisor!
        private var watcher: NetworkWatcher?
        private var server: XPCServer!

        private var network = NetworkState()
        private var policy = PolicySnapshot()
        private var dns = DNSCache(capacity: 20_000)
        private var countrySets: [String: CIDRSet] = [:]
        private var feedSets: [String: CIDRSet] = [:]
        private var feedStatus: [String: FeedStatus] = [:]
        private var tempAllow: [IPAddress: Date] = [:]
        private var allowOnce: [String: Date] = [:]
        private var snoozed: [String: Date] = [:]

        private struct Tracked {
            var event: FlowEvent
            var prompted: Bool
        }
        private var flows: [String: Tracked] = [:]
        private var recent = Ring<FlowEvent>(capacity: 4096)
        private var recentlyClosed = RecentKeys(capacity: 4096)
        private var outbox: [FlowEvent] = []
        private var dropped: UInt64 = 0
        private var nextFlowID: UInt64 = 1

        private var prompts: [PromptRequest] = []
        private var unnamed = UnnamedFlows()
        private var failClosedDeadline: Date?
        private var policyDirty = false
        private var lastImmediateRebuild: Date?
        private var domainRuleIPs = Set<IPAddress>()
        private var lastForcedFeedRefresh: Date?
        private var timers: [DispatchSourceTimer] = []

        // MARK: Lifecycle

        func start() {
            umask(0o077)
            config = loadConfig()
            geo = try? MMDBReader(path: Paths.geoIP)
            if geo == nil { os_log("GeoIP database unavailable", log: log, type: .error) }
            loadCachedFeeds()

            pf.start()
            watcher = NetworkWatcher(queue: Daemon.queue) { [weak self] in self?.networkChanged() }
            network = NetworkState.current(store: watcher?.store)
            rebuildCountries()
            rebuildPolicy(now: true)

            dnsHelper = DNSHelperSupervisor(queue: Daemon.queue) { [weak self] ip, ttl, name in
                self?.dnsRecord(ip: ip, ttl: ttl, name: name)
            }
            dnsHelper.run(interfaces: network.interfaces)

            monitor = FlowMonitor(queue: Daemon.queue) { [weak self] e in self?.monitorEvent(e) }
            monitor.start()

            server = XPCServer(daemon: self)
            server.start()

            every(1) { [weak self] in self?.flushOutbox() }
            every(30) { [weak self] in self?.housekeeping() }
            every(600) { [weak self] in self?.refreshFeeds(force: false) }
            refreshFeeds(force: false)

            if config.settings.enforcement == .failClosed && !config.failClosedConfirmed {
                armFailClosedRevert()
            }
            os_log(
                "informantd %{public}@ started (monitor: %{public}@)", log: log, type: .info, Daemon.version,
                monitor.backend)
        }

        /// Clean shutdown. Fail-open removes all rules; fail-closed leaves them in place.
        func shutdown() {
            dnsHelper?.stop()
            if config.settings.enforcement == .failOpen || config.panic {
                pf.flush()
                pf.releaseToken()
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
                    resolvePrompts { $0.id == id }

                case .addRule(let rule):
                    let r = try rule.validated()
                    try mutateConfig { c in
                        c.rules.removeAll { $0.target == r.target && $0.appIdentity == r.appIdentity }
                        guard c.rules.count < Config.maxRules else { throw ValidationError("rule limit reached") }
                        c.rules.append(r)
                    }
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
                    if enteringFailClosed {
                        armFailClosedRevert()
                    } else if validated.enforcement == .failOpen {
                        failClosedDeadline = nil
                    }
                    if validated.enabledFeeds != old.enabledFeeds || validated.customFeeds != old.customFeeds {
                        refreshFeeds(force: false)
                    }
                    server?.broadcast(.status(status()))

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

                case .setPanic(let on):
                    try mutateConfig { $0.panic = on }

                case .refreshFeeds:
                    if let last = lastForcedFeedRefresh, Date().timeIntervalSince(last) < 60 {
                        return .error("feeds were refreshed less than a minute ago")
                    }
                    lastForcedFeedRefresh = Date()
                    refreshFeeds(force: true)
                }
                return .ok
            } catch {
                return .error("\(error)")
            }
        }

        private func snapshot(flowLimit: Int) -> DaemonSnapshot {
            DaemonSnapshot(
                status: status(), config: config, prompts: prompts,
                flows: Array(FlowEvent.latestPerFlow(recent.elements).suffix(flowLimit)),
                feeds: config.settings.allFeeds.map {
                    feedStatus[$0.id] ?? FeedStatus(id: $0.id, lastUpdated: nil, entries: 0, error: nil)
                })
        }

        private func status() -> DaemonStatus {
            DaemonStatus(
                version: Daemon.version, monitor: monitor?.backend ?? "none", pfActive: pf.active,
                pfError: pf.lastError, failClosedRevertDeadline: failClosedDeadline,
                dnsHelperRunning: dnsHelper?.running ?? false, droppedEvents: dropped,
                countryEntries: policy.countries.reduce(0) { $0 + $1.set.cidrs.count },
                feedEntries: policy.feeds.reduce(0) { $0 + $1.set.cidrs.count },
                dnsNames: dns.count, dnsHelperRestarts: dnsHelper?.restarts ?? 0, pfRepairs: pf.repairs,
                trackedFlows: flows.count)
        }

        /// Cuts connections that were open before a single-address block.
        private func killStates(for r: Rule) {
            if r.action == .block, case .network(let c) = r.target, c.isHost { pf.killStates(to: c.network) }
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
            switch decision {
            case .allowOnce:
                allowOnce[destKey] = Date().addingTimeInterval(3600)
                if policy.evaluate(ip: p.remote, port: p.remotePort, proto: p.proto).allowed == false {
                    tempAllow[p.remote] = Date().addingTimeInterval(15 * 60)
                    rebuildPolicy(now: true)
                }
            case .allowAlways(let scope):
                guard let target = p.target(for: scope) else { throw ValidationError("scope not valid for allow") }
                let rule = try Rule(
                    action: .allow, target: target, appIdentity: p.app.identity, appName: p.app.displayName
                ).validated()
                try mutateConfig { c in
                    guard c.rules.count < Config.maxRules else { throw ValidationError("rule limit reached") }
                    c.rules.append(rule)
                }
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
                    try mutateConfig { c in
                        guard c.rules.count < Config.maxRules else { throw ValidationError("rule limit reached") }
                        c.rules.append(rule)
                    }
                }
                pf.killStates(to: p.remote)
            }
            snoozed[p.coalescingKey] = Date().addingTimeInterval(60)
        }

        private func maybePrompt(_ e: FlowEvent) {
            guard config.settings.mode == .ask, !config.panic else { return }
            switch e.verdict.reason {
            case .defaultAllow, .defaultBlock, .allowRule, .temporaryAllow: break
            default: return
            }
            let ip = e.remote
            // Wait briefly for the DNS name so the prompt can show it.
            Daemon.queue.asyncAfter(deadline: .now() + 0.3) { [weak self] in
                guard let self = self else { return }
                let hostname = e.hostname ?? self.dns.name(for: ip)
                let destKey = "\(e.app.pid)|\(hostname.map(Domain.registrable) ?? ip.description)"
                if self.allowOnce[destKey] != nil { return }
                if self.config.settles(app: e.app.identity, ip: ip, hostname: hostname, country: e.country) { return }
                let req = PromptRequest(
                    app: e.app, remote: ip, remotePort: e.remotePort, proto: e.proto,
                    hostname: hostname, country: e.country, held: !e.verdict.allowed)
                if let until = self.snoozed[req.coalescingKey], until > Date() { return }
                guard !self.prompts.contains(where: { $0.coalescingKey == req.coalescingKey }) else { return }
                if self.prompts.count >= 50 { self.prompts.removeFirst() }
                self.prompts.append(req)
                self.server?.broadcast(.prompt(req))
            }
        }

        // MARK: Flow events

        private func monitorEvent(_ e: FlowMonitor.Event) {
            switch e {
            case .removed(let key):
                guard var t = flows.removeValue(forKey: key) else { return }
                t.event.state = .closed
                t.event.time = Date()
                emit(t.event)
            case .update(let s):
                if s.remote.isUnspecified || s.remotePort == 0 {
                    // Not connected yet: look up the app now, while the process exists.
                    if flows[s.key] == nil { _ = identity.info(pid: s.pid) }
                    return
                }
                if s.remote.isLoopback { return }
                if var t = flows[s.key] {
                    let stateChanged = t.event.state != s.state
                    t.event.bytesIn = max(t.event.bytesIn, s.bytesIn)
                    t.event.bytesOut = max(t.event.bytesOut, s.bytesOut)
                    t.event.state = s.state
                    flows[s.key] = t
                    if stateChanged {
                        t.event.time = Date()
                        emit(t.event)
                    }
                    if s.state == .closed { flows[s.key] = nil }
                    return
                }
                // A short connection may already be closed when first seen.
                // Record it once and still prompt for it.
                if s.state == .closed {
                    guard recentlyClosed.insert(s.key) else { return }
                }
                if flows.count > 50_000 { flows.removeAll(keepingCapacity: true) }
                let app = identity.info(pid: s.pid, fallbackName: s.processName)
                let hostname = dns.name(for: s.remote)
                let ev = FlowEvent(
                    id: nextFlowID, time: Date(), app: app, proto: s.proto, localPort: s.localPort,
                    remote: s.remote, remotePort: s.remotePort, hostname: hostname,
                    country: geo?.countryCode(s.remote), state: s.state, bytesIn: s.bytesIn,
                    bytesOut: s.bytesOut,
                    verdict: policy.evaluate(ip: s.remote, port: s.remotePort, proto: s.proto, interface: s.interface))
                nextFlowID += 1
                if s.state != .closed { flows[s.key] = Tracked(event: ev, prompted: true) }
                if hostname == nil { unnamed.add(ip: s.remote.unmapped, key: s.key, id: ev.id) }
                emit(ev)
                maybePrompt(ev)
            }
        }

        private func emit(_ e: FlowEvent) {
            recent.append(e)
            if outbox.count < 2000 { outbox.append(e) } else { dropped += 1 }
        }

        private func flushOutbox() {
            guard !outbox.isEmpty else { return }
            let batch = outbox
            outbox.removeAll(keepingCapacity: true)
            if server.hasClients { server.broadcast(.flows(batch)) }
        }

        // MARK: DNS

        private func dnsRecord(ip rawIP: IPAddress, ttl: UInt32, name: String) {
            let ip = rawIP.unmapped
            dns.insert(ip: ip, name: name)
            nameRecentFlows(to: ip, name)
            guard !domainRuleIPs.contains(ip) else { return }
            var block = false, allow = false
            for r in config.rules {
                guard case .domain(let d) = r.target, Domain.matches(host: name, domain: d) else { continue }
                if r.action == .block { block = true } else { allow = true }
            }
            guard block || allow else { return }
            // The app connects as soon as it gets this answer, so add the address
            // to pf right away, then rebuild the full policy.
            domainRuleIPs.insert(ip)
            if !config.panic {
                if allow { pf.addToTable(PFCompiler.Table.allow, ip) }
                if block { pf.addToTable(PFCompiler.Table.block, ip) }
            }
            rebuildPolicy(now: false)
        }

        /// Names connections and prompts that were seen just before their DNS answer.
        private func nameRecentFlows(to ip: IPAddress, _ name: String) {
            for u in unnamed.take(ip: ip) {
                if var t = flows[u.key], t.event.id == u.id {
                    t.event.hostname = name
                    flows[u.key] = t
                    emit(t.event)
                } else if var e = recent.elements.last(where: { $0.id == u.id }) {
                    e.hostname = name
                    emit(e)
                }
            }
            let now = Date()
            for p in prompts
            where p.hostname == nil && p.remote.unmapped == ip && now.timeIntervalSince(p.created) <= unnamed.window {
                var named = p
                named.hostname = name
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
            lastImmediateRebuild = Date()
            let domains = config.rules.compactMap { r -> String? in
                if case .domain(let d) = r.target { return d }; return nil
            }
            let resolutions =
                domains.isEmpty
                ? [] : dns.entries.filter { e in domains.contains { Domain.matches(host: e.1, domain: $0) } }
            domainRuleIPs = Set(resolutions.map(\.0))
            let inputs = PolicyInputs(
                config: config, dynamicEssentials: network.essentials, resolutions: resolutions,
                countrySets: countrySets, feedSets: feedSets,
                temporaryAllow: Array(tempAllow.keys), vpnInterfaces: network.vpnInterfaces)
            policy = inputs.build()
            pf.apply(policy)
        }

        private func rebuildCountries() {
            let wanted = Set(config.settings.blockedCountries)
            let missing = wanted.subtracting(countrySets.keys)
            countrySets = countrySets.filter { wanted.contains($0.key) }
            guard !missing.isEmpty, let geo = geo else { return }
            let nets = geo.networks(forCountries: missing)
            for code in missing { countrySets[code] = CIDRSet(nets[code] ?? []) }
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
                return try IPC.decode(Config.self, from: data).validated()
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
            config = c
            if countriesChanged { rebuildCountries() }
            rebuildPolicy(now: true)
            // One answer can cover other waiting prompts, such as a whole country.
            resolvePrompts {
                config.settles(app: $0.app.identity, ip: $0.remote, hostname: $0.hostname, country: $0.country)
            }
            server?.broadcast(.config(config))
            server?.broadcast(.status(status()))
        }

        // MARK: Feeds

        private func loadCachedFeeds() {
            for feed in config.settings.allFeeds {
                let path = Paths.feeds + "/\(feed.id).txt"
                guard let data = FileManager.default.contents(atPath: path) else { continue }
                let parsed = FeedParser.parse(String(decoding: data, as: UTF8.self))
                feedSets[feed.id] = CIDRSet(parsed.entries)
                let mtime = (try? FileManager.default.attributesOfItem(atPath: path)[.modificationDate]) as? Date
                feedStatus[feed.id] = FeedStatus(
                    id: feed.id, lastUpdated: mtime, entries: parsed.entries.count, error: nil)
            }
        }

        private var feedsInFlight = Set<String>()

        private func refreshFeeds(force: Bool) {
            let enabled = Set(config.settings.enabledFeeds)
            for feed in config.settings.allFeeds where enabled.contains(feed.id) && !feedsInFlight.contains(feed.id) {
                let last = feedStatus[feed.id]?.lastUpdated ?? .distantPast
                // Every 12 hours, give or take one, so installs don't all fetch at once.
                let interval = FeedCatalog.refreshInterval + Double(abs(feed.id.hashValue % 3600))
                guard force || Date().timeIntervalSince(last) > interval else { continue }
                feedsInFlight.insert(feed.id)
                let previous = feedStatus[feed.id]?.entries
                DispatchQueue.global(qos: .utility).async { [weak self] in
                    let outcome: Result<FeedFetcher.Result, Error> = Result { try FeedFetcher.fetch(feed) }
                    Daemon.queue.async { self?.finishFeed(feed, previous: previous, outcome) }
                }
            }
        }

        private func finishFeed(_ feed: FeedSource, previous: Int?, _ outcome: Result<FeedFetcher.Result, Error>) {
            feedsInFlight.remove(feed.id)
            var status = feedStatus[feed.id] ?? FeedStatus(id: feed.id, lastUpdated: nil, entries: 0, error: nil)
            switch outcome {
            case .failure(let e):
                status.error = "\(e)"
            case .success(let r):
                switch FeedSanity.check(newCount: r.entries.count, previousCount: previous) {
                case .reject(let why):
                    status.error = "update refused, keeping previous list: \(why)"
                case .accept:
                    let text = PFCompiler.tableFile(r.entries)
                    do {
                        try FileSecurity.writeAtomically(Data(text.utf8), to: Paths.feeds + "/\(feed.id).txt")
                        feedSets[feed.id] = CIDRSet(r.entries)
                        status = FeedStatus(id: feed.id, lastUpdated: Date(), entries: r.entries.count, error: nil)
                        rebuildPolicy(now: false)
                    } catch {
                        status.error = "could not save feed: \(error)"
                    }
                }
            }
            feedStatus[feed.id] = status
            server?.broadcast(.feeds(config.settings.allFeeds.compactMap { feedStatus[$0.id] }))
        }

        // MARK: Housekeeping

        private func housekeeping() {
            let now = Date()
            let before = tempAllow.count
            tempAllow = tempAllow.filter { $0.value > now }
            allowOnce = allowOnce.filter { $0.value > now }
            snoozed = snoozed.filter { $0.value > now }
            unnamed.prune(now: now)
            // Unanswered prompts expire. In fail-open mode the connection continues.
            let expired = prompts.filter { now.timeIntervalSince($0.created) > 120 }
            for p in expired {
                snoozed[p.coalescingKey] = now.addingTimeInterval(600)
                server?.broadcast(.promptResolved(p.id))
            }
            prompts.removeAll { now.timeIntervalSince($0.created) > 120 }
            if tempAllow.count != before { rebuildPolicy(now: false) }
            pf.verify()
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
