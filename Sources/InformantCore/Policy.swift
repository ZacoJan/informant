import Foundation

/// The complete policy at one moment. The daemon uses it to label flows in
/// the UI, and `PFCompiler` turns the same data into pf tables, with the
/// same order of precedence.
public struct PolicySnapshot: Sendable {
    public var enforcement: Enforcement = .failOpen
    public var panic = false
    public var paranoid = false
    public var essentials = CIDRSet()
    public var allowRules: [(id: UUID, set: CIDRSet)] = []
    /// Allows from prompt answers. Checked after every block, so they never open one.
    public var answerRules: [(id: UUID, set: CIDRSet)] = []
    /// Whether prompt answers may open reserved and local addresses (private networks allowed).
    public var answersReachLocal = false
    public var temporaryAllow = CIDRSet()
    public var blockRules: [(id: UUID, set: CIDRSet)] = []
    /// The user's allow lists. They win over countries, networks and threat
    /// feeds, but not over block rules.
    public var allowLists: [(id: String, set: CIDRSet)] = []
    public var countries: [(code: String, set: CIDRSet)] = []
    public var networks: [(asn: UInt32, set: CIDRSet)] = []
    public var feeds: [(id: String, set: CIDRSet)] = []
    /// Addresses of domains on lists, learned from DNS answers. Kept apart from
    /// the lists, which are large and rarely change.
    public var allowListNames: [(id: String, set: CIDRSet)] = []
    public var feedNames: [(id: String, set: CIDRSet)] = []
    /// Lists that only flag. They never reach pf.
    public var flagging: [(id: String, set: CIDRSet)] = []
    public var flaggingNames: [(id: String, set: CIDRSet)] = []
    public var vpnPorts: Set<PortRule> = []
    public var vpnInterfaces: [String] = []
    /// Rules for one app only, by app identity. pf tables cannot express them:
    /// the daemon applies them connection by connection (see `AppOverride`).
    public var appRules: [String: [AppRule]] = [:]

    public struct AppRule: Sendable {
        public var rule: Rule
        /// Addresses covered, including those a domain resolved to.
        public var set: CIDRSet
    }

    public init() {}

    /// The verdict for one app's connection. A specific allow wins over a
    /// specific block, and both win over a rule about everything. "Allow
    /// everything" never opens blocklists: it only replaces the default.
    public func evaluate(
        app: String, hostname: String?, ip rawIP: IPAddress, port: UInt16, proto: TransportProtocol,
        interface: String? = nil
    ) -> Verdict {
        let ip = rawIP.unmapped
        var v = decide(app: app, hostname: hostname, ip: ip, port: port, proto: proto, interface: interface)
        v.flaggedBy = (flagging.first { $0.set.contains(ip) } ?? flaggingNames.first { $0.set.contains(ip) })?.id
        return v
    }

    private func decide(
        app: String, hostname: String?, ip: IPAddress, port: UInt16, proto: TransportProtocol, interface: String?
    ) -> Verdict {
        let general = evaluate(ip: ip, port: port, proto: proto, interface: interface)
        guard let rules = appRules[app], !panic, !paranoid, !ip.isLoopback else { return general }
        // A prompt answer must not open what a rule or list blocks for every app.
        let blocked = !general.allowed && general.reason != .defaultBlock
        let local = !answersReachLocal && SpecialRanges.reserved.contains(ip)
        func answerMayOpen(_ r: Rule) -> Bool {
            guard r.action == .allow, r.isFromPrompt else { return true }
            if case .domain = r.target { return !blocked && !local }
            return r.target == .any || !blocked
        }
        func first(_ action: RuleAction, any: Bool) -> Verdict? {
            rules.first {
                $0.rule.action == action && ($0.rule.target == .any) == any && answerMayOpen($0.rule)
                    && (any || $0.set.contains(ip) || $0.rule.matches(ip: ip, hostname: hostname))
            }.map { Verdict(allowed: action == .allow, reason: .appRule($0.rule.id)) }
        }
        if let v = first(.allow, any: false) ?? first(.block, any: false) ?? first(.block, any: true) { return v }
        if general.reason == .defaultAllow || general.reason == .defaultBlock, let v = first(.allow, any: true) {
            return v
        }
        return general
    }

    /// Ports always allowed out: DHCP (67, and 547 for IPv6) and NTP.
    public static func isEssentialPort(_ port: UInt16, proto: TransportProtocol, family: IPAddress.Family) -> Bool {
        guard proto == .udp else { return false }
        return port == 123 || (family == .v4 && port == 67) || (family == .v6 && port == 547)
    }

    public func evaluate(ip rawIP: IPAddress, port: UInt16, proto: TransportProtocol, interface: String? = nil)
        -> Verdict
    {
        let ip = rawIP.unmapped
        if panic { return Verdict(allowed: true, reason: .panic) }
        if ip.isLoopback { return Verdict(allowed: true, reason: .loopback) }
        if paranoid {
            // Only DHCP, so the Mac keeps its address and is back online as soon as this ends.
            let dhcp =
                proto == .udp
                && ((ip.family == .v4 && port == 67 && ip == IPAddress("255.255.255.255"))
                    || (ip.family == .v6 && port == 547 && ip == IPAddress("ff02::1:2")))
            return Verdict(allowed: dhcp, reason: dhcp ? .essential : .paranoid)
        }
        if essentials.contains(ip) || PolicySnapshot.isEssentialPort(port, proto: proto, family: ip.family) {
            return Verdict(allowed: true, reason: .essential)
        }
        for r in allowRules where r.set.contains(ip) { return Verdict(allowed: true, reason: .allowRule(r.id)) }
        for r in blockRules where r.set.contains(ip) { return Verdict(allowed: false, reason: .blockRule(r.id)) }
        for l in allowLists where l.set.contains(ip) { return Verdict(allowed: true, reason: .allowList(l.id)) }
        for l in allowListNames where l.set.contains(ip) { return Verdict(allowed: true, reason: .allowList(l.id)) }
        for c in countries where c.set.contains(ip) { return Verdict(allowed: false, reason: .country(c.code)) }
        for n in networks where n.set.contains(ip) { return Verdict(allowed: false, reason: .network(n.asn)) }
        for f in feeds where f.set.contains(ip) { return Verdict(allowed: false, reason: .feed(f.id)) }
        for f in feedNames where f.set.contains(ip) { return Verdict(allowed: false, reason: .feed(f.id)) }
        for r in answerRules where r.set.contains(ip) { return Verdict(allowed: true, reason: .allowRule(r.id)) }
        if temporaryAllow.contains(ip) { return Verdict(allowed: true, reason: .temporaryAllow) }
        switch enforcement {
        case .failOpen:
            return Verdict(allowed: true, reason: .defaultAllow)
        case .failClosed:
            if vpnPorts.contains(PortRule(proto: proto, port: port)) {
                return Verdict(allowed: true, reason: .vpnPreset)
            }
            if let i = interface, vpnInterfaces.contains(i) { return Verdict(allowed: true, reason: .vpnInterface) }
            return Verdict(allowed: false, reason: .defaultBlock)
        }
    }

    /// Whether a block rule, country, network or list covers any of these addresses.
    public func blocks(_ c: CIDR) -> Bool {
        blockRules.contains { $0.set.overlaps(c) } || countries.contains { $0.set.overlaps(c) }
            || networks.contains { $0.set.overlaps(c) } || feeds.contains { $0.set.overlaps(c) }
            || feedNames.contains { $0.set.overlaps(c) }
    }

    /// Contents of each pf table, as the fewest prefixes.
    public func tables() -> [String: [CIDR]] { tables(limit: .max).tables }

    /// Same, but keeps the total within `limit` by trimming threat feeds
    /// first, then countries, networks and allow lists. Rules and essentials are
    /// always kept. Also returns how many entries were dropped.
    public func tables(limit: Int) -> (tables: [String: [CIDR]], dropped: Int) {
        let rules = ruleTables()
        let lists = listTables(limit: max(0, limit - rules.values.reduce(0) { $0 + $1.count }))
        return (rules.merging(lists.tables) { a, _ in a }, lists.dropped)
    }

    private static func merged(_ sets: [CIDRSet]) -> [CIDR] { sets.reduce(CIDRSet()) { $0.union($1) }.cidrs }

    /// Sorts what each list covers by what the list is for.
    private static func sort(_ sets: [String: CIDRSet], _ s: Settings) -> [ListUse: [(id: String, set: CIDRSet)]] {
        Dictionary(
            grouping: s.enabledFeeds.compactMap { id in sets[id].map { (id: id, set: $0) } }, by: { s.use(of: $0.id) })
    }

    public mutating func setLists(_ sets: [String: CIDRSet], _ s: Settings) {
        let by = PolicySnapshot.sort(sets, s)
        allowLists = by[.allow] ?? []
        feeds = by[.block] ?? []
        flagging = by[.flag] ?? []
    }

    public mutating func setListNames(_ sets: [String: CIDRSet], _ s: Settings) {
        let by = PolicySnapshot.sort(sets, s)
        allowListNames = by[.allow] ?? []
        feedNames = by[.block] ?? []
        flaggingNames = by[.flag] ?? []
    }

    /// The tables for rules, essentials and listed domains: small, and changed often.
    public func ruleTables() -> [String: [CIDR]] {
        [
            PFCompiler.Table.essential: essentials.cidrs,
            PFCompiler.Table.allow: PolicySnapshot.merged(allowRules.map(\.set)),
            PFCompiler.Table.answers: PolicySnapshot.merged(answerRules.map(\.set) + [temporaryAllow]),
            PFCompiler.Table.block: PolicySnapshot.merged(blockRules.map(\.set)),
            PFCompiler.Table.allowListNames: PolicySnapshot.merged(allowListNames.map(\.set)),
            PFCompiler.Table.feedNames: PolicySnapshot.merged(feedNames.map(\.set)),
        ]
    }

    /// The tables for allow lists, countries, networks and threat feeds: large, and rarely changed.
    public func listTables(limit: Int) -> (tables: [String: [CIDR]], dropped: Int) {
        var t = [
            PFCompiler.Table.allowLists: PolicySnapshot.merged(allowLists.map(\.set)),
            PFCompiler.Table.country: PolicySnapshot.merged(countries.map(\.set)),
            PFCompiler.Table.networks: PolicySnapshot.merged(networks.map(\.set)),
            PFCompiler.Table.feeds: PolicySnapshot.merged(feeds.map(\.set)),
        ]
        var dropped = 0
        var total = t.values.reduce(0) { $0 + $1.count }
        typealias T = PFCompiler.Table
        for name in [T.feeds, T.country, T.networks, T.allowLists] where total > limit {
            let excess = min(total - limit, t[name]!.count)
            t[name]!.removeLast(excess)
            dropped += excess
            total -= excess
        }
        return (t, dropped)
    }

    /// What `listTables` depends on, for telling whether it changed.
    public struct Lists: Equatable {
        var allowLists: [CIDRSet]
        var countries: [CIDRSet]
        var networks: [CIDRSet]
        var feeds: [CIDRSet]
        var limit: Int
    }

    public func lists(limit: Int = 0) -> Lists {
        Lists(
            allowLists: allowLists.map(\.set), countries: countries.map(\.set), networks: networks.map(\.set),
            feeds: feeds.map(\.set), limit: limit)
    }
}

public struct PolicyInputs {
    public var config: Config
    /// Gateways, DNS servers and local subnets.
    public var dynamicEssentials: [CIDR]
    /// DNS answers seen (address, hostname), used for domain rules.
    public var resolutions: [(IPAddress, String)]
    public var countrySets: [String: CIDRSet]
    public var networkSets: [UInt32: CIDRSet]
    public var feedSets: [String: CIDRSet]
    /// Addresses that domains on each list have resolved to.
    public var listNameSets: [String: CIDRSet]
    public var temporaryAllow: [IPAddress]
    public var vpnInterfaces: [String]

    public init(
        config: Config, dynamicEssentials: [CIDR] = [], resolutions: [(IPAddress, String)] = [],
        countrySets: [String: CIDRSet] = [:], networkSets: [UInt32: CIDRSet] = [:],
        feedSets: [String: CIDRSet] = [:], listNameSets: [String: CIDRSet] = [:],
        temporaryAllow: [IPAddress] = [], vpnInterfaces: [String] = []
    ) {
        self.config = config
        self.dynamicEssentials = dynamicEssentials
        self.resolutions = resolutions
        self.countrySets = countrySets
        self.networkSets = networkSets
        self.feedSets = feedSets
        self.listNameSets = listNameSets
        self.temporaryAllow = temporaryAllow
        self.vpnInterfaces = vpnInterfaces
    }

    public func build() -> PolicySnapshot {
        let s = config.settings
        var p = PolicySnapshot()
        p.enforcement = s.enforcement
        p.panic = config.panic
        p.paranoid = config.paranoid && !config.panic
        var essential = SpecialRanges.alwaysAllowed + dynamicEssentials
        if s.allowPrivateNetworks { essential += SpecialRanges.privateNetworks }
        p.essentials = CIDRSet(essential)

        func set(for target: RuleTarget) -> CIDRSet {
            switch target {
            case .any:
                return CIDRSet()
            case .network(let c):
                return CIDRSet([c])
            case .domain(let d):
                return CIDRSet(
                    resolutions.filter { Domain.matches(host: $0.1, domain: d) }.map { CIDR(host: $0.0.unmapped) })
            }
        }
        for r in config.effectiveRules {
            var cs = set(for: r.target)
            // DNS can point a name anywhere. An answer's website does not open reserved or
            // local addresses: that is how rebinding attacks reach the local network.
            if r.isFromPrompt, r.action == .allow, case .domain = r.target, !s.allowPrivateNetworks {
                cs = CIDRSet(cs.cidrs.filter { !SpecialRanges.reserved.overlaps($0) })
            }
            if let app = r.appIdentity, r.isAppOnly || r.target == .any {
                // Any program can get an identity like that.
                guard AppInfo.isIdentified(app) else { continue }
                p.appRules[app, default: []].append(PolicySnapshot.AppRule(rule: r, set: cs))
                continue
            }
            switch r.action {
            case .allow where r.isFromPrompt: p.answerRules.append((r.id, cs))
            case .allow: p.allowRules.append((r.id, cs))
            case .block: p.blockRules.append((r.id, cs))
            }
        }
        p.answersReachLocal = s.allowPrivateNetworks
        p.temporaryAllow = CIDRSet(temporaryAllow.map { CIDR(host: $0.unmapped) })
        p.countries = s.blockedCountries.compactMap { code in countrySets[code].map { (code, $0) } }
        p.networks = s.blockedASNs.compactMap { n in networkSets[n].map { (n, $0) } }
        p.setLists(feedSets, s)
        p.setListNames(listNameSets, s)
        p.vpnPorts = Set(s.vpnPresets.flatMap(\.ports))
        p.vpnInterfaces = s.allowVPNInterfaces ? vpnInterfaces.filter(PFCompiler.isValidInterfaceName) : []
        return p
    }
}

/// Writes the pf anchor rules. Only validated values reach the output,
/// never free text.
public enum PFCompiler {
    public static let anchor = "com.apple/informant"
    /// Rules for single connections. Only loopback and ICMPv6 are checked earlier.
    public static let appAnchorName = "apps"
    public static let appAnchor = anchor + "/" + appAnchorName

    public enum Table {
        public static let essential = "inf_essential"
        public static let allow = "inf_allow"
        public static let block = "inf_block"
        public static let allowLists = "inf_allowlists"
        public static let country = "inf_country"
        public static let networks = "inf_networks"
        public static let feeds = "inf_feeds"
        public static let allowListNames = "inf_allownames"
        public static let feedNames = "inf_feednames"
        /// Allows from prompt answers, passed only after every block.
        public static let answers = "inf_answers"
        public static let all = [
            essential, allow, block, allowLists, allowListNames, country, networks, feeds, feedNames, answers,
        ]
        /// The ones that can be very long.
        public static let long = [allowLists, country, networks, feeds]
    }

    public static func isValidInterfaceName(_ s: String) -> Bool {
        let u = Array(s.utf8)
        guard u.count >= 2, u.count <= 15 else { return false }
        guard let firstDigit = u.firstIndex(where: { $0 >= 0x30 && $0 <= 0x39 }), firstDigit > 0 else { return false }
        return u[..<firstDigit].allSatisfy { $0 >= 0x61 && $0 <= 0x7a }
            && u[firstDigit...].allSatisfy { $0 >= 0x30 && $0 <= 0x39 }
    }

    /// Below pf's default limit of 200,000 table entries.
    public static let maxTableEntries = 180_000

    /// The anchor rules. With `tableDirectory`, tables load from files in the
    /// same step as the rules.
    public static func rules(for p: PolicySnapshot, tableDirectory: String? = nil) -> String {
        var out = ["# Informant pf anchor. Generated by informantd; do not edit."]
        for t in Table.all {
            if let dir = tableDirectory {
                out.append("table <\(t)> persist file \"\(dir)/\(t).txt\"")
            } else {
                out.append("table <\(t)> persist")
            }
        }
        if p.panic {
            out.append("# promiscuous mode: nothing is filtered")
            return out.joined(separator: "\n") + "\n"
        }
        if p.paranoid {
            // Everything stops, both ways, apart from this Mac itself and getting an address.
            out += [
                "pass quick on lo0 all no state",
                "pass quick inet6 proto icmp6 all no state",
                // Only to the whole local network, so these ports cannot carry data off it. A
                // lease is renewed by broadcast instead.
                "pass out quick inet proto udp from any port 68 to 255.255.255.255 port 67 no state",
                "pass in quick inet proto udp from any port 67 to any port 68 no state",
                "pass out quick inet6 proto udp from fe80::/10 port 546 to ff02::1:2 port 547 no state",
                "pass in quick inet6 proto udp from fe80::/10 port 547 to any port 546 no state",
                blockEverything,
            ]
            return out.joined(separator: "\n") + "\n"
        }
        // No rule keeps state, so blocking an address also cuts live connections.
        out += [
            "pass quick on lo0 all no state",
            "pass quick inet6 proto icmp6 all no state",
            "anchor \"\(appAnchorName)\"",
            "pass out quick inet proto udp from any port 68 to any port 67 no state",
            "pass out quick inet6 proto udp from any port 546 to any port 547 no state",
            "pass out quick proto udp to any port 123 no state",
            "pass out quick to <\(Table.essential)> no state",
            "pass in quick from <\(Table.essential)> no state",
            "pass out quick to <\(Table.allow)> no state",
            "pass in quick from <\(Table.allow)> no state",
            "block drop out quick to <\(Table.block)>",
            "block drop in quick from <\(Table.block)>",
            "pass out quick to <\(Table.allowLists)> no state",
            "pass in quick from <\(Table.allowLists)> no state",
            "pass out quick to <\(Table.allowListNames)> no state",
            "pass in quick from <\(Table.allowListNames)> no state",
            "block drop out quick to <\(Table.country)>",
            "block drop out quick to <\(Table.networks)>",
            "block drop out quick to <\(Table.feeds)>",
            "block drop out quick to <\(Table.feedNames)>",
            "block drop in quick from <\(Table.country)>",
            "block drop in quick from <\(Table.networks)>",
            "block drop in quick from <\(Table.feeds)>",
            "block drop in quick from <\(Table.feedNames)>",
            "pass out quick to <\(Table.answers)> no state",
            "pass in quick from <\(Table.answers)> no state",
        ]
        if p.enforcement == .failClosed {
            let byProto = Dictionary(grouping: p.vpnPorts, by: \.proto)
            for proto in [TransportProtocol.udp, .tcp] {
                guard let ports = byProto[proto], !ports.isEmpty else { continue }
                let list = ports.map { String($0.port) }.sorted().joined(separator: " ")
                out.append("pass out quick proto \(proto.rawValue) to any port { \(list) } no state")
            }
            for i in p.vpnInterfaces where isValidInterfaceName(i) {
                out.append("pass out quick on \(i) all no state")
            }
            out.append("pass out quick inet proto icmp all no state")
            out.append(blockAll)
        }
        return out.joined(separator: "\n") + "\n"
    }

    private static let blockAll = "block drop out quick all"
    private static let blockEverything = "block drop quick all"

    /// Whether these rules are for fail-closed or paranoid mode.
    public static func blocksByDefault(_ rules: String) -> Bool {
        rules.contains("\n" + blockAll + "\n") || rules.contains("\n" + blockEverything + "\n")
    }

    /// One address or prefix per line, as pfctl reads it.
    public static func tableFile(_ cidrs: [CIDR]) -> String {
        cidrs.map { $0.prefix == $0.family.bitWidth ? $0.network.description : $0.description }.joined(separator: "\n")
            + "\n"
    }
}
