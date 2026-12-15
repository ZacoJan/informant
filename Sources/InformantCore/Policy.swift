import Foundation

/// The complete policy at one moment. The daemon uses it to label flows in
/// the UI, and `PFCompiler` turns the same data into pf tables, with the
/// same order of precedence.
public struct PolicySnapshot: Sendable {
    public var enforcement: Enforcement = .failOpen
    public var panic = false
    public var essentials = CIDRSet()
    public var allowRules: [(id: UUID, set: CIDRSet)] = []
    public var temporaryAllow = CIDRSet()
    public var blockRules: [(id: UUID, set: CIDRSet)] = []
    public var countries: [(code: String, set: CIDRSet)] = []
    public var feeds: [(id: String, set: CIDRSet)] = []
    public var vpnPorts: Set<PortRule> = []
    public var vpnInterfaces: [String] = []

    public init() {}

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
        if essentials.contains(ip) || PolicySnapshot.isEssentialPort(port, proto: proto, family: ip.family) {
            return Verdict(allowed: true, reason: .essential)
        }
        for r in allowRules where r.set.contains(ip) { return Verdict(allowed: true, reason: .allowRule(r.id)) }
        if temporaryAllow.contains(ip) { return Verdict(allowed: true, reason: .temporaryAllow) }
        for r in blockRules where r.set.contains(ip) { return Verdict(allowed: false, reason: .blockRule(r.id)) }
        for c in countries where c.set.contains(ip) { return Verdict(allowed: false, reason: .country(c.code)) }
        for f in feeds where f.set.contains(ip) { return Verdict(allowed: false, reason: .feed(f.id)) }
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

    /// Contents of each pf table, as the fewest prefixes.
    public func tables() -> [String: [CIDR]] { tables(limit: .max).tables }

    /// Same, but keeps the total within `limit` by trimming threat feeds
    /// first, then countries. Rules and essentials are always kept.
    /// Also returns how many entries were dropped.
    public func tables(limit: Int) -> (tables: [String: [CIDR]], dropped: Int) {
        func merged(_ sets: [CIDRSet]) -> [CIDR] { sets.reduce(CIDRSet()) { $0.union($1) }.cidrs }
        var t = [
            PFCompiler.Table.essential: essentials.cidrs,
            PFCompiler.Table.allow: merged(allowRules.map(\.set) + [temporaryAllow]),
            PFCompiler.Table.block: merged(blockRules.map(\.set)),
            PFCompiler.Table.country: merged(countries.map(\.set)),
            PFCompiler.Table.feeds: merged(feeds.map(\.set)),
        ]
        var dropped = 0
        var total = t.values.reduce(0) { $0 + $1.count }
        for name in [PFCompiler.Table.feeds, PFCompiler.Table.country] where total > limit {
            let excess = min(total - limit, t[name]!.count)
            t[name]!.removeLast(excess)
            dropped += excess
            total -= excess
        }
        return (t, dropped)
    }
}

public struct PolicyInputs {
    public var config: Config
    /// Gateway, DNS servers, local subnets and VPN servers.
    public var dynamicEssentials: [CIDR]
    /// DNS answers seen (address, hostname), used for domain rules.
    public var resolutions: [(IPAddress, String)]
    public var countrySets: [String: CIDRSet]
    public var feedSets: [String: CIDRSet]
    public var temporaryAllow: [IPAddress]
    public var vpnInterfaces: [String]

    public init(
        config: Config, dynamicEssentials: [CIDR] = [], resolutions: [(IPAddress, String)] = [],
        countrySets: [String: CIDRSet] = [:], feedSets: [String: CIDRSet] = [:],
        temporaryAllow: [IPAddress] = [], vpnInterfaces: [String] = []
    ) {
        self.config = config
        self.dynamicEssentials = dynamicEssentials
        self.resolutions = resolutions
        self.countrySets = countrySets
        self.feedSets = feedSets
        self.temporaryAllow = temporaryAllow
        self.vpnInterfaces = vpnInterfaces
    }

    public func build() -> PolicySnapshot {
        let s = config.settings
        var p = PolicySnapshot()
        p.enforcement = s.enforcement
        p.panic = config.panic
        var essential = SpecialRanges.alwaysAllowed + dynamicEssentials
        if s.allowPrivateNetworks { essential += SpecialRanges.privateNetworks }
        p.essentials = CIDRSet(essential)

        func set(for target: RuleTarget) -> CIDRSet {
            switch target {
            case .network(let c):
                return CIDRSet([c])
            case .domain(let d):
                return CIDRSet(
                    resolutions.filter { Domain.matches(host: $0.1, domain: d) }.map { CIDR(host: $0.0.unmapped) })
            }
        }
        for r in config.rules {
            let cs = set(for: r.target)
            if r.action == .allow { p.allowRules.append((r.id, cs)) } else { p.blockRules.append((r.id, cs)) }
        }
        p.temporaryAllow = CIDRSet(temporaryAllow.map { CIDR(host: $0.unmapped) })
        p.countries = s.blockedCountries.compactMap { code in countrySets[code].map { (code, $0) } }
        p.feeds = s.enabledFeeds.compactMap { id in feedSets[id].map { (id, $0) } }
        p.vpnPorts = Set(s.vpnPresets.flatMap(\.ports))
        p.vpnInterfaces = s.allowVPNInterfaces ? vpnInterfaces.filter(PFCompiler.isValidInterfaceName) : []
        return p
    }
}

/// Writes the pf anchor rules. Only validated values reach the output,
/// never free text.
public enum PFCompiler {
    public static let anchor = "com.apple/informant"

    public enum Table {
        public static let essential = "inf_essential"
        public static let allow = "inf_allow"
        public static let block = "inf_block"
        public static let country = "inf_country"
        public static let feeds = "inf_feeds"
        public static let all = [essential, allow, block, country, feeds]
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
            out.append("# panic mode: nothing is filtered")
            return out.joined(separator: "\n") + "\n"
        }
        // No rule keeps state, so blocking an address also cuts live connections.
        out += [
            "pass quick on lo0 all no state",
            "pass quick inet6 proto icmp6 all no state",
            "pass out quick inet proto udp from any port 68 to any port 67 no state",
            "pass out quick inet6 proto udp from any port 546 to any port 547 no state",
            "pass out quick proto udp to any port 123 no state",
            "pass out quick to <\(Table.essential)> no state",
            "pass in quick from <\(Table.essential)> no state",
            "pass out quick to <\(Table.allow)> no state",
            "pass in quick from <\(Table.allow)> no state",
            "block drop out quick to <\(Table.block)>",
            "block drop out quick to <\(Table.country)>",
            "block drop out quick to <\(Table.feeds)>",
            "block drop in quick from <\(Table.country)>",
            "block drop in quick from <\(Table.feeds)>",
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
            out.append("block drop out quick all")
        }
        return out.joined(separator: "\n") + "\n"
    }

    /// One address or prefix per line, as pfctl reads it.
    public static func tableFile(_ cidrs: [CIDR]) -> String {
        cidrs.map { $0.prefix == $0.family.bitWidth ? $0.network.description : $0.description }.joined(separator: "\n")
            + "\n"
    }
}
