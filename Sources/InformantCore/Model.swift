import Foundation

public enum TransportProtocol: String, Codable, Sendable {
    case tcp, udp
}

public enum Enforcement: String, Codable, CaseIterable, Sendable {
    /// Only explicit blocks are enforced; anything unknown passes.
    case failOpen
    /// Anything not allowed is dropped by the kernel, even if the daemon dies.
    case failClosed
}

public enum PromptMode: String, Codable, CaseIterable, Sendable {
    /// Prompt for every new (app, destination) pair.
    case ask
    /// Record everything, enforce rules and lists, never prompt.
    case silent
}

public enum VPNPreset: String, Codable, CaseIterable, Sendable {
    case wireguard, tailscale, ipsec, openvpn

    public var title: String {
        switch self {
        case .wireguard: return "WireGuard (UDP 51820)"
        case .tailscale: return "Tailscale (UDP 41641, STUN 3478)"
        case .ipsec: return "IPsec / IKEv2 (UDP 500, 4500)"
        case .openvpn: return "OpenVPN (UDP/TCP 1194)"
        }
    }

    public var ports: [PortRule] {
        switch self {
        case .wireguard: return [PortRule(proto: .udp, port: 51820)]
        case .tailscale: return [PortRule(proto: .udp, port: 41641), PortRule(proto: .udp, port: 3478)]
        case .ipsec: return [PortRule(proto: .udp, port: 500), PortRule(proto: .udp, port: 4500)]
        case .openvpn: return [PortRule(proto: .udp, port: 1194), PortRule(proto: .tcp, port: 1194)]
        }
    }
}

public struct PortRule: Hashable, Codable, Sendable {
    public var proto: TransportProtocol
    public var port: UInt16

    public init(proto: TransportProtocol, port: UInt16) {
        self.proto = proto
        self.port = port
    }
}

public enum RuleAction: String, Codable, Sendable {
    case allow, block
}

public enum RuleTarget: Hashable, Codable, CustomStringConvertible, Sendable {
    case network(CIDR)
    /// Matches the domain and all of its subdomains.
    case domain(String)
    /// Every destination. Only valid for a single app.
    case any

    public var description: String {
        switch self {
        case .network(let c): return c.prefix == c.family.bitWidth ? c.network.description : c.description
        case .domain(let d): return d
        case .any: return "everything"
        }
    }
}

public struct Rule: Hashable, Codable, Identifiable, Sendable {
    public var id: UUID
    public var action: RuleAction
    public var target: RuleTarget
    /// The app the rule was made for. Unless `appOnly` is set, the rule still
    /// applies to every app. See also `effectiveRules`.
    public var appIdentity: String?
    /// The rule affects this app's connections and no others.
    public var appOnly: Bool?
    /// The app's display name, for showing the rule.
    public var appName: String?
    public var created: Date
    public var note: String?
    /// The rule ends then. Nil keeps it until it is removed.
    public var expires: Date?
    /// Made by answering a prompt, which needs no administrator. Such an allow never opens
    /// what a block rule, country, network or list blocks.
    public var fromPrompt: Bool?

    public init(
        id: UUID = UUID(), action: RuleAction, target: RuleTarget, appIdentity: String? = nil,
        appName: String? = nil, appOnly: Bool = false, created: Date = Date(), note: String? = nil,
        expires: Date? = nil, fromPrompt: Bool = false
    ) {
        self.id = id
        self.action = action
        self.target = target
        self.appIdentity = appIdentity
        self.appName = appName
        self.appOnly = appOnly ? true : nil
        self.created = created
        self.note = note
        self.expires = expires
        self.fromPrompt = fromPrompt ? true : nil
    }

    public var isFromPrompt: Bool { fromPrompt == true }

    public func hasEnded(at now: Date = Date()) -> Bool { expires.map { $0 <= now } ?? false }

    public var isAppOnly: Bool { appOnly == true && appIdentity != nil }

    /// System services the whole Mac needs: without them no app has DNS or an address.
    public static let protectedApps: Set<String> = ["apple:com.apple.mDNSResponder", "apple:com.apple.configd"]

    /// Same destination, same app and same reach: one of the two is redundant.
    public func replaces(_ other: Rule) -> Bool {
        target == other.target && appIdentity == other.appIdentity && isAppOnly == other.isAppOnly
    }

    public func validated() throws -> Rule {
        var r = self
        switch target {
        case .domain(let d):
            guard let n = Domain.normalize(d) else { throw ValidationError("invalid domain: \(d)") }
            r.target = .domain(n)
        case .network(var c):
            // pf never matches IPv4 traffic against IPv4-mapped IPv6, so store it as IPv4.
            if c.family == .v6, c.network.unmapped.family == .v4 {
                guard c.prefix >= 96, let v4 = CIDR(address: c.network.unmapped, prefix: c.prefix - 96) else {
                    throw ValidationError("write IPv4 addresses as IPv4: \(c)")
                }
                c = v4
                r.target = .network(c)
            }
            if action == .block && SpecialRanges.isTooBroad(c) {
                throw ValidationError("block range \(c) is too broad")
            }
        case .any:
            guard let app = appIdentity else { throw ValidationError("choose an app for a rule about everything") }
            if action == .block && Rule.protectedApps.contains(app) {
                throw ValidationError("macOS needs this service for every app's network access")
            }
            r.appOnly = true
        }
        if isAppOnly, action == .block, let app = appIdentity, Rule.protectedApps.contains(app) {
            throw ValidationError("macOS needs this service for every app's network access")
        }
        r.note = r.note.map { AppInfo.cleanName($0, limit: 200) }
        if let app = r.appIdentity, app.utf8.count > 1024 { throw ValidationError("app identity too long") }
        if r.appIdentity == nil {
            r.appName = nil
            r.appOnly = nil
        }
        r.appName = r.appName.map { AppInfo.cleanName($0, limit: 64) }
        return r
    }

    /// Whether this rule covers the destination (by address or hostname).
    public func matches(ip: IPAddress, hostname: String?) -> Bool {
        switch target {
        case .network(let c): return c.contains(ip.unmapped)
        case .domain(let d):
            guard let h = hostname else { return false }
            return Domain.matches(host: h, domain: d)
        case .any: return true
        }
    }
}

public struct FeedSource: Hashable, Codable, Identifiable, Sendable {
    public var id: String
    public var name: String
    public var url: String
    public var info: String
    /// Added from a file or pasted text. It has no URL and is never downloaded.
    private var imported: Bool?
    public var isImported: Bool { imported == true }

    private var allows: Bool?
    /// Opens its addresses for every app instead of blocking them.
    public var isAllowList: Bool {
        get { allows == true }
        set { allows = newValue ? true : nil }
    }

    public init(id: String, name: String, url: String, info: String) {
        self.id = id
        self.name = name
        self.url = url
        self.info = info
    }

    public init(importedAs name: String, info: String) {
        self.init(id: FeedSource.newID("import"), name: name, url: "", info: info)
        imported = true
    }

    /// A fresh id, so a new list never picks up the saved entries of an old one.
    public static func newID(_ prefix: String) -> String {
        prefix + "-" + UUID().uuidString.lowercased().prefix(8)
    }

    public func validated() throws -> FeedSource {
        guard !id.isEmpty, id.utf8.count <= 32,
            id.utf8.allSatisfy({ ($0 >= 0x61 && $0 <= 0x7a) || ($0 >= 0x30 && $0 <= 0x39) || $0 == 0x2d })
        else { throw ValidationError("feed id must be 1-32 chars of a-z, 0-9, -") }
        var f = self
        f.name = AppInfo.cleanName(name, limit: 64)
        f.info = AppInfo.cleanName(info, limit: 200)
        if isImported {
            f.url = ""
            return f
        }
        _ = try ListSource.checkedURL(url)
        return f
    }
}

/// What a list does with its addresses and domains.
public enum ListUse: String, Codable, CaseIterable, Sendable {
    case block
    /// Marks connections to them, and lets them through.
    case flag
    /// Opens them for every app.
    case allow
}

public struct Settings: Hashable, Codable, Sendable {
    public var mode: PromptMode = .ask
    public var enforcement: Enforcement = .failOpen
    /// Exceptions are off until the user turns them on.
    public var allowPrivateNetworks = false
    public var vpnPresets: [VPNPreset] = []
    /// Fail-closed only: allow all traffic through VPN tunnels.
    public var allowVPNInterfaces = false
    public var blockedCountries: [String] = []
    public var enabledFeeds: [String] = []
    public var customFeeds: [FeedSource] = []
    /// Optional, so that settings saved by older versions still load.
    private var perAppApprovals: Bool?
    /// An approval counts only for the app that asked. Otherwise approving a
    /// destination opens it for every app.
    public var approvalsPerApp: Bool {
        get { perAppApprovals == true }
        set { perAppApprovals = newValue ? true : nil }
    }

    /// Optional for the same reason.
    private var blockedNetworks: [UInt32]?
    /// Networks blocked by number (ASN), for every app.
    public var blockedASNs: [UInt32] {
        get { blockedNetworks ?? [] }
        set { blockedNetworks = newValue.isEmpty ? nil : newValue }
    }

    /// Optional for the same reason.
    private var flagOnlyLists: [String]?
    /// Lists that mark connections and do not block them.
    public var flagOnly: [String] {
        get { flagOnlyLists ?? [] }
        set { flagOnlyLists = newValue.isEmpty ? nil : newValue }
    }

    public init() {}

    public static let maxCustomFeeds = 20
    public static let maxBlockedASNs = 100

    public func validated() throws -> Settings {
        var s = self
        var countries = Set<String>()
        for c in blockedCountries {
            let u = c.uppercased()
            guard u.utf8.count == 2, u.utf8.allSatisfy({ $0 >= 0x41 && $0 <= 0x5a }) else {
                throw ValidationError("invalid country code: \(c)")
            }
            countries.insert(u)
        }
        s.blockedCountries = countries.sorted()
        guard customFeeds.count <= Settings.maxCustomFeeds else { throw ValidationError("too many custom feeds") }
        s.customFeeds = try customFeeds.map { try $0.validated() }
        let builtIn = Set(FeedCatalog.builtIn.map(\.id))
        let custom = Set(s.customFeeds.map(\.id))
        guard builtIn.isDisjoint(with: custom), custom.count == s.customFeeds.count else {
            throw ValidationError("duplicate feed id")
        }
        s.enabledFeeds = Array(Set(enabledFeeds)).sorted()
        for id in s.enabledFeeds where !builtIn.contains(id) && !custom.contains(id) {
            throw ValidationError("unknown feed: \(id)")
        }
        let canFlag = builtIn.union(s.customFeeds.filter { !$0.isAllowList }.map(\.id))
        s.flagOnly = Set(flagOnly).intersection(canFlag).sorted()
        for n in blockedASNs where !ASN.isPublic(n) { throw ValidationError("AS\(n) is not a public network") }
        s.blockedASNs = Set(blockedASNs).sorted()
        guard s.blockedASNs.count <= Settings.maxBlockedASNs else { throw ValidationError("too many blocked networks") }
        s.vpnPresets = Array(Set(vpnPresets)).sorted { $0.rawValue < $1.rawValue }
        return s
    }

    /// Drops saved lists this version no longer accepts, so that one of them
    /// cannot make the whole configuration invalid.
    public mutating func dropInvalidLists() {
        customFeeds.removeAll { (try? $0.validated()) == nil }
        let known = Set(allFeeds.map(\.id))
        enabledFeeds.removeAll { !known.contains($0) }
    }

    public var allFeeds: [FeedSource] { FeedCatalog.builtIn + customFeeds }

    public func use(of id: String) -> ListUse {
        if customFeeds.contains(where: { $0.id == id && $0.isAllowList }) { return .allow }
        return flagOnly.contains(id) ? .flag : .block
    }

    /// The name of every list by its id.
    public var listNames: [String: String] {
        Dictionary(allFeeds.map { ($0.id, $0.name) }, uniquingKeysWith: { a, _ in a })
    }
}

public struct Config: Codable, Equatable, Sendable {
    public static let currentVersion = 1
    public static let maxRules = 5000

    public var version = Config.currentVersion
    public var settings = Settings()
    public var rules: [Rule] = []
    /// Set when the user confirms the network still works in fail-closed mode.
    public var failClosedConfirmed = false
    /// Promiscuous mode: everything is let through. Survives daemon restarts.
    public var panic = false
    /// Paranoid mode: everything is blocked, even what was allowed. Survives daemon restarts.
    public var paranoid = false
    /// Destinations not to ask about until then, by `PromptRequest.coalescingKey`.
    public var ignored: [String: Date] = [:]
    public static let maxIgnored = 1000

    public init() {}

    private enum CodingKeys: String, CodingKey {
        case version, settings, rules, failClosedConfirmed, panic, paranoid, ignored
    }

    /// A file without the rest is damaged. Paranoid mode and `ignored` are newer, so files can be without them.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        version = try c.decode(Int.self, forKey: .version)
        settings = try c.decode(Settings.self, forKey: .settings)
        rules = try c.decode([Rule].self, forKey: .rules)
        failClosedConfirmed = try c.decode(Bool.self, forKey: .failClosedConfirmed)
        panic = try c.decode(Bool.self, forKey: .panic)
        paranoid = try c.decodeIfPresent(Bool.self, forKey: .paranoid) ?? false
        ignored = try c.decodeIfPresent([String: Date].self, forKey: .ignored) ?? [:]
    }

    /// True if a rule or the country blocklist already settles what happens to
    /// this connection, so there is nothing to ask. A rule settles it for
    /// every app, unless it covers one app only.
    public func settles(app: String, ip: IPAddress, hostname: String?, country: String?) -> Bool {
        if let c = country, settings.blockedCountries.contains(c) { return true }
        return effectiveRules.contains {
            ($0.appIdentity == app || !$0.isAppOnly)
                && $0.matches(ip: ip, hostname: hostname)
        }
    }

    /// The rules as they apply now. With separate approvals, an allow rule made
    /// for one app covers that app only. The saved rules stay as they are, so
    /// turning the setting off shares them again.
    public var effectiveRules: [Rule] {
        let now = Date()
        let rules = self.rules.filter { !$0.hasEnded(at: now) }
        guard settings.approvalsPerApp else { return rules }
        return rules.map { r in
            guard r.action == .allow, r.appIdentity != nil else { return r }
            var r = r
            r.appOnly = true
            return r
        }
    }

    /// Replaces the rule with the same id, keeping its place in the list.
    public mutating func replaceRule(_ rule: Rule) throws {
        guard let i = rules.firstIndex(where: { $0.id == rule.id }) else {
            throw ValidationError("this rule no longer exists")
        }
        rules[i] = rule
        rules.removeAll { $0.id != rule.id && rule.replaces($0) }
    }

    /// Adds a rule in place of any older one for the same thing.
    public mutating func addRule(_ rule: Rule) throws {
        // A rule for a while does not end one that does the same for longer.
        if let end = rule.expires,
            rules.contains(where: {
                rule.replaces($0) && $0.action == rule.action && ($0.expires ?? .distantFuture) >= end
            })
        {
            return
        }
        rules.removeAll { rule.replaces($0) }
        guard rules.count < Config.maxRules else { throw ValidationError("rule limit reached") }
        rules.append(rule)
    }

    public func validated() throws -> Config {
        guard version == Config.currentVersion else { throw ValidationError("unsupported config version \(version)") }
        guard rules.count <= Config.maxRules else { throw ValidationError("too many rules") }
        guard ignored.count <= Config.maxIgnored else { throw ValidationError("too many ignored destinations") }
        var c = self
        c.settings = try settings.validated()
        c.rules = try rules.map { try $0.validated() }
        return c
    }
}

public struct ValidationError: Error, CustomStringConvertible, Equatable {
    public let description: String
    public init(_ d: String) { description = d }
}
