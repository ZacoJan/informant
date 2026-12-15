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

    public var description: String {
        switch self {
        case .network(let c): return c.prefix == c.family.bitWidth ? c.network.description : c.description
        case .domain(let d): return d
        }
    }
}

public struct Rule: Hashable, Codable, Identifiable, Sendable {
    public var id: UUID
    public var action: RuleAction
    public var target: RuleTarget
    /// The app the rule was made for. Blocking applies to every app (pf cannot
    /// see processes); this only stops prompts for this app.
    public var appIdentity: String?
    /// The app's display name, for showing the rule.
    public var appName: String?
    public var created: Date
    public var note: String?

    public init(
        id: UUID = UUID(), action: RuleAction, target: RuleTarget, appIdentity: String? = nil,
        appName: String? = nil, created: Date = Date(), note: String? = nil
    ) {
        self.id = id
        self.action = action
        self.target = target
        self.appIdentity = appIdentity
        self.appName = appName
        self.created = created
        self.note = note
    }

    public func validated() throws -> Rule {
        var r = self
        switch target {
        case .domain(let d):
            guard let n = Domain.normalize(d) else { throw ValidationError("invalid domain: \(d)") }
            r.target = .domain(n)
        case .network(let c):
            if action == .block && SpecialRanges.isTooBroad(c) {
                throw ValidationError("block range \(c) is too broad")
            }
        }
        if let note = r.note, note.count > 200 { r.note = String(note.prefix(200)) }
        if let app = r.appIdentity, app.utf8.count > 1024 { throw ValidationError("app identity too long") }
        if r.appIdentity == nil { r.appName = nil }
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
        }
    }
}

public struct FeedSource: Hashable, Codable, Identifiable, Sendable {
    public var id: String
    public var name: String
    public var url: String
    public var info: String

    public init(id: String, name: String, url: String, info: String) {
        self.id = id
        self.name = name
        self.url = url
        self.info = info
    }

    public func validated() throws -> FeedSource {
        guard !id.isEmpty, id.utf8.count <= 32,
            id.utf8.allSatisfy({ ($0 >= 0x61 && $0 <= 0x7a) || ($0 >= 0x30 && $0 <= 0x39) || $0 == 0x2d })
        else { throw ValidationError("feed id must be 1-32 chars of a-z, 0-9, -") }
        guard url.utf8.count <= 512, let u = URL(string: url), u.scheme == "https",
            let host = u.host?.lowercased(), !host.isEmpty, u.user == nil, u.password == nil
        else { throw ValidationError("feed URL must be a plain https:// URL") }
        // Feeds must be on the public internet, not this Mac or the local network.
        let bare = host.hasPrefix("[") && host.hasSuffix("]") ? String(host.dropFirst().dropLast()) : host
        if bare == "localhost" || bare.hasSuffix(".localhost") || bare.hasSuffix(".local")
            || bare.hasSuffix(".internal")
        {
            throw ValidationError("feed URL must point to a public host")
        }
        if let ip = IPAddress(bare), SpecialRanges.reserved.contains(ip) {
            throw ValidationError("feed URL must point to a public host")
        }
        var f = self
        f.name = String(name.prefix(64))
        f.info = String(info.prefix(200))
        return f
    }
}

public struct Settings: Hashable, Codable, Sendable {
    public var mode: PromptMode = .ask
    public var enforcement: Enforcement = .failOpen
    public var allowPrivateNetworks = true
    public var vpnPresets: [VPNPreset] = VPNPreset.allCases
    /// Fail-closed only: allow all traffic through VPN tunnels.
    public var allowVPNInterfaces = false
    public var blockedCountries: [String] = []
    public var enabledFeeds: [String] = []
    public var customFeeds: [FeedSource] = []

    public init() {}

    public static let maxCustomFeeds = 10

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
        s.vpnPresets = Array(Set(vpnPresets)).sorted { $0.rawValue < $1.rawValue }
        return s
    }

    public var allFeeds: [FeedSource] { FeedCatalog.builtIn + customFeeds }
}

public struct Config: Codable, Equatable, Sendable {
    public static let currentVersion = 1
    public static let maxRules = 5000

    public var version = Config.currentVersion
    public var settings = Settings()
    public var rules: [Rule] = []
    /// Set when the user confirms the network still works in fail-closed mode.
    public var failClosedConfirmed = false
    /// Emergency "allow everything" switch. Survives daemon restarts.
    public var panic = false

    public init() {}

    /// True if a rule or the country blocklist already settles what happens to
    /// this connection, so there is nothing to ask. Blocks settle it for every app.
    public func settles(app: String, ip: IPAddress, hostname: String?, country: String?) -> Bool {
        if let c = country, settings.blockedCountries.contains(c) { return true }
        return rules.contains {
            ($0.action == .block || $0.appIdentity == nil || $0.appIdentity == app)
                && $0.matches(ip: ip, hostname: hostname)
        }
    }

    /// Replaces the rule with the same id, keeping its place in the list.
    public mutating func replaceRule(_ rule: Rule) throws {
        guard let i = rules.firstIndex(where: { $0.id == rule.id }) else {
            throw ValidationError("this rule no longer exists")
        }
        rules[i] = rule
        rules.removeAll { $0.id != rule.id && $0.target == rule.target && $0.appIdentity == rule.appIdentity }
    }

    public func validated() throws -> Config {
        guard version == Config.currentVersion else { throw ValidationError("unsupported config version \(version)") }
        guard rules.count <= Config.maxRules else { throw ValidationError("too many rules") }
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
