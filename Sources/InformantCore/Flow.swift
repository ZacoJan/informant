import Foundation

/// The app that opened a socket. `identity` is the code-signing identifier if
/// Apple or a developer known to Apple signed it, otherwise its path.
public struct AppInfo: Hashable, Codable, Sendable {
    public var identity: String
    public var displayName: String
    public var path: String
    public var teamID: String?
    /// Signed by Apple or with a certificate from Apple. False for ad-hoc signatures.
    public var signed: Bool
    public var pid: Int32

    public init(identity: String, displayName: String, path: String, teamID: String?, signed: Bool, pid: Int32) {
        self.identity = identity
        self.displayName = displayName
        self.path = path
        self.teamID = teamID
        self.signed = signed
        self.pid = pid
    }

    /// Keeps only what can be seen and truncates to `limit`. Programs choose their own names,
    /// and these names appear in prompts: no line breaks, invisible characters, text-direction
    /// overrides or piles of accents.
    public static func cleanName(_ s: String, limit: Int = 32) -> String {
        var out = String.UnicodeScalarView()
        var kept = 0
        var marks = 0
        for c in s.unicodeScalars {
            guard kept < limit else { break }
            var c = c
            switch c.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator, .privateUse, .unassigned, .surrogate:
                continue
            case .spaceSeparator: c = " "
            case .nonspacingMark, .enclosingMark, .spacingMark:
                marks += 1
                if marks > 2 { continue }
            default: marks = 0
            }
            // Braille "blank" is a symbol that shows nothing.
            if c.properties.isDefaultIgnorableCodePoint || c.value == 0x2800 { continue }
            out.append(c)
            kept += 1
        }
        return String(out)
    }

    /// Whether an identity, which can be a path with any name in it, is free of control
    /// characters and text-direction overrides.
    /// False for a process that could not be identified: one that exited first, one known only
    /// by its pid, or one that runs another program than the one that made the socket. Any
    /// program can end up with such an identity, so no rule may match it alone.
    public static func isIdentified(_ identity: String) -> Bool {
        !(identity.hasPrefix("exited:") || identity.hasPrefix("pid:") || identity.hasPrefix("changed:"))
    }

    public var isIdentified: Bool { AppInfo.isIdentified(identity) }

    static func isValidIdentity(_ s: String) -> Bool {
        !s.isEmpty && s.unicodeScalars.count <= 1024
            && s.unicodeScalars.allSatisfy {
                $0.value >= 0x20 && !(0x7f...0x9f).contains($0.value)
                    && !(0x200e...0x200f).contains($0.value) && !(0x202a...0x202e).contains($0.value)
                    && !(0x2066...0x2069).contains($0.value)
            }
    }

    /// Who signed it and under which name, or where an unsigned program is. Unlike
    /// `displayName`, which is the name of the app's folder, a program cannot choose this freely.
    public var origin: String {
        let id = AppInfo.cleanName(String(identity.split(separator: ":", maxSplits: 1).last ?? ""), limit: 200)
        guard signed else { return "Unsigned · " + (path.isEmpty ? id : AppInfo.cleanName(path, limit: 1024)) }
        return (teamID.map { "Signed · Team \(AppInfo.cleanName($0)) · " } ?? "Signed by Apple · ") + id
    }

    /// A readable name from an identity: "apple:com.apple.Safari" gives "Safari".
    public static func shortName(identity: String) -> String {
        if identity.contains("/") { return cleanName(String(identity.split(separator: "/").last ?? "")) }
        let id = identity.split(separator: ":").last ?? ""
        let last = id.split(separator: ".").last.map(String.init) ?? ""
        return last.isEmpty ? identity : cleanName(last)
    }
}

public enum FlowState: String, Codable, Sendable {
    case connecting, established, closed, other
}

public enum VerdictReason: Hashable, Codable, Sendable {
    case loopback
    case essential
    case allowRule(UUID)
    /// A rule for this app only.
    case appRule(UUID)
    case temporaryAllow
    case blockRule(UUID)
    case country(String)
    /// A network blocked by number.
    case network(UInt32)
    case feed(String)
    /// On one of the user's allow lists.
    case allowList(String)
    case vpnPreset
    case vpnInterface
    /// Promiscuous mode. Named panic in older versions.
    case panic
    case paranoid
    case defaultAllow
    case defaultBlock

    public var label: String {
        switch self {
        case .loopback: return "Loopback"
        case .essential: return "Essential network service"
        case .allowRule: return "Allowed by rule"
        case .temporaryAllow: return "Allowed once"
        case .blockRule: return "Blocked by rule"
        case .appRule: return "App rule"
        case .country(let c): return "Blocked country \(c)"
        case .network(let n): return "Blocked network AS\(n)"
        case .feed(let f): return "Threat feed: \(f)"
        case .allowList: return "On your allow list"
        case .vpnPreset: return "VPN preset"
        case .vpnInterface: return "VPN interface"
        case .panic: return "Promiscuous mode (allow all)"
        case .paranoid: return "Paranoid mode (block all)"
        case .defaultAllow: return "No rule (fail-open)"
        case .defaultBlock: return "No rule (fail-closed)"
        }
    }

    /// The same, with the name of the threat list instead of its id.
    public func text(lists: [String: String]) -> String {
        if case .feed(let id) = self { return "Threat list: \(lists[id] ?? id)" }
        return label
    }
}

public struct Verdict: Hashable, Codable, Sendable {
    public var allowed: Bool
    public var reason: VerdictReason
    /// The list that marks this destination without blocking it.
    public var flaggedBy: String?

    public init(allowed: Bool, reason: VerdictReason, flaggedBy: String? = nil) {
        self.allowed = allowed
        self.reason = reason
        self.flaggedBy = flaggedBy
    }

    /// The list the destination is on, whether it was blocked or only flagged.
    public var threatList: String? {
        if case .feed(let id) = reason { return id }
        return flaggedBy
    }
}

public struct FlowEvent: Hashable, Codable, Identifiable, Sendable {
    public var id: UInt64
    public var time: Date
    public var app: AppInfo
    public var proto: TransportProtocol
    public var localPort: UInt16
    public var remote: IPAddress
    public var remotePort: UInt16
    public var hostname: String?
    public var country: String?
    public var state: FlowState
    public var bytesIn: UInt64
    public var bytesOut: UInt64
    public var verdict: Verdict

    public init(
        id: UInt64, time: Date, app: AppInfo, proto: TransportProtocol, localPort: UInt16,
        remote: IPAddress, remotePort: UInt16, hostname: String?, country: String?,
        state: FlowState, bytesIn: UInt64, bytesOut: UInt64, verdict: Verdict
    ) {
        self.id = id
        self.time = time
        self.app = app
        self.proto = proto
        self.localPort = localPort
        self.remote = remote
        self.remotePort = remotePort
        self.hostname = hostname
        self.country = country
        self.state = state
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.verdict = verdict
    }
}

extension FlowEvent {
    /// The way most of the data went. A blocked connection only tried to get out.
    public var mainDirection: TrafficDirection { verdict.allowed && bytesIn > bytesOut ? .inbound : .outbound }

    /// Keeps only the latest report of each flow, in the order they were last reported.
    public static func latestPerFlow(_ events: [FlowEvent]) -> [FlowEvent] {
        var seen = Set<UInt64>()
        var out = [FlowEvent]()
        for e in events.reversed() where seen.insert(e.id).inserted { out.append(e) }
        return out.reversed()
    }

    /// Merges new reports into a newest-first list. Known flows are updated
    /// in place and new ones go on top.
    public static func merge(_ current: [FlowEvent], _ batch: [FlowEvent], limit: Int) -> [FlowEvent] {
        var index = [UInt64: Int]()
        for (i, f) in current.enumerated() { index[f.id] = i }
        var updated = current
        var fresh = [FlowEvent]()
        var freshIndex = [UInt64: Int]()
        for f in batch {
            if let i = index[f.id] {
                updated[i] = f
            } else if let j = freshIndex[f.id] {
                fresh[j] = f
            } else {
                freshIndex[f.id] = fresh.count
                fresh.append(f)
            }
        }
        return Array((fresh.reversed() + updated).prefix(max(0, limit)))
    }
}

public enum PromptScope: String, Codable, CaseIterable, Sendable {
    /// The hostname and its subdomains.
    case host
    /// The registrable domain, such as example.co.uk.
    case domain
    /// The IP address only.
    case ip
    /// The surrounding small network: 256 IPv4 addresses (/24) or an IPv6 /64.
    case nearby
    /// The surrounding large network: 65,536 IPv4 addresses (/16) or an IPv6 /48.
    case wide
    /// The destination's whole country (block only).
    case country
    /// Everything this app connects to.
    case everything

    /// Prefix length used by the network scopes.
    public func prefix(for family: IPAddress.Family) -> Int? {
        switch self {
        case .nearby: return family == .v4 ? 24 : 64
        case .wide: return family == .v4 ? 16 : 48
        default: return nil
        }
    }
}

public enum PromptDecision: Hashable, Codable, Sendable {
    /// No more questions about this destination from this process for an hour. If
    /// it is blocked, it is opened for 15 minutes.
    case allowOnce
    case allowAlways(PromptScope)
    case block(PromptScope)
    /// Block for the asking app only.
    case blockForApp(PromptScope)
    /// Blocks this address for the asking app for 15 minutes, then asks again.
    case blockOnce
    /// No decision. The connection goes on as if unanswered, and the next one asks again.
    case ignoreOnce
    /// No decision, and no questions about this destination from this app until then.
    case ignoreUntil(Date)
    case allowUntil(PromptScope, Date)
    case blockUntil(PromptScope, appOnly: Bool, Date)

    /// The shortest and longest time an answer can be for.
    public static let shortest: TimeInterval = 60
    public static let longest: TimeInterval = 366 * 86400

    /// The end time, if this is an answer for a while.
    public var until: Date? {
        switch self {
        case .ignoreUntil(let d), .allowUntil(_, let d), .blockUntil(_, _, let d): return d
        default: return nil
        }
    }
}

public struct PromptRequest: Hashable, Codable, Identifiable, Sendable {
    public var id: UUID
    public var created: Date
    public var app: AppInfo
    public var remote: IPAddress
    public var remotePort: UInt16
    public var proto: TransportProtocol
    public var hostname: String?
    public var country: String?
    /// True if the connection stays blocked until this is answered (fail-closed mode).
    public var held: Bool
    /// The name of a list that flags this destination.
    public var flaggedBy: String?

    public init(
        id: UUID = UUID(), created: Date = Date(), app: AppInfo, remote: IPAddress, remotePort: UInt16,
        proto: TransportProtocol, hostname: String?, country: String?, held: Bool, flaggedBy: String? = nil
    ) {
        self.id = id
        self.created = created
        self.app = app
        self.remote = remote
        self.remotePort = remotePort
        self.proto = proto
        self.hostname = hostname
        self.country = country
        self.held = held
        self.flaggedBy = flaggedBy
    }

    /// One prompt per app and destination domain (or IP).
    public var coalescingKey: String {
        let dest = hostname.map(Domain.registrable) ?? remote.description
        return app.identity + "|" + dest
    }

    /// The rule target that a decision with `scope` creates.
    public func target(for scope: PromptScope) -> RuleTarget? {
        switch scope {
        case .host:
            if let h = hostname { return .domain(h) }
            return .network(CIDR(host: remote.unmapped))
        case .domain:
            if let h = hostname { return .domain(Domain.registrable(h)) }
            return .network(CIDR(host: remote.unmapped))
        case .ip:
            return .network(CIDR(host: remote.unmapped))
        case .nearby, .wide:
            let ip = remote.unmapped
            return CIDR(address: ip, prefix: scope.prefix(for: ip.family)!).map { .network($0) }
        case .country:
            return nil
        case .everything:
            return .any
        }
    }
}
