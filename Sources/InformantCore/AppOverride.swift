/// One connection that must be treated differently from the general policy
/// because of a rule for its app. pf cannot see apps, so the daemon matches the
/// connection itself, by local port and remote address.
public struct AppOverride: Hashable, Sendable {
    /// The app's identity.
    public var app: String
    public var allowed: Bool
    public var proto: TransportProtocol
    public var localPort: UInt16
    /// Nil for a UDP socket that is not connected and can send anywhere.
    public var remote: IPAddress?
    public var remotePort: UInt16
    /// Destinations an unconnected socket may still reach.
    public var exceptions: [CIDR]

    public init(
        allowed: Bool, proto: TransportProtocol, localPort: UInt16, remote: IPAddress?, remotePort: UInt16,
        exceptions: [CIDR] = [], app: String = ""
    ) {
        self.app = app
        self.allowed = allowed
        self.proto = proto
        self.localPort = localPort
        self.remote = remote?.unmapped
        self.remotePort = remotePort
        self.exceptions = exceptions
    }

    /// The pf rules for this connection, both ways.
    var rules: [String] {
        let p = "proto \(proto.rawValue)"
        guard let r = remote else {
            return exceptions.flatMap {
                [
                    "pass out quick \(p) from any port = \(localPort) to \($0) no state",
                    "pass in quick \(p) from \($0) to any port = \(localPort) no state",
                ]
            }
                + (allowed
                    ? []
                    : [
                        "block drop out quick \(p) from any port = \(localPort) to any",
                        "block drop in quick \(p) from any to any port = \(localPort)",
                    ])
        }
        let (verb, end) = allowed ? ("pass", " no state") : ("block drop", "")
        return [
            "\(verb) out quick \(p) from any port = \(localPort) to \(r) port = \(remotePort)\(end)",
            "\(verb) in quick \(p) from \(r) port = \(remotePort) to any port = \(localPort)\(end)",
        ]
    }
}

extension PFCompiler {
    /// The most overrides pf gets, and the most rules made from them.
    public static let maxOverrides = 4000
    static let maxAppRules = 12_000

    /// What fits. Every app gets a fair share, so one with thousands of connections cannot push
    /// out the rules of others. Also returns how many were left out, by app. If the exceptions
    /// of unconnected sockets make too many rules, the apps with the most lose theirs, not the block.
    public static func fitting(_ overrides: [AppOverride]) -> (kept: [AppOverride], dropped: [String: Int]) {
        var apps = Dictionary(grouping: Set(overrides), by: \.app)
        var dropped: [String: Int] = [:]
        if apps.values.reduce(0, { $0 + $1.count }) > maxOverrides {
            var room = maxOverrides
            for (i, (app, all)) in apps.sorted(by: { ($0.value.count, $0.key) < ($1.value.count, $1.key) }).enumerated()
            {
                let share = min(all.count, room / (apps.count - i))
                room -= share
                guard share < all.count else { continue }
                apps[app] = Array(sorted(all).prefix(share))
                dropped[app] = all.count - share
            }
        }
        let rules = apps.mapValues { $0.reduce(0) { $0 + 2 + 2 * $1.exceptions.count } }
        var total = rules.values.reduce(0, +)
        for (app, n) in rules.sorted(by: { ($0.value, $0.key) > ($1.value, $1.key) }) where total > maxAppRules {
            apps[app] = apps[app]?.map { o in
                var o = o
                o.exceptions = []
                return o
            }
            total -= n - 2 * (apps[app]?.count ?? 0)
        }
        return (apps.values.flatMap { $0 }, dropped)
    }

    /// The rules for the app anchor. Connections come before unconnected
    /// sockets, which match on the local port alone, and blocks before allows.
    public static func appRules(_ overrides: some Sequence<AppOverride>) -> String {
        sorted(Array(Set(overrides))).flatMap(\.rules).map { $0 + "\n" }.joined()
    }

    private static func sorted(_ overrides: [AppOverride]) -> [AppOverride] {
        overrides.sorted { a, b in
            if (a.remote == nil) != (b.remote == nil) { return b.remote == nil }
            if a.allowed != b.allowed { return !a.allowed }
            return (a.localPort, a.remotePort, a.proto.rawValue, "\(a.remote?.description ?? "")")
                < (b.localPort, b.remotePort, b.proto.rawValue, "\(b.remote?.description ?? "")")
        }
    }
}

extension PolicySnapshot {
    /// The override this connection needs, or nil if pf's general rules
    /// already do the right thing.
    public func override(
        app: String, hostname: String?, proto: TransportProtocol, localPort: UInt16, remote: IPAddress,
        remotePort: UInt16, interface: String? = nil
    ) -> AppOverride? {
        guard appRules[app] != nil, localPort != 0 else { return nil }
        let v = evaluate(
            app: app, hostname: hostname, ip: remote, port: remotePort, proto: proto, interface: interface)
        let general = evaluate(ip: remote, port: remotePort, proto: proto, interface: interface)
        guard v.allowed != general.allowed else { return nil }
        return AppOverride(
            allowed: v.allowed, proto: proto, localPort: localPort, remote: remote, remotePort: remotePort,
            app: app)
    }

    /// For a UDP socket that is not connected: pf has to match its port alone.
    /// Needed for apps with "block everything", and in fail-closed mode to let
    /// an app reach what only it may reach. Port 5353 is shared between apps
    /// (mDNS), and system services use ports below 1024, so those are left out.
    public func unconnectedOverride(app: String, localPort: UInt16) -> AppOverride? {
        guard !panic, !paranoid, localPort >= 1024, localPort != 5353, let rules = appRules[app] else { return nil }
        let blocked = rules.contains { $0.rule.action == .block && $0.rule.target == .any }
        guard blocked || enforcement == .failClosed else { return nil }
        // A prompt answer leaves out what a rule or list blocks for every app.
        let allowed = rules.filter { $0.rule.action == .allow }.reduce(CIDRSet()) { all, r in
            all.union(r.rule.isFromPrompt ? CIDRSet(r.set.cidrs.filter { !blocks($0) }) : r.set)
        }
        guard blocked || !allowed.isEmpty else { return nil }
        return AppOverride(
            allowed: !blocked, proto: .udp, localPort: localPort, remote: nil, remotePort: 0,
            exceptions: Array(allowed.cidrs.prefix(64)), app: app)
    }
}
