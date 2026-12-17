/// One connection that must be treated differently from the general policy
/// because of a rule for its app. pf cannot see apps, so the daemon matches the
/// connection itself, by local port and remote address.
public struct AppOverride: Hashable, Sendable {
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
        exceptions: [CIDR] = []
    ) {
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
    /// The most overrides pf gets. The last ones in the order of `appRules` are left out.
    public static let maxOverrides = 4000

    /// The rules for the app anchor. Connections come before unconnected
    /// sockets, which match on the local port alone, and blocks before allows.
    public static func appRules(_ overrides: some Sequence<AppOverride>) -> String {
        let unique = Set(overrides)
        let order = unique.sorted { a, b in
            if (a.remote == nil) != (b.remote == nil) { return b.remote == nil }
            if a.allowed != b.allowed { return !a.allowed }
            return (a.localPort, a.remotePort, a.proto.rawValue, "\(a.remote?.description ?? "")")
                < (b.localPort, b.remotePort, b.proto.rawValue, "\(b.remote?.description ?? "")")
        }
        return order.prefix(maxOverrides).flatMap(\.rules).map { $0 + "\n" }.joined()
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
            allowed: v.allowed, proto: proto, localPort: localPort, remote: remote, remotePort: remotePort)
    }

    /// For a UDP socket that is not connected: pf has to match its port alone.
    /// Needed for apps with "block everything", and in fail-closed mode to let
    /// an app reach what only it may reach. Port 5353 is shared between apps
    /// (mDNS), and system services use ports below 1024, so those are left out.
    public func unconnectedOverride(app: String, localPort: UInt16) -> AppOverride? {
        guard !panic, localPort >= 1024, localPort != 5353, let rules = appRules[app] else { return nil }
        let blocked = rules.contains { $0.rule.action == .block && $0.rule.target == .any }
        guard blocked || enforcement == .failClosed else { return nil }
        let allowed = rules.filter { $0.rule.action == .allow }.reduce(CIDRSet()) { $0.union($1.set) }
        guard blocked || !allowed.isEmpty else { return nil }
        return AppOverride(
            allowed: !blocked, proto: .udp, localPort: localPort, remote: nil, remotePort: 0,
            exceptions: Array(allowed.cidrs.prefix(64)))
    }
}
