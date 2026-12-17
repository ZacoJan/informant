import Foundation

/// One notification about an app and a threat list.
public struct ThreatAlert: Equatable, Sendable {
    public var title: String
    public var body: String
}

/// Decides which connections are worth a notification. An app that keeps
/// trying is reported once an hour, and a noisy list cannot flood the screen.
public struct ThreatAlerts {
    private var last: [String: Date] = [:]
    private var recent: [Date] = []
    private static let quiet: TimeInterval = 3600
    private static let window: TimeInterval = 600
    private static let maxInWindow = 5

    public init() {}

    public mutating func check(_ flows: [FlowEvent], lists: [String: String], now: Date = Date()) -> [ThreatAlert] {
        var out = [ThreatAlert]()
        for f in flows {
            guard let id = f.verdict.threatList else { continue }
            let key = "\(f.app.identity)|\(id)|\(f.verdict.allowed)"
            if let t = last[key], now.timeIntervalSince(t) < ThreatAlerts.quiet { continue }
            recent.removeAll { now.timeIntervalSince($0) >= ThreatAlerts.window }
            guard recent.count <= ThreatAlerts.maxInWindow else { continue }
            recent.append(now)
            if recent.count > ThreatAlerts.maxInWindow {
                out.append(
                    ThreatAlert(
                        title: "More connections to threat lists", body: "Open Informant to see all of them."))
                continue
            }
            // Only once it is shown: others must not be able to crowd it out for an hour.
            last[key] = now
            let list = lists[id] ?? id
            let ip = f.remote.description
            out.append(
                ThreatAlert(
                    title: f.verdict.allowed
                        ? "\(f.app.displayName) contacted a server on \"\(list)\""
                        : "\(f.app.displayName) tried to reach a server on \"\(list)\"",
                    body: (f.hostname.map { "\($0) (\(ip))" } ?? ip)
                        + (f.verdict.allowed ? ". It was not blocked." : ". Informant blocked it.")))
        }
        if last.count > 1000 { last = last.filter { now.timeIntervalSince($0.value) < ThreatAlerts.quiet } }
        return out
    }
}

/// A server an app was connected to, for checking against the lists.
public struct SeenAddress: Hashable, Codable, Sendable {
    public var ip: IPAddress
    public var host: String?

    public init(ip: IPAddress, host: String?) {
        self.ip = ip
        self.host = host
    }

    /// The most that fit in one request.
    public static let maxPerRequest = 20_000
}

/// What the history says about one app and one server, from before a list had it.
public struct PastContact: Hashable, Identifiable, Sendable {
    public var app: String
    public var appID: String
    public var address: SeenAddress
    public var last: Date
    public var count: Int

    public init(app: String, appID: String, address: SeenAddress, last: Date, count: Int) {
        self.app = app
        self.appID = appID
        self.address = address
        self.last = last
        self.count = count
    }

    public var id: String { "\(appID)|\(address.ip)|\(address.host ?? "")" }
}

/// Reads the answer to "what is the newest release?".
public enum ReleaseCheck {
    public static let api = "https://api.github.com/repos/ZacoJan/informant/releases/latest"
    /// Always this page, whatever the answer says.
    public static let page = "https://github.com/ZacoJan/informant/releases/latest"

    /// The version in the answer if it is newer than `current`. Only numbers
    /// and dots come out of it.
    public static func newer(_ data: Data, than current: String) throws -> String? {
        struct Release: Decodable {
            let tag_name: String
            let draft: Bool?
            let prerelease: Bool?
        }
        guard data.count <= 1 << 20, let r = try? IPC.decodeUntrusted(Release.self, from: data),
            let new = numbers(r.tag_name), let old = numbers(current)
        else { throw ValidationError("The answer from GitHub could not be read.") }
        guard r.draft != true, r.prerelease != true, old.lexicographicallyPrecedes(new) else { return nil }
        return new.map(String.init).joined(separator: ".")
    }

    private static func numbers(_ version: String) -> [Int]? {
        let parts = (version.hasPrefix("v") ? version.dropFirst() : version[...])
            .split(separator: ".", omittingEmptySubsequences: false)
        guard (2...3).contains(parts.count),
            parts.allSatisfy({ (1...5).contains($0.utf8.count) && $0.utf8.allSatisfy { (0x30...0x39).contains($0) } })
        else { return nil }
        let n = parts.compactMap { Int($0) }
        return n.count == 2 ? n + [0] : n
    }
}
