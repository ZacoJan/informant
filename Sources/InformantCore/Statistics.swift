import Foundation

/// Connections and bytes, as counted for one app, country, hour and so on.
public struct TrafficCounter: Hashable, Codable, Sendable {
    public var connections = 0
    public var blocked = 0
    public var bytesIn: UInt64 = 0
    public var bytesOut: UInt64 = 0

    public init(connections: Int = 0, blocked: Int = 0, bytesIn: UInt64 = 0, bytesOut: UInt64 = 0) {
        self.connections = connections
        self.blocked = blocked
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
    }

    public var bytes: UInt64 { bytesIn &+ bytesOut }

    public static func += (a: inout TrafficCounter, b: TrafficCounter) {
        a.connections += b.connections
        a.blocked += b.blocked
        a.bytesIn = a.bytesIn &+ b.bytesIn
        a.bytesOut = a.bytesOut &+ b.bytesOut
    }

    // Short keys: there are thousands of these in each file.
    private enum CodingKeys: String, CodingKey {
        case connections = "c"
        case blocked = "b"
        case bytesIn = "i"
        case bytesOut = "o"
    }
}

/// What a connection is probably for, judged by its port.
public enum TrafficKind {
    public static func name(port: UInt16, proto: TransportProtocol) -> String {
        switch (proto, port) {
        case (.tcp, 443), (.tcp, 8443): return "Secure web (HTTPS)"
        case (.udp, 443): return "Secure web (QUIC)"
        case (.tcp, 80), (.tcp, 8080): return "Unencrypted web (HTTP)"
        case (_, 53): return "DNS lookups"
        case (_, 853): return "Encrypted DNS"
        case (_, 5353): return "Local discovery"
        case (.tcp, 22): return "SSH"
        case (.tcp, 25), (.tcp, 465), (.tcp, 587), (.tcp, 110), (.tcp, 143), (.tcp, 993), (.tcp, 995): return "Email"
        case (.tcp, 5223), (.tcp, 2197), (.tcp, 5228): return "Push notifications"
        case (.udp, 123): return "Clock sync"
        case (.udp, 3478...3497), (.udp, 19302...19309): return "Calls and video chat"
        case (.tcp, 445), (.tcp, 139), (.tcp, 548), (_, 2049): return "File sharing"
        case (.tcp, 3389), (.tcp, 5900): return "Remote desktop"
        case (.udp, 51820), (.udp, 41641), (_, 1194), (.udp, 500), (.udp, 4500): return "VPN"
        default: return proto == .tcp ? "Other (TCP)" : "Other (UDP)"
        }
    }
}

/// Hourly traffic totals, kept by the daemon for 30 days. Only totals are
/// stored: no addresses, hostnames or single connections.
public struct TrafficStats: Sendable {
    public static let retentionHours = 30 * 24
    /// Destination keys for traffic without a country.
    public static let localNetwork = "LAN"
    public static let unknownCountry = "??"
    static let maxAppsPerHour = 200
    static let otherApps = "other"

    public struct Hour: Codable, Equatable, Sendable {
        public var total = TrafficCounter()
        public var apps: [String: TrafficCounter] = [:]
        public var countries: [String: TrafficCounter] = [:]
        public var kinds: [String: TrafficCounter] = [:]
        public var protocols: [String: TrafficCounter] = [:]

        /// False for a damaged file whose numbers could overflow the totals.
        var isPlausible: Bool {
            let parts = [apps, countries, kinds, protocols]
            return ([total] + parts.flatMap(\.values)).allSatisfy {
                (0...(1 << 50)).contains($0.connections) && (0...(1 << 50)).contains($0.blocked)
                    && $0.bytesIn <= 1 << 50 && $0.bytesOut <= 1 << 50
            }
        }
    }

    /// One file on disk: the hours of one UTC day.
    public struct Day: Codable, Equatable, Sendable {
        public var hours: [Int: Hour] = [:]
        /// Display names of the apps in `hours`.
        public var names: [String: String] = [:]
    }

    public private(set) var days: [Int: Day] = [:]
    /// Days changed since they were last saved.
    public private(set) var unsaved = Set<Int>()

    public init() {}

    static func hour(_ d: Date) -> Int { Int((d.timeIntervalSince1970 / 3600).rounded(.down)) }

    /// Where a destination is counted: a country code, the local network or unknown.
    public static func place(country: String?, ip: IPAddress) -> String {
        if let c = country { return c }
        let local = (SpecialRanges.privateNetworks + SpecialRanges.alwaysAllowed).contains { $0.contains(ip.unmapped) }
        return local ? localNetwork : unknownCountry
    }

    public mutating func record(
        app: AppInfo, place: String, port: UInt16, proto: TransportProtocol, _ c: TrafficCounter, at date: Date = Date()
    ) {
        let h = TrafficStats.hour(date)
        var hour = days[h / 24]?.hours[h] ?? Hour()
        let known = hour.apps[app.identity] != nil || hour.apps.count < TrafficStats.maxAppsPerHour
        let key = known ? app.identity : TrafficStats.otherApps
        hour.total += c
        hour.apps[key, default: TrafficCounter()] += c
        hour.countries[place, default: TrafficCounter()] += c
        hour.kinds[TrafficKind.name(port: port, proto: proto), default: TrafficCounter()] += c
        hour.protocols[proto.rawValue.uppercased(), default: TrafficCounter()] += c
        days[h / 24, default: Day()].hours[h] = hour
        days[h / 24, default: Day()].names[key] = known ? app.displayName : "Other apps"
        unsaved.insert(h / 24)
    }

    /// Puts back a saved day, unless something was already counted for it.
    public mutating func load(day: Int, _ saved: Day) {
        guard days[day] == nil, saved.hours.keys.allSatisfy({ $0 / 24 == day }),
            saved.hours.values.allSatisfy(\.isPlausible)
        else { return }
        days[day] = saved
    }

    public mutating func markSaved(_ day: Int) { unsaved.remove(day) }

    /// Drops days past the retention period and returns them.
    public mutating func prune(now: Date = Date()) -> [Int] {
        let oldest = (TrafficStats.hour(now) - TrafficStats.retentionHours) / 24
        // A few days at a time: a clock set a year ahead by mistake would otherwise delete
        // everything at once.
        let old = Array(days.keys.filter { $0 < oldest }.sorted().prefix(2))
        for d in old {
            days[d] = nil
            unsaved.remove(d)
        }
        return old
    }

    /// Totals over the last `hours` hours, including the current one.
    public func summary(hours: Int, now: Date = Date(), calendar: Calendar = .current) -> StatsSummary {
        let span = max(1, min(hours, TrafficStats.retentionHours))
        let last = TrafficStats.hour(now)
        var s = StatsSummary(hours: span)
        var apps = [String: TrafficCounter](), countries = apps, kinds = apps, protocols = apps
        var names = [String: String]()
        for h in (last - span + 1)...last {
            guard let day = days[h / 24], let hour = day.hours[h] else { continue }
            s.total += hour.total
            apps.merge(hour.apps, uniquingKeysWith: TrafficStats.sum)
            countries.merge(hour.countries, uniquingKeysWith: TrafficStats.sum)
            kinds.merge(hour.kinds, uniquingKeysWith: TrafficStats.sum)
            protocols.merge(hour.protocols, uniquingKeysWith: TrafficStats.sum)
            names.merge(day.names) { $1 }
            let local = calendar.component(.hour, from: Date(timeIntervalSince1970: Double(h) * 3600))
            s.hourOfDay[local] += hour.total
        }
        func rows(_ d: [String: TrafficCounter], limit: Int = 300) -> [StatsSummary.Row] {
            let all = d.map { StatsSummary.Row(key: $0.key, name: names[$0.key] ?? $0.key, counter: $0.value) }
            return Array(StatsSummary.ranked(all, by: .volume).prefix(limit))
        }
        s.apps = rows(apps)
        s.countries = rows(countries)
        s.kinds = rows(kinds)
        s.protocols = rows(protocols)
        return s
    }

    private static func sum(_ a: TrafficCounter, _ b: TrafficCounter) -> TrafficCounter {
        var c = a
        c += b
        return c
    }
}

public struct StatsSummary: Hashable, Codable, Sendable {
    public struct Row: Hashable, Codable, Identifiable, Sendable {
        /// App identity, country code or kind of traffic.
        public var key: String
        public var name: String
        public var counter: TrafficCounter
        public var id: String { key }

        public init(key: String, name: String, counter: TrafficCounter) {
            self.key = key
            self.name = name
            self.counter = counter
        }
    }

    public enum Metric: String, CaseIterable, Sendable {
        case volume, connections

        public func value(_ c: TrafficCounter) -> Double {
            self == .volume ? Double(c.bytes) : Double(c.connections)
        }
    }

    public var hours: Int
    public var total = TrafficCounter()
    public var apps: [Row] = []
    public var countries: [Row] = []
    public var kinds: [Row] = []
    public var protocols: [Row] = []
    /// 24 entries: traffic by local hour of the day, added up over the period.
    public var hourOfDay = [TrafficCounter](repeating: TrafficCounter(), count: 24)

    public init(hours: Int) { self.hours = hours }

    /// Largest first; ties in name order so the list does not jump around.
    public static func ranked(_ rows: [Row], by m: Metric) -> [Row] {
        rows.sorted {
            let (a, b) = (m.value($0.counter), m.value($1.counter))
            return a == b ? ($0.name, $0.key) < ($1.name, $1.key) : a > b
        }
    }

    /// The local hour with the most traffic, or nil without any.
    public func busiestHour(by m: Metric) -> Int? {
        guard let i = hourOfDay.indices.max(by: { m.value(hourOfDay[$0]) < m.value(hourOfDay[$1]) }),
            m.value(hourOfDay[i]) > 0
        else { return nil }
        return i
    }
}
