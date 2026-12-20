import Foundation

/// Traffic with one address since it became active. Quiet addresses are
/// dropped after a while and start again from zero.
public struct PlaceTraffic: Hashable, Codable, Sendable {
    public var bytesIn: UInt64
    public var bytesOut: UInt64
    /// The part of these bytes that belongs to approved connections.
    public var approvedIn: UInt64
    public var approvedOut: UInt64
    /// New connections that were blocked.
    public var blocked: UInt64
    public var country: String?

    public init(
        bytesIn: UInt64 = 0, bytesOut: UInt64 = 0, approvedIn: UInt64 = 0, approvedOut: UInt64 = 0,
        blocked: UInt64 = 0, country: String? = nil
    ) {
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.approvedIn = approvedIn
        self.approvedOut = approvedOut
        self.blocked = blocked
        self.country = country
    }
}

/// The addresses in use right now, for the live map.
public struct ActiveTraffic {
    /// Seconds without traffic after which an address is forgotten. Longer
    /// than the time between two looks by the map.
    static let quiet = 30.0
    static let limit = 2000

    private var entries: [IPAddress: (traffic: PlaceTraffic, last: Double)] = [:]
    private var nextTidy = 0

    public init() {}

    /// Addresses without a known country are not on the map.
    public mutating func add(_ ip: IPAddress, country: String?, now: Double, _ change: (inout PlaceTraffic) -> Void) {
        guard let country = country else { return }
        if entries[ip] == nil, entries.count >= max(nextTidy, 200) {
            tidy(now: now)
            // Not again for every new address while most of them are busy.
            nextTidy = min(entries.count * 2, ActiveTraffic.limit)
            guard entries.count < ActiveTraffic.limit else { return }
        }
        var e = entries[ip] ?? (PlaceTraffic(country: country), now)
        change(&e.traffic)
        e.last = now
        entries[ip] = e
    }

    public mutating func totals(now: Double) -> [String: PlaceTraffic] {
        tidy(now: now)
        return Dictionary(entries.map { ($0.key.description, $0.value.traffic) }, uniquingKeysWith: { a, _ in a })
    }

    private mutating func tidy(now: Double) {
        entries = entries.filter { now - $0.value.last < ActiveTraffic.quiet }
    }
}

/// Which way data moves, as seen from this Mac.
public enum TrafficDirection: String, Codable, CaseIterable, Sendable {
    case inbound, outbound
}

/// Turns running totals into the arrows on the map. Each place has a lane
/// per direction and decision. A lane fires an arrow again and again while
/// data moves.
/// Times are seconds on any steady clock.
public struct LiveLanes {
    public struct Key: Hashable, Sendable {
        public var place: MapPlace
        public var direction: TrafficDirection
        public var decision: Decision

        public init(place: MapPlace, direction: TrafficDirection, decision: Decision = .unasked) {
            self.place = place
            self.direction = direction
            self.decision = decision
        }

        /// A fixed order, so that lanes do not swap places while drawing. Choices are on top.
        var order: (String, Double, Double, String, Int) {
            let top = decision == .unasked ? 0 : decision == .approved ? 1 : 2
            return (place.country, place.lon, place.lat, direction.rawValue, top)
        }
    }

    /// What to draw for one lane at one moment.
    public struct Lane: Equatable, Sendable {
        public var key: Key
        public var width: Double
        public var opacity: Double
        /// How far the arrow has flown, 0 to 1. Nil between two arrows.
        public var progress: Double?

        public init(key: Key, width: Double, opacity: Double, progress: Double?) {
            self.key = key
            self.width = width
            self.opacity = opacity
            self.progress = progress
        }
    }

    private struct State {
        var start: Double
        var activeUntil: Double
        var oldWidth: Double
        var newWidth: Double
        var widthChanged: Double

        func width(at now: Double) -> Double {
            let t = min(1, max(0, (now - widthChanged) / 0.8))
            return oldWidth + (newWidth - oldWidth) * t * t * (3 - 2 * t)
        }

        /// When the last arrow lands.
        var lands: Double {
            let shots = max(1, ((activeUntil - start) / LiveLanes.period).rounded(.up))
            return start + (shots - 1) * LiveLanes.period + LiveLanes.flight
        }
    }

    static let flight = 1.5
    static let period = 1.9
    static let fade = 0.8
    /// After a longer pause the old totals say nothing about traffic now.
    static let maxGap = 10.0
    public static let maxLanes = 24
    static let maxBlocked = 8

    private var lanes: [Key: State] = [:]
    private var last: (totals: [String: PlaceTraffic], time: Double)?

    /// How long a line stays after its traffic stops, in seconds.
    public var hold = TrafficStyle.stays[0]

    public init() {}

    /// Line width for a rate: 1.5 at 1 KB/s or less, up to 8 at 10 MB/s.
    public static func width(bytesPerSecond r: Double) -> Double {
        1.5 + 6.5 * min(1, max(0, log10(max(r, 1) / 1000) / 4))
    }

    /// `totals` are by address, and `locate` finds an address on the map.
    public mutating func update(
        _ totals: [String: PlaceTraffic], now: Double, locate: (String, PlaceTraffic) -> MapPlace?
    ) {
        defer { last = (totals, now) }
        lanes = lanes.filter { $0.value.lands + LiveLanes.fade > now }
        guard let last = last, now > last.time, now - last.time <= LiveLanes.maxGap else { return }
        var moving = [Key: Double]()
        var blocked = [Key: Double]()
        for (address, t) in totals {
            let old = last.totals[address] ?? PlaceTraffic()
            guard t != old else { continue }
            // Smaller totals mean the daemon restarted: wait for the next ones.
            guard t.bytesIn >= old.bytesIn, t.bytesOut >= old.bytesOut, t.blocked >= old.blocked,
                t.approvedIn >= old.approvedIn, t.approvedOut >= old.approvedOut,
                let place = locate(address, t)
            else { continue }
            let seconds = now - last.time
            func add(_ direction: TrafficDirection, _ bytes: UInt64, approved: UInt64) {
                let rest = bytes - min(approved, bytes)
                for (decision, n) in [(Decision.approved, approved), (.unasked, rest)] where n > 0 {
                    moving[Key(place: place, direction: direction, decision: decision), default: 0] +=
                        Double(n) / seconds
                }
            }
            add(.inbound, t.bytesIn - old.bytesIn, approved: t.approvedIn - old.approvedIn)
            add(.outbound, t.bytesOut - old.bytesOut, approved: t.approvedOut - old.approvedOut)
            if t.blocked > old.blocked {
                blocked[Key(place: place, direction: .outbound, decision: .blocked), default: 0] +=
                    Double(t.blocked - old.blocked)
            }
        }
        func busiest(_ list: [Key: Double], _ n: Int) -> ArraySlice<(key: Key, value: Double)> {
            list.sorted { $0.value != $1.value ? $0.value > $1.value : $0.key.order < $1.key.order }.prefix(n)
        }
        for (key, _) in busiest(blocked, LiveLanes.maxBlocked) { activate(key, width: 2.5, now: now) }
        for (key, rate) in busiest(moving, LiveLanes.maxLanes) {
            activate(key, width: LiveLanes.width(bytesPerSecond: rate), now: now)
        }
    }

    private mutating func activate(_ key: Key, width: Double, now: Double) {
        if var s = lanes[key], now < s.lands {
            s.oldWidth = s.width(at: now)
            s.newWidth = width
            s.widthChanged = now
            s.activeUntil = now + hold
            lanes[key] = s
            return
        }
        // Spread the starts, so the arrows do not all fly in step.
        let seed = (key.place.country + key.place.town).utf8.reduce(key.direction == .inbound ? 50 : 0) {
            ($0 * 31 + Int($1)) % 100
        }
        let start = now + Double(seed) / 100 * 0.9
        lanes[key] = State(
            start: start, activeUntil: start + hold, oldWidth: width, newWidth: width, widthChanged: now)
    }

    public func frame(now: Double) -> [Lane] {
        lanes.compactMap { key, s -> Lane? in
            guard now >= s.start, now < s.lands + LiveLanes.fade else { return nil }
            let since = (now - s.start).truncatingRemainder(dividingBy: LiveLanes.period)
            let flying = now < s.lands && since <= LiveLanes.flight
            let opacity = min(1, (now - s.start) / 0.3, (s.lands + LiveLanes.fade - now) / LiveLanes.fade)
            return Lane(
                key: key, width: s.width(at: now), opacity: opacity,
                progress: flying ? since / LiveLanes.flight : nil)
        }
        .sorted { $0.key.order < $1.key.order }
    }

    /// True when there is nothing left to animate.
    public func isIdle(now: Double) -> Bool { lanes.values.allSatisfy { $0.lands + LiveLanes.fade <= now } }
}
