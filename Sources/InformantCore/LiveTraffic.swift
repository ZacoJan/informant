import Foundation

/// Traffic with one country since the daemon started.
public struct PlaceTraffic: Hashable, Codable, Sendable {
    public var bytesIn: UInt64
    public var bytesOut: UInt64
    /// New connections that were blocked.
    public var blocked: UInt64

    public init(bytesIn: UInt64 = 0, bytesOut: UInt64 = 0, blocked: UInt64 = 0) {
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.blocked = blocked
    }
}

/// Which way data moves, as seen from this Mac.
public enum TrafficDirection: String, Codable, CaseIterable, Sendable {
    case inbound, outbound
}

/// Turns running totals into the arrows on the map. Each country has a lane
/// per direction, and a lane fires an arrow again and again while data moves.
/// Times are seconds on any steady clock.
public struct LiveLanes {
    public struct Key: Hashable, Sendable {
        public var country: String
        public var direction: TrafficDirection
        public var blocked: Bool

        public init(country: String, direction: TrafficDirection, blocked: Bool = false) {
            self.country = country
            self.direction = direction
            self.blocked = blocked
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
    /// Longer than the time between two updates, so steady traffic has no gaps.
    static let hold = 3.0
    static let fade = 0.8
    /// After a longer pause the old totals say nothing about traffic now.
    static let maxGap = 10.0
    public static let maxLanes = 24
    static let maxBlocked = 8

    private var lanes: [Key: State] = [:]
    private var last: (totals: [String: PlaceTraffic], time: Double)?

    public init() {}

    /// Line width for a rate: 1.5 at 1 KB/s or less, up to 8 at 10 MB/s.
    public static func width(bytesPerSecond r: Double) -> Double {
        1.5 + 6.5 * min(1, max(0, log10(max(r, 1) / 1000) / 4))
    }

    public mutating func update(_ totals: [String: PlaceTraffic], now: Double) {
        defer { last = (totals, now) }
        lanes = lanes.filter { $0.value.lands + LiveLanes.fade > now }
        guard let last = last, now > last.time, now - last.time <= LiveLanes.maxGap else { return }
        var moving = [(Key, Double)]()
        var blocked = [(Key, Double)]()
        for (country, t) in totals {
            let old = last.totals[country] ?? PlaceTraffic()
            // Smaller totals mean the daemon restarted: wait for the next ones.
            guard t.bytesIn >= old.bytesIn, t.bytesOut >= old.bytesOut, t.blocked >= old.blocked else { continue }
            let seconds = now - last.time
            if t.bytesIn > old.bytesIn {
                let rate = Double(t.bytesIn - old.bytesIn) / seconds
                moving.append((Key(country: country, direction: .inbound), rate))
            }
            if t.bytesOut > old.bytesOut {
                let rate = Double(t.bytesOut - old.bytesOut) / seconds
                moving.append((Key(country: country, direction: .outbound), rate))
            }
            if t.blocked > old.blocked {
                blocked.append(
                    (Key(country: country, direction: .outbound, blocked: true), Double(t.blocked - old.blocked)))
            }
        }
        func busiest(_ list: [(Key, Double)], _ n: Int) -> ArraySlice<(Key, Double)> {
            list.sorted { $0.1 != $1.1 ? $0.1 > $1.1 : $0.0.country < $1.0.country }.prefix(n)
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
            s.activeUntil = now + LiveLanes.hold
            lanes[key] = s
            return
        }
        // Spread the starts, so the arrows do not all fly in step.
        let seed = key.country.utf8.reduce(key.direction == .inbound ? 50 : 0) { ($0 * 31 + Int($1)) % 100 }
        let start = now + Double(seed) / 100 * 0.9
        lanes[key] = State(
            start: start, activeUntil: start + LiveLanes.hold, oldWidth: width, newWidth: width, widthChanged: now)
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
        .sorted { ($0.key.country, $0.key.direction.rawValue) < ($1.key.country, $1.key.direction.rawValue) }
    }

    /// True when there is nothing left to animate.
    public func isIdle(now: Double) -> Bool { lanes.values.allSatisfy { $0.lands + LiveLanes.fade <= now } }
}
