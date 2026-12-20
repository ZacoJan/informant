import Foundation

/// A point on the map: the town a server is in, or only its country.
public struct MapPlace: Hashable, Sendable {
    public var country: String
    /// Empty if unknown.
    public var state: String
    public var town: String
    public var lon: Double
    public var lat: Double

    public init(country: String, state: String = "", town: String = "", lon: Double, lat: Double) {
        self.country = country
        self.state = state
        self.town = town
        self.lon = lon
        self.lat = lat
    }

    /// "Ashburn, Virginia", or nil if only the country is known.
    public var local: String? {
        let parts = [town, state == town ? "" : state].filter { !$0.isEmpty }
        return parts.isEmpty ? nil : parts.joined(separator: ", ")
    }
}

/// Who decided about a connection, which sets its colour.
public enum Decision: Hashable, CaseIterable, Sendable {
    /// Let through because of something the user chose: a rule, a list or an answer.
    case approved
    /// Let through without a choice: fail-open, monitoring only, promiscuous mode, or
    /// something always allowed, such as the DNS servers.
    case unasked
    case blocked
}

extension VerdictReason {
    /// The user's own choice, rather than a default.
    var isChoice: Bool {
        switch self {
        case .allowRule, .appRule, .temporaryAllow, .allowList, .vpnPreset, .vpnInterface: return true
        default: return false
        }
    }

    /// Labels of the choices, as stored in the history.
    static let choiceLabels: Set<String> = {
        let choices: [VerdictReason] = [
            .allowRule(UUID()), .appRule(UUID()), .temporaryAllow, .allowList(""), .vpnPreset, .vpnInterface,
        ]
        return Set(choices.map { $0.label })
    }()
}

extension Verdict {
    public var decision: Decision { allowed ? (reason.isChoice ? .approved : .unasked) : .blocked }
}

extension Decision {
    /// From a row of the history.
    public init(allowed: Bool, label: String) {
        self = allowed ? (VerdictReason.choiceLabels.contains(label) ? .approved : .unasked) : .blocked
    }
}

/// Connections counted by decision.
public struct DecisionCounts: Hashable, Sendable {
    public var approved: Int
    public var unasked: Int
    public var blocked: Int

    public init(approved: Int = 0, unasked: Int = 0, blocked: Int = 0) {
        self.approved = approved
        self.unasked = unasked
        self.blocked = blocked
    }

    public var total: Int { approved + unasked + blocked }

    public subscript(d: Decision) -> Int {
        get {
            switch d {
            case .approved: return approved
            case .unasked: return unasked
            case .blocked: return blocked
            }
        }
        set {
            switch d {
            case .approved: approved = newValue
            case .unasked: unasked = newValue
            case .blocked: blocked = newValue
            }
        }
    }

    public static func += (a: inout DecisionCounts, b: DecisionCounts) {
        a.approved += b.approved
        a.unasked += b.unasked
        a.blocked += b.blocked
    }

    /// "3 connections: 2 approved, 1 blocked"
    public var summary: String {
        let parts = [(approved, "approved"), (unasked, "no decision"), (blocked, "blocked")]
            .filter { $0.0 > 0 }
        let head = total == 1 ? "1 connection" : "\(total) connections"
        return head + ": " + parts.map { "\($0.0) \($0.1)" }.joined(separator: ", ")
    }
}

/// One dot on the map. Places too close together to tell apart share one,
/// and separate again as the map is zoomed in.
public struct MapDot: Equatable, Sendable {
    public var x: Double
    public var y: Double
    public var radius: Double
    /// Busiest first. The dot sits on the first one.
    public var places: [MapPlace]
    public var counts: DecisionCounts

    /// `point` gives a place's position on screen. `scale` shrinks the dots on a small map.
    public static func make(
        _ counts: [MapPlace: DecisionCounts], scale: Double, point: (MapPlace) -> (x: Double, y: Double)
    ) -> [MapDot] {
        let gap = 11 * scale
        var dots = [MapDot]()
        // Dots by grid square, so only neighbours are compared.
        var grid = [SIMD2<Int>: [Int]]()
        let order = counts.sorted {
            $0.value.total != $1.value.total
                ? $0.value.total > $1.value.total
                : ($0.key.country, $0.key.lon, $0.key.lat) < ($1.key.country, $1.key.lon, $1.key.lat)
        }
        for (place, n) in order {
            let p = point(place)
            guard p.x.isFinite, p.y.isFinite, abs(p.x) < 1e9, abs(p.y) < 1e9 else { continue }
            let cell = SIMD2(Int((p.x / gap).rounded(.down)), Int((p.y / gap).rounded(.down)))
            var near: Int?
            var best = gap * gap
            for dx in -1...1 {
                for dy in -1...1 {
                    for i in grid[SIMD2(cell.x + dx, cell.y + dy)] ?? [] {
                        let d = (dots[i].x - p.x) * (dots[i].x - p.x) + (dots[i].y - p.y) * (dots[i].y - p.y)
                        // Countries stay apart, so that a click never means two of them.
                        if d < best, dots[i].places[0].country == place.country {
                            best = d
                            near = i
                        }
                    }
                }
            }
            if let i = near {
                dots[i].places.append(place)
                dots[i].counts += n
            } else {
                grid[cell, default: []].append(dots.count)
                dots.append(MapDot(x: p.x, y: p.y, radius: 0, places: [place], counts: n))
            }
        }
        let most = Double(max(1, dots.map(\.counts.total).max() ?? 1))
        for i in dots.indices {
            dots[i].radius = (3.5 + 8.5 * (Double(dots[i].counts.total) / most).squareRoot()) * scale
        }
        // The biggest are drawn first, so that small ones stay visible on top.
        return dots.sorted { $0.radius > $1.radius }
    }

    /// The dot under a point. Small dots get a little more room.
    public static func hit(_ dots: [MapDot], x: Double, y: Double) -> MapDot? {
        dots.last { d in
            let r = max(d.radius, 5) + 2
            return (d.x - x) * (d.x - x) + (d.y - y) * (d.y - y) <= r * r
        }
    }
}
