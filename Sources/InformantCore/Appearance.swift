import Foundation

public enum AppTheme: String, Codable, CaseIterable, Sendable {
    case system, light, dark
}

/// An sRGB colour, saved as "#rrggbb".
public struct HexColor: Hashable, Codable, Sendable {
    public var red: Double
    public var green: Double
    public var blue: Double

    public init(red: Double, green: Double, blue: Double) {
        func clean(_ v: Double) -> Double { v.isFinite ? min(1, max(0, v)) : 0 }
        self.red = clean(red)
        self.green = clean(green)
        self.blue = clean(blue)
    }

    public init?(hex: String) {
        let digits = hex.hasPrefix("#") ? hex.dropFirst() : Substring(hex)
        guard digits.utf8.count == 6, digits.allSatisfy(\.isHexDigit), let n = Int(digits, radix: 16) else {
            return nil
        }
        self.init(red: Double(n >> 16) / 255, green: Double(n >> 8 & 255) / 255, blue: Double(n & 255) / 255)
    }

    public var hex: String {
        let n = [red, green, blue].reduce(0) { $0 << 8 | Int(($1 * 255).rounded()) }
        let s = String(n, radix: 16)
        return "#" + String(repeating: "0", count: 6 - s.count) + s
    }

    /// Mixed with white.
    public func lighter(_ amount: Double) -> HexColor {
        HexColor(red: red + (1 - red) * amount, green: green + (1 - green) * amount, blue: blue + (1 - blue) * amount)
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        guard let v = HexColor(hex: try c.decode(String.self)) else {
            throw DecodingError.dataCorruptedError(in: c, debugDescription: "not a colour")
        }
        self = v
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(hex)
    }
}

/// The colours of traffic on the map.
public struct MapColors: Hashable, Codable, Sendable {
    /// Older versions had to be switched to country colours. Read only to move their settings over.
    private enum Mode: String, Codable {
        case decision = "direction"
        case country
    }

    public struct CountryColors: Hashable, Codable, Sendable {
        /// Traffic going to the country.
        public var to: HexColor
        /// Traffic coming from it. Nil means a lighter `to`.
        public var from: HexColor?

        public init(to: HexColor, from: HexColor? = nil) {
            self.to = to
            self.from = from
        }

        public var source: HexColor { from ?? to.lighter(0.4) }
    }

    /// What the user decided. The same for dots, arrows and lists.
    public static let approved = HexColor(hex: "#1f9d55")!
    public static let unasked = HexColor(hex: "#8b95a1")!
    public static let blocked = HexColor(hex: "#d9363e")!
    /// A country's colour until the user picks one.
    public static let newCountry = HexColor(hex: "#2f7de1")!

    public static func color(_ d: Decision) -> HexColor {
        switch d {
        case .approved: return approved
        case .unasked: return unasked
        case .blocked: return blocked
        }
    }

    public var approvedStyle = DecisionStyle(MapColors.approved)
    public var blockedStyle = DecisionStyle(MapColors.blocked)
    public var unaskedStyle = DecisionStyle(MapColors.unasked)
    /// This Mac. Without a colour of its own it has the colour of text.
    public var you = MarkerStyle(shape: .triangle, border: .medium)
    /// Countries that are not blocked. Nil: a grey that suits a light or dark window.
    public var land: HexColor?
    /// Every country in promiscuous mode. Nil: the green of approved connections.
    public var allowedLand: HexColor?
    /// Blocked countries, and every country in paranoid mode. Nil: the red of blocked connections.
    public var blockedLand: HexColor?
    /// Nil: a colour that suits a light or dark window.
    public var sea: HexColor?
    public var traffic = TrafficStyle()
    /// Countries whose arrows have colours of their own.
    public var countries: [String: CountryColors] = [:]

    public init() {}

    private enum CodingKeys: String, CodingKey {
        case approvedStyle, blockedStyle, unaskedStyle, you, land, allowedLand, blockedLand, sea, traffic, countries
    }

    private enum OldKeys: String, CodingKey {
        case mode
    }

    /// What is missing, as in settings of older versions, keeps its default.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let d = MapColors()
        approvedStyle = try c.decodeIfPresent(DecisionStyle.self, forKey: .approvedStyle) ?? d.approvedStyle
        blockedStyle = try c.decodeIfPresent(DecisionStyle.self, forKey: .blockedStyle) ?? d.blockedStyle
        unaskedStyle = try c.decodeIfPresent(DecisionStyle.self, forKey: .unaskedStyle) ?? d.unaskedStyle
        you = try c.decodeIfPresent(MarkerStyle.self, forKey: .you) ?? d.you
        land = try c.decodeIfPresent(HexColor.self, forKey: .land)
        allowedLand = try c.decodeIfPresent(HexColor.self, forKey: .allowedLand)
        blockedLand = try c.decodeIfPresent(HexColor.self, forKey: .blockedLand)
        sea = try c.decodeIfPresent(HexColor.self, forKey: .sea)
        traffic = try c.decodeIfPresent(TrafficStyle.self, forKey: .traffic) ?? d.traffic
        countries = try c.decodeIfPresent([String: CountryColors].self, forKey: .countries) ?? d.countries
        // Older versions came with three countries, used only once switched to country colours.
        let old = try decoder.container(keyedBy: OldKeys.self)
        if let mode = try old.decodeIfPresent(Mode.self, forKey: .mode), mode != .country { countries = [:] }
    }

    public subscript(_ d: Decision) -> DecisionStyle {
        get {
            switch d {
            case .approved: return approvedStyle
            case .blocked: return blockedStyle
            case .unasked: return unaskedStyle
            }
        }
        set {
            switch d {
            case .approved: approvedStyle = newValue
            case .blocked: blockedStyle = newValue
            case .unasked: unaskedStyle = newValue
            }
        }
    }

    /// The colour of a decision's dots, and of connections in lists.
    public func color(_ d: Decision) -> HexColor { self[d].marker.color ?? MapColors.color(d) }

    /// The colour of an arrow. Countries without colours of their own use the decision's.
    /// Blocked arrows always have the colour chosen for them.
    public func color(_ decision: Decision, _ direction: TrafficDirection, country: String) -> HexColor {
        if decision != .blocked, let c = countries[country] {
            return direction == .inbound ? c.source : c.to
        }
        let s = self[decision]
        return direction == .inbound && decision != .blocked ? s.inbound : s.outbound
    }

    /// The colour of a connection's arrow. Nil if it was allowed and its country is unknown.
    public func arrow(of e: FlowEvent) -> HexColor? {
        guard e.verdict.allowed else { return blockedStyle.outbound }
        return e.country.map { color(e.verdict.decision, e.mainDirection, country: $0) }
    }

    /// Sets one colour of a country.
    public mutating func set(_ color: HexColor, _ direction: TrafficDirection, country: String) {
        var c = countries[country] ?? CountryColors(to: MapColors.newCountry)
        if direction == .inbound { c.from = color } else { c.to = color }
        countries[country] = c
    }
}

/// Finds where this Mac is from its time zone, using the table that comes
/// with macOS, so nothing has to be looked up online.
public enum TimeZonePlace {
    public static let table = "/usr/share/zoneinfo/zone.tab"

    public static func coordinate(zone: String, table: String) -> (lon: Double, lat: Double)? {
        for line in table.split(separator: "\n") where !line.hasPrefix("#") {
            let f = line.split(separator: "\t")
            if f.count >= 3, f[2] == zone { return parse(String(f[1])) }
        }
        return nil
    }

    /// Reads ±DDMM±DDDMM or ±DDMMSS±DDDMMSS.
    static func parse(_ s: String) -> (lon: Double, lat: Double)? {
        guard let split = s.dropFirst().firstIndex(where: { $0 == "+" || $0 == "-" }) else { return nil }
        func degrees(_ part: Substring, digits: Int, limit: Double) -> Double? {
            let n = part.dropFirst()
            guard let sign = part.first, sign == "+" || sign == "-", n.allSatisfy({ ("0"..."9").contains($0) }),
                n.count == digits + 2 || n.count == digits + 4, let d = Double(n.prefix(digits)),
                let m = Double(n.dropFirst(digits).prefix(2))
            else { return nil }
            let v = d + m / 60 + (Double(n.dropFirst(digits + 2)) ?? 0) / 3600
            return v <= limit ? (sign == "-" ? -v : v) : nil
        }
        guard let lat = degrees(s[..<split], digits: 2, limit: 90),
            let lon = degrees(s[split...], digits: 3, limit: 180)
        else { return nil }
        return (lon, lat)
    }
}

/// How a marker on the map looks: a decision's dots, or this Mac.
/// Live traffic: the line to a place, and the marker that travels along it.
public struct TrafficStyle: Hashable, Codable, Sendable {
    public enum Shape: String, Codable, CaseIterable, Sendable {
        case circle, arrow, triangle, square, star

        /// The same outline as a map marker, apart from the arrow.
        public var marker: MarkerStyle.Shape? {
            switch self {
            case .circle: return .circle
            case .arrow: return nil
            case .triangle: return .triangle
            case .square: return .square
            case .star: return .star
            }
        }
    }

    public enum Trail: String, Codable, CaseIterable, Sendable {
        case thin, medium, thick, extraThick

        public var scale: Double {
            switch self {
            case .thin: return 0.6
            case .medium: return 1
            case .thick: return 1.6
            case .extraThick: return 2.4
            }
        }
    }

    /// The choices of how long a line stays after its traffic stops, in seconds. The
    /// shortest is longer than the time between two updates, so steady traffic has no gaps.
    public static let stays: [Double] = [3, 10, 30, 60]

    /// How much bigger than a small one each size is. Much bigger than the dots, to be seen moving.
    public static func scale(_ size: MarkerStyle.Size) -> Double {
        switch size {
        case .small: return 1.5
        case .medium: return 2.5
        case .large: return 3.75
        case .extraLarge: return 5.25
        }
    }

    public var shape = Shape.circle
    public var size = MarkerStyle.Size.medium
    public var border = MarkerStyle.Border.small
    /// Nil: white.
    public var borderColor: HexColor?
    public var trail = Trail.medium
    public var stay = 3.0

    public init() {}

    private enum CodingKeys: String, CodingKey { case shape, size, border, borderColor, trail, stay }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        shape = try c.decodeIfPresent(Shape.self, forKey: .shape) ?? .circle
        size = try c.decodeIfPresent(MarkerStyle.Size.self, forKey: .size) ?? .medium
        border = try c.decodeIfPresent(MarkerStyle.Border.self, forKey: .border) ?? .small
        borderColor = try c.decodeIfPresent(HexColor.self, forKey: .borderColor)
        trail = try c.decodeIfPresent(Trail.self, forKey: .trail) ?? .medium
        // Backups can be edited by hand.
        stay = min(
            TrafficStyle.stays.last!, max(TrafficStyle.stays[0], try c.decodeIfPresent(Double.self, forKey: .stay) ?? 3)
        )
    }
}

public struct MarkerStyle: Hashable, Codable, Sendable {
    public enum Shape: String, Codable, CaseIterable, Sendable {
        case circle, triangle, square, star

        /// Earlier builds had an oval, which is a circle now.
        public init(from decoder: Decoder) throws {
            let raw = try decoder.singleValueContainer().decode(String.self)
            guard let s = Shape(rawValue: raw == "oval" ? "circle" : raw) else {
                throw DecodingError.dataCorrupted(
                    .init(codingPath: decoder.codingPath, debugDescription: "no such shape"))
            }
            self = s
        }
    }

    public enum Size: String, Codable, CaseIterable, Sendable {
        case small, medium, large, extraLarge

        public var scale: Double {
            switch self {
            case .small: return 0.75
            case .medium: return 1
            case .large: return 1.35
            case .extraLarge: return 1.75
            }
        }
    }

    public enum Border: String, Codable, CaseIterable, Sendable {
        case none, small, medium, large, extraLarge

        /// In points.
        public var width: Double {
            switch self {
            case .none: return 0
            case .small: return 1
            case .medium: return 2
            case .large: return 3
            case .extraLarge: return 4.5
            }
        }
    }

    public var shape: Shape
    public var size: Size
    public var border: Border
    /// Nil: the colour of the sea, so the marker stands apart from the map.
    public var borderColor: HexColor?
    /// Nil: the default colour.
    public var color: HexColor?

    public init(
        shape: Shape = .circle, size: Size = .medium, border: Border = .small, borderColor: HexColor? = nil,
        color: HexColor? = nil
    ) {
        self.shape = shape
        self.size = size
        self.border = border
        self.borderColor = borderColor
        self.color = color
    }

    /// The outline around (0, 0) for a marker of about `radius`, with y pointing down. Nil for a
    /// circle.
    public func corners(radius r: Double) -> [(x: Double, y: Double)]? {
        switch shape {
        case .circle: return nil
        case .triangle: return [(0, -1.2 * r), (1.1 * r, 0.75 * r), (-1.1 * r, 0.75 * r)]
        case .square:
            return [(-0.88 * r, -0.88 * r), (0.88 * r, -0.88 * r), (0.88 * r, 0.88 * r), (-0.88 * r, 0.88 * r)]
        case .star:
            return (0..<10).map { i in
                let a = Double(i) * .pi / 5 - .pi / 2, d = i % 2 == 0 ? 1.25 * r : 0.52 * r
                return (d * cos(a), d * sin(a))
            }
        }
    }
}

/// A decision's look: its dots, and its arrows each way.
public struct DecisionStyle: Hashable, Codable, Sendable {
    public var marker: MarkerStyle
    /// Data coming to this Mac.
    public var inbound: HexColor
    /// Data leaving it. The only one for blocked connections, which never get to send.
    public var outbound: HexColor

    public init(_ color: HexColor) {
        marker = MarkerStyle(color: color)
        inbound = color
        outbound = color
    }
}
