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
    public enum Mode: String, Codable, CaseIterable, Sendable {
        case direction, country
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

    public static let defaultInbound = HexColor(hex: "#8e44c9")!
    public static let defaultOutbound = HexColor(hex: "#2f7de1")!

    /// Red and green say only whether a connection was blocked or approved.
    public static let approved = HexColor(hex: "#1f9d55")!
    public static let unasked = HexColor(hex: "#2f7de1")!
    public static let blocked = HexColor(hex: "#d9363e")!

    public static func color(_ d: Decision) -> HexColor {
        switch d {
        case .approved: return approved
        case .unasked: return unasked
        case .blocked: return blocked
        }
    }

    public var mode = Mode.direction
    public var inbound = MapColors.defaultInbound
    public var outbound = MapColors.defaultOutbound
    public var countries: [String: CountryColors] = [
        "GB": CountryColors(to: HexColor(hex: "#257de0")!),
        "US": CountryColors(to: HexColor(hex: "#dc3a34")!),
        "CN": CountryColors(to: HexColor(hex: "#ee8412")!),
    ]

    public init() {}

    /// Countries without colours of their own use the direction's.
    public func color(_ direction: TrafficDirection, country: String) -> HexColor {
        if mode == .country, let c = countries[country] { return direction == .inbound ? c.source : c.to }
        return direction == .inbound ? inbound : outbound
    }

    /// The colour of a connection's arrow. Nil if it was allowed and its country is unknown.
    public func arrow(of e: FlowEvent) -> HexColor? {
        guard e.verdict.allowed else { return MapColors.blocked }
        return e.country.map { color(e.mainDirection, country: $0) }
    }

    /// Replaces the direction colours of earlier versions (green and red),
    /// unless the user picked others.
    public mutating func updateOldDefaults() {
        guard inbound.hex == "#1f9d4d", outbound.hex == "#dc3a34" else { return }
        inbound = MapColors.defaultInbound
        outbound = MapColors.defaultOutbound
    }

    /// Sets one colour of a country and starts using country colours.
    public mutating func set(_ color: HexColor, _ direction: TrafficDirection, country: String) {
        var c = countries[country] ?? CountryColors(to: outbound)
        if direction == .inbound { c.from = color } else { c.to = color }
        countries[country] = c
        mode = .country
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
