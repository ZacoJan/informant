import Foundation

/// Country shapes and label positions from Resources/world.bin
/// (format: scripts/make-worldmap.py).
public struct WorldMap {
    public struct Country {
        public var code: String
        public var name: String
        public var labelLon: Double
        public var labelLat: Double
        /// Outlines as (longitude, latitude) pairs in degrees.
        public var rings: [[(Double, Double)]]
    }

    public enum LoadError: Error {
        case badMagic, truncated
    }

    public var countries: [Country]
    public var byCode: [String: Int]

    public init(data: Data) throws {
        var r = try MapReader(data, magic: "INFWMAP2")
        countries = []
        for _ in 0..<(try r.number(2)) {
            let code = try r.text(2)
            let lon = Double(try r.float()), lat = Double(try r.float())
            let name = try r.text(try r.number(1))
            var rings = [[(Double, Double)]]()
            for _ in 0..<(try r.number(2)) { rings.append(try r.points()) }
            countries.append(Country(code: code, name: name, labelLon: lon, labelLat: lat, rings: rings))
        }
        byCode = Dictionary(countries.enumerated().map { ($1.code, $0) }, uniquingKeysWith: { a, _ in a })
    }

    public func country(_ code: String) -> Country? {
        byCode[code].map { countries[$0] }
    }
}

/// Reads the map files. Every read is checked, so a damaged file throws.
struct MapReader {
    private let b: [UInt8]
    private var pos = 8

    init(_ data: Data, magic: String) throws {
        b = [UInt8](data)
        guard b.count >= 8 else { throw WorldMap.LoadError.truncated }
        guard b.starts(with: Array(magic.utf8)) else { throw WorldMap.LoadError.badMagic }
    }

    private mutating func take(_ n: Int) throws -> ArraySlice<UInt8> {
        guard n <= b.count - pos else { throw WorldMap.LoadError.truncated }
        defer { pos += n }
        return b[pos..<pos + n]
    }

    /// A little-endian number of up to four bytes.
    mutating func number(_ bytes: Int) throws -> Int { try take(bytes).reversed().reduce(0) { $0 << 8 | Int($1) } }
    mutating func float() throws -> Float { Float(bitPattern: UInt32(try number(4))) }
    mutating func text(_ bytes: Int) throws -> String { String(decoding: try take(bytes), as: UTF8.self) }
    /// 1/100 degrees in two bytes.
    mutating func degrees() throws -> Double { Double(Int16(bitPattern: UInt16(try number(2)))) / 100 }

    /// A line of (longitude, latitude) pairs, each stored as the step from the one before.
    mutating func points() throws -> [(Double, Double)] {
        var out = [(Double, Double)]()
        var lon = 0, lat = 0
        for _ in 0..<(try number(2)) {
            lon += try step()
            lat += try step()
            out.append((Double(lon) / 100, Double(lat) / 100))
        }
        return out
    }

    /// A varint: 0, -1, 1, -2, 2 and so on are 0, 1, 2, 3, 4.
    private mutating func step() throws -> Int {
        var v = 0
        for shift in stride(from: 0, to: 28, by: 7) {
            let byte = try number(1)
            v |= (byte & 127) << shift
            if byte < 128 { return v & 1 == 0 ? v / 2 : -(v / 2) - 1 }
        }
        throw WorldMap.LoadError.truncated
    }
}

/// Robinson projection scaled to fit [0,1] x [0,1], with x east and y south.
public enum Robinson {
    private static let xs: [Double] = [
        1.0000, 0.9986, 0.9954, 0.9900, 0.9822, 0.9730, 0.9600, 0.9427, 0.9216, 0.8962,
        0.8679, 0.8350, 0.7986, 0.7597, 0.7186, 0.6732, 0.6213, 0.5722, 0.5322,
    ]
    private static let ys: [Double] = [
        0.0000, 0.0620, 0.1240, 0.1860, 0.2480, 0.3100, 0.3720, 0.4340, 0.4958, 0.5571,
        0.6176, 0.6769, 0.7346, 0.7903, 0.8435, 0.8936, 0.9394, 0.9761, 1.0000,
    ]

    /// Width / height of the projected world.
    public static let aspect = (0.8487 * Double.pi) / 1.3523

    public static func project(lon rawLon: Double, lat rawLat: Double) -> (x: Double, y: Double) {
        // Bad input must not crash in Int(_:) below.
        let lat = rawLat.isFinite ? rawLat : 0
        let lon = rawLon.isFinite ? rawLon : 0
        let alat = min(abs(lat), 90)
        let idx = min(Int(alat / 5), 17)
        let t = (alat - Double(idx) * 5) / 5
        let X = xs[idx] + (xs[idx + 1] - xs[idx]) * t
        let Y = ys[idx] + (ys[idx + 1] - ys[idx]) * t
        let lonC = max(-180, min(180, lon))
        let x = X * lonC / 180  // -1...1
        let y = (lat < 0 ? -Y : Y)  // -1...1
        return ((x + 1) / 2, (1 - y) / 2)
    }
}
