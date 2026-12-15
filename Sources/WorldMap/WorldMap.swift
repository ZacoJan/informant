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
        let b = [UInt8](data)
        var pos = 0

        func need(_ n: Int) throws {
            guard n >= 0, pos + n <= b.count else { throw LoadError.truncated }
        }
        func u8() throws -> Int { try need(1); defer { pos += 1 }; return Int(b[pos]) }
        func u16() throws -> Int { try need(2); defer { pos += 2 }; return Int(b[pos]) | Int(b[pos + 1]) << 8 }
        func i16() throws -> Int16 { Int16(bitPattern: UInt16(try u16())) }
        func f32() throws -> Float {
            try need(4)
            defer { pos += 4 }
            let raw = UInt32(b[pos]) | UInt32(b[pos + 1]) << 8 | UInt32(b[pos + 2]) << 16 | UInt32(b[pos + 3]) << 24
            return Float(bitPattern: raw)
        }

        try need(8)
        guard Array(b[0..<8]) == Array("INFWMAP1".utf8) else { throw LoadError.badMagic }
        pos = 8
        let count = try u16()
        var countries = [Country]()
        countries.reserveCapacity(count)
        for _ in 0..<count {
            try need(2)
            let code = String(decoding: b[pos..<pos + 2], as: UTF8.self)
            pos += 2
            let lon = Double(try f32()), lat = Double(try f32())
            let nameLen = try u8()
            try need(nameLen)
            let name = String(decoding: b[pos..<pos + nameLen], as: UTF8.self)
            pos += nameLen
            var rings = [[(Double, Double)]]()
            for _ in 0..<(try u16()) {
                let n = try u16()
                try need(n * 4)
                var ring = [(Double, Double)]()
                ring.reserveCapacity(n)
                for _ in 0..<n {
                    let x = Double(try i16()) / 100, y = Double(try i16()) / 100
                    ring.append((x, y))
                }
                rings.append(ring)
            }
            countries.append(Country(code: code, name: name, labelLon: lon, labelLat: lat, rings: rings))
        }
        self.countries = countries
        byCode = Dictionary(countries.enumerated().map { ($1.code, $0) }, uniquingKeysWith: { a, _ in a })
    }

    public func country(_ code: String) -> Country? {
        byCode[code].map { countries[$0] }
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
