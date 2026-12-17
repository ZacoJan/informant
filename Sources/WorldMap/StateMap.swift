import Foundation

/// Borders and names of states and provinces from Resources/states.bin
/// (format: scripts/make-worldmap.py).
public struct StateMap {
    public struct Label: Equatable {
        public var country: String
        public var name: String
        public var lon: Double
        public var lat: Double
    }

    public private(set) var lines: [[(Double, Double)]] = []
    public private(set) var labels: [Label] = []

    public init(data: Data) throws {
        let b = [UInt8](data)
        var pos = 8
        func take(_ n: Int) throws -> Int {
            guard pos + n <= b.count else { throw WorldMap.LoadError.truncated }
            defer { pos += n }
            return (0..<n).reduce(0) { $0 | Int(b[pos + $1]) << (8 * $1) }
        }
        func degrees() throws -> Double { Double(Int16(bitPattern: UInt16(try take(2)))) / 100 }
        func text(_ n: Int) throws -> String {
            guard pos + n <= b.count else { throw WorldMap.LoadError.truncated }
            defer { pos += n }
            return String(decoding: b[pos..<pos + n], as: UTF8.self)
        }
        guard b.starts(with: Array("INFSTAT1".utf8)) else { throw WorldMap.LoadError.badMagic }
        let lineCount = try take(4), labelCount = try take(4)
        for _ in 0..<lineCount {
            var line = [(Double, Double)]()
            for _ in 0..<(try take(2)) { line.append((try degrees(), try degrees())) }
            lines.append(line)
        }
        for _ in 0..<labelCount {
            let country = try text(2)
            let lon = try degrees(), lat = try degrees()
            labels.append(Label(country: country, name: try text(try take(1)), lon: lon, lat: lat))
        }
    }
}
