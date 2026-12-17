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
        var r = try MapReader(data, magic: "INFSTAT2")
        let lineCount = try r.number(4), labelCount = try r.number(4)
        for _ in 0..<lineCount { lines.append(try r.points()) }
        for _ in 0..<labelCount {
            let country = try r.text(2)
            let lon = try r.degrees(), lat = try r.degrees()
            labels.append(Label(country: country, name: try r.text(try r.number(1)), lon: lon, lat: lat))
        }
    }
}
