import Foundation
import InformantCore

/// Finds the town of an address in Resources/places.bin.
public final class PlaceTable {
    private let table: IPTable

    public init(path: String) throws { table = try IPTable(MappedFile(path: path), recordSize: 10) }
    public init(data: Data) throws { table = try IPTable(MappedFile(copying: data), recordSize: 10) }

    /// Nil if only the country is known, or nothing at all.
    public func place(_ ip: IPAddress) -> MapPlace? {
        guard let n = table.find(ip) else { return nil }
        let at = table.record(n)
        func degrees(_ at: Int) -> Double? {
            table.number(at, 2).map { Double(Int16(bitPattern: UInt16($0))) / 100 }
        }
        guard let lat = degrees(at + 2), let lon = degrees(at + 4), abs(lat) <= 90, abs(lon) <= 180,
            let offset = table.number(at + 6, 4), let state = table.name(at: offset),
            let town = table.name(at: state.next)
        else { return nil }
        return MapPlace(
            country: table.country(n), state: AppInfo.cleanName(state.text, limit: 60),
            town: AppInfo.cleanName(town.text, limit: 60), lon: lon, lat: lat)
    }
}
