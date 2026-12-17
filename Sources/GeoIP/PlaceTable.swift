import Foundation
import InformantCore

/// Finds the town of an address in Resources/places.bin (format and source:
/// scripts/make-places.py). The file stays on disk and only the parts that
/// are read use memory. Every offset is checked, so a damaged file gives nil.
public final class PlaceTable {
    private struct Family {
        var groups: Int
        var ranges: Int
        var index: Int
        var data: Int
        var end: Int
    }

    private static let group = 64
    private static let placeSize = 10

    /// Keeps `file` alive.
    private let owner: MappedFile
    private let file: UnsafeRawBufferPointer
    private let placeCount: Int
    private let names: Int
    private let namesEnd: Int
    private let v4: Family
    private let v6: Family

    public enum LoadError: Error { case badFile }

    public convenience init(path: String) throws {
        try self.init(MappedFile(path: path))
    }

    public convenience init(data: Data) throws { try self.init(MappedFile(copying: data)) }

    private init(_ mapped: MappedFile) throws {
        let d = mapped.bytes
        func number(_ at: Int) throws -> Int {
            guard let n = PlaceTable.int(d, at, 4) else { throw LoadError.badFile }
            return Int(n)
        }
        guard d.starts(with: Array("INFPLAC1".utf8)) else { throw LoadError.badFile }
        let places = try number(8)
        let counts = [try number(12), try number(16)]
        let names = 24 + places * PlaceTable.placeSize
        let namesEnd = names + (try number(20))
        var at = namesEnd
        var families = [Family]()
        for n in counts {
            let groups = (n + PlaceTable.group - 1) / PlaceTable.group
            let length = try number(at + groups * 12)
            let data = at + groups * 12 + 4
            guard data + length <= d.count else { throw LoadError.badFile }
            families.append(Family(groups: groups, ranges: n, index: at, data: data, end: data + length))
            at = data + length
        }
        owner = mapped
        file = d
        placeCount = places
        self.names = names
        self.namesEnd = namesEnd
        v4 = families[0]
        v6 = families[1]
    }

    private static func int(_ d: UnsafeRawBufferPointer, _ at: Int, _ bytes: Int) -> UInt64? {
        guard at >= 0, at + bytes <= d.count else { return nil }
        return (0..<bytes).reduce(0) { $0 | UInt64(d[at + $1]) << UInt64(8 * $1) }
    }

    /// Nil if only the country is known, or nothing at all.
    public func place(_ ip: IPAddress) -> MapPlace? {
        let a = ip.unmapped
        let isV4 = a.family == .v4
        let block = isV4 ? (a.value.lo & 0xffff_ffff) >> 8 : a.value.hi >> 24
        guard let n = number(of: block, in: isV4 ? v4 : v6) else { return nil }
        return place(number: n)
    }

    private func number(of block: UInt64, in f: Family) -> Int? {
        // The last group that starts at or before the block.
        var low = 0, high = f.groups
        while low < high {
            let mid = (low + high) / 2
            guard let start = PlaceTable.int(file, f.index + mid * 12, 8) else { return nil }
            if start <= block { low = mid + 1 } else { high = mid }
        }
        let g = low - 1
        guard g >= 0, var start = PlaceTable.int(file, f.index + g * 12, 8),
            let offset = PlaceTable.int(file, f.index + g * 12 + 8, 4)
        else { return nil }
        var at = f.data + Int(offset)
        func varint() -> UInt64? {
            var v: UInt64 = 0
            for shift in stride(from: UInt64(0), to: 63, by: 7) {
                guard at < f.end else { return nil }
                let b = file[at]
                at += 1
                v |= UInt64(b & 127) << shift
                if b < 128 { return v }
            }
            return nil
        }
        var found: UInt64 = 0
        for _ in 0..<min(PlaceTable.group, f.ranges - g * PlaceTable.group) {
            guard let step = varint(), let place = varint() else { return nil }
            start &+= step
            if start > block { break }
            found = place
        }
        return found == 0 || found > UInt64(placeCount) ? nil : Int(found) - 1
    }

    private func place(number: Int) -> MapPlace? {
        let at = 24 + number * PlaceTable.placeSize
        func degrees(_ at: Int) -> Double? {
            PlaceTable.int(file, at, 2).map { Double(Int16(bitPattern: UInt16($0))) / 100 }
        }
        guard let lat = degrees(at + 2), let lon = degrees(at + 4), abs(lat) <= 90, abs(lon) <= 180,
            let offset = PlaceTable.int(file, at + 6, 4)
        else { return nil }
        var p = names + Int(offset)
        func text() -> String? {
            guard p < namesEnd else { return nil }
            let end = p + 1 + Int(file[p])
            guard end <= namesEnd else { return nil }
            defer { p = end }
            return AppInfo.cleanName(String(decoding: file[(p + 1)..<end], as: UTF8.self), limit: 60)
        }
        guard let state = text(), let town = text() else { return nil }
        return MapPlace(
            country: String(decoding: file[at..<at + 2], as: UTF8.self), state: state, town: town, lon: lon, lat: lat)
    }
}
