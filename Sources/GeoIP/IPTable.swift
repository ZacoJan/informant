import Foundation
import InformantCore

/// Reads the address tables in Resources (format and source:
/// scripts/make-ip-tables.py). The file stays on disk and only the parts that
/// are read use memory. Every offset is checked, so a damaged file gives nil.
final class IPTable {
    enum LoadError: Error { case badFile }

    private struct Family {
        var leftOut = 0
        var keySize = 0
        var ranges = 0
        /// The most common steps from one range to the next.
        var steps: [U128] = []
        var index = 0
        var data = 0
        var end = 0

        var groups: Int { (ranges + IPTable.group - 1) / IPTable.group }
    }

    private static let group = 128
    private static let common = 15

    /// Keeps `file` alive.
    private let owner: MappedFile
    private let file: UnsafeRawBufferPointer
    let recordCount: Int
    private let recordSize: Int
    private let names: Int
    private let namesEnd: Int
    private var v4 = Family()
    private var v6 = Family()

    init(_ mapped: MappedFile, recordSize: Int) throws {
        owner = mapped
        file = mapped.bytes
        guard file.starts(with: Array("INFIPTB1".utf8)), let count = IPTable.int(file, 8, 4),
            let size = IPTable.int(file, 12, 4), size == recordSize, let nameBytes = IPTable.int(file, 16, 4)
        else { throw LoadError.badFile }
        recordCount = Int(count)
        self.recordSize = recordSize
        names = 20 + recordCount * recordSize
        namesEnd = names + Int(nameBytes)
        v4 = try family(at: namesEnd, width: 32)
        v6 = try family(at: v4.end, width: 128)
    }

    private func family(at start: Int, width: Int) throws -> Family {
        var f = Family()
        guard let leftOut = number(start, 1), let keySize = number(start + 1, 1), let ranges = number(start + 2, 4),
            let length = number(start + 6, 4), leftOut < width, [4, 8, 16].contains(keySize)
        else { throw LoadError.badFile }
        f.leftOut = leftOut
        f.keySize = keySize
        f.ranges = ranges
        for i in 0..<IPTable.common {
            guard let step = key(start + 10 + i * keySize, keySize) else { throw LoadError.badFile }
            f.steps.append(step)
        }
        f.index = start + 10 + IPTable.common * keySize
        f.data = f.index + f.groups * (keySize + 4)
        f.end = f.data + length
        guard f.end <= file.count else { throw LoadError.badFile }
        return f
    }

    private static func int(_ d: UnsafeRawBufferPointer, _ at: Int, _ bytes: Int) -> UInt64? {
        guard at >= 0, at + bytes <= d.count else { return nil }
        var n: UInt64 = 0
        for i in 0..<bytes { n |= UInt64(d[at + i]) << UInt64(8 * i) }
        return n
    }

    /// Up to four bytes, so that sums of these cannot overflow.
    func number(_ at: Int, _ bytes: Int) -> Int? { IPTable.int(file, at, bytes).map { Int($0) } }

    private func key(_ at: Int, _ bytes: Int) -> U128? {
        guard let lo = IPTable.int(file, at, min(bytes, 8)) else { return nil }
        guard bytes > 8 else { return U128(lo: lo) }
        return IPTable.int(file, at + 8, 8).map { U128(hi: $0, lo: lo) }
    }

    // MARK: Records

    /// Where a record starts.
    func record(_ n: Int) -> Int { 20 + n * recordSize }

    func country(_ n: Int) -> String {
        String(decoding: [UInt8](file[record(n)..<record(n) + 2]), as: UTF8.self)
    }

    /// The text at `p` in the names, and where the next one starts.
    func name(at p: Int) -> (text: String, next: Int)? {
        let at = names + p
        guard at < namesEnd, at + 1 + Int(file[at]) <= namesEnd else { return nil }
        let end = at + 1 + Int(file[at])
        return (String(decoding: file[(at + 1)..<end], as: UTF8.self), end - names)
    }

    // MARK: Ranges

    /// The record of the range an address is in, or nil if it has none.
    func find(_ ip: IPAddress) -> Int? {
        let a = ip.unmapped
        let f = a.family == .v4 ? v4 : v6
        let block = a.value >> f.leftOut
        // The last group that starts at or before the block.
        var low = 0, high = f.groups
        while low < high {
            let mid = (low + high) / 2
            guard let start = key(f.index + mid * (f.keySize + 4), f.keySize) else { return nil }
            if start <= block { low = mid + 1 } else { high = mid }
        }
        var found = 0
        guard low > 0,
            read(
                group: low - 1, of: f,
                { start, value in
                    guard start <= block else { return false }
                    found = value
                    return true
                })
        else { return nil }
        return found > 0 && found <= recordCount ? found - 1 : nil
    }

    /// Calls `body` with each range and its record, in order.
    func forEachRange(
        _ family: IPAddress.Family, _ body: (_ first: IPAddress, _ last: IPAddress, _ record: Int) -> Void
    ) {
        let f = family == .v4 ? v4 : v6
        let top = U128.lowMask(family.bitWidth)
        var open: (start: U128, value: Int)?
        func close(before next: U128?) {
            guard let o = open, o.value > 0, o.value <= recordCount else { return }
            let last = next.map { ($0 << f.leftOut) &- .one } ?? top
            let first = o.start << f.leftOut
            guard first <= last, last <= top else { return }
            body(IPAddress(family, first), IPAddress(family, last), o.value - 1)
        }
        for g in 0..<f.groups {
            let ok = read(group: g, of: f) { start, value in
                close(before: start)
                open = (start, value)
                return true
            }
            // Damaged: leave out the range whose end is unknown.
            if !ok { return }
        }
        close(before: nil)
    }

    /// Reads the ranges of one group until `body` returns false. Returns false
    /// if the data is damaged.
    private func read(group g: Int, of f: Family, _ body: (_ start: U128, _ value: Int) -> Bool) -> Bool {
        let entry = f.index + g * (f.keySize + 4)
        guard var start = key(entry, f.keySize), let offset = number(entry + f.keySize, 4) else { return false }
        var at = f.data + offset
        func byte() -> UInt8? {
            guard at < f.end else { return nil }
            defer { at += 1 }
            return file[at]
        }
        func varint() -> U128? {
            var v = U128.zero
            var shift = 0
            while shift < 128, let b = byte() {
                // Most fit in 64 bits, where the sum is quicker.
                if shift < 56 {
                    v.lo |= UInt64(b & 127) << UInt64(shift)
                } else {
                    v = v | U128(lo: UInt64(b & 127)) << shift
                }
                if b < 128 { return v }
                shift += 7
            }
            return nil
        }
        // The values used last, latest first. The extra place is for a new one.
        var recent = [Int](repeating: 0, count: IPTable.common + 1)
        for i in 0..<min(IPTable.group, f.ranges - g * IPTable.group) {
            guard let b = byte() else { return false }
            let slot = Int(b >> 4), step = Int(b & 15)
            var value = recent[slot]
            if slot == IPTable.common {
                guard let v = varint(), v.hi == 0, v.lo <= UInt64(UInt32.max) else { return false }
                value = Int(v.lo)
            }
            for i in stride(from: slot, to: 0, by: -1) { recent[i] = recent[i - 1] }
            recent[0] = value
            if step < IPTable.common {
                if i > 0 { start = start &+ f.steps[step] }
            } else {
                guard let shift = byte(), let n = varint() else { return false }
                start = start &+ n << Int(shift)
            }
            if !body(start, value) { return true }
        }
        return true
    }
}

/// Finds the country of an address in Resources/countries.bin.
public final class CountryTable {
    private let table: IPTable

    public init(path: String) throws { table = try IPTable(MappedFile(path: path), recordSize: 2) }
    public init(data: Data) throws { table = try IPTable(MappedFile(copying: data), recordSize: 2) }

    public func countryCode(_ ip: IPAddress) -> String? {
        table.find(CountryTable.tunnel(ip) ?? ip).map(table.country)
    }

    /// The IPv4 address inside a 6to4 (2002::/16), Teredo (2001::/32, its server) or ::a.b.c.d address.
    private static func tunnel(_ ip: IPAddress) -> IPAddress? {
        guard ip.family == .v6 else { return nil }
        let a = ip.value
        if a.hi >> 48 == 0x2002 { return IPAddress(v4: UInt32(truncatingIfNeeded: a.hi >> 16)) }
        if a.hi >> 32 == 0x2001_0000 { return IPAddress(v4: UInt32(truncatingIfNeeded: a.hi)) }
        if a.hi == 0, a.lo >> 32 == 0 { return IPAddress(v4: UInt32(truncatingIfNeeded: a.lo)) }
        return nil
    }

    /// All addresses of each of these countries.
    public func addresses(of codes: Set<String>) -> [String: CIDRSet] {
        let wanted = Dictionary(
            uniqueKeysWithValues: (0..<table.recordCount).map { ($0, table.country($0)) }.filter {
                codes.contains($0.1)
            })
        guard !wanted.isEmpty else { return [:] }
        var out = [String: [CIDR]]()
        for family in [IPAddress.Family.v4, .v6] {
            table.forEachRange(family) { first, last, record in
                guard let code = wanted[record] else { return }
                out[code, default: []] += CIDR.covering(first, last)
            }
        }
        return out.mapValues { CIDRSet($0) }
    }
}

extension IPAddress {
    fileprivate init(_ family: Family, _ value: U128) {
        self = family == .v4 ? IPAddress(v4: UInt32(truncatingIfNeeded: value.lo)) : IPAddress(v6: value)
    }
}
