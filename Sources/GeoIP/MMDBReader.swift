import Foundation
import InformantCore

/// Reads MaxMind DB files (the format DB-IP Lite uses). Every offset is
/// bounds checked, so a malformed file throws or returns nil.
public final class MMDBReader {
    public enum MMDBError: Error, Equatable {
        case noMetadata
        case badMetadata(String)
        case corrupt(String)
    }

    public indirect enum Value: Equatable {
        case string(String)
        case double(Double)
        case bytes([UInt8])
        case uint(UInt64)
        case int(Int32)
        case map([String: Value])
        case array([Value])
        case bool(Bool)
        case float(Float)

        public subscript(key: String) -> Value? {
            if case .map(let m) = self { return m[key] }
            return nil
        }

        public var stringValue: String? {
            if case .string(let s) = self { return s }
            return nil
        }

        public var doubleValue: Double? {
            switch self {
            case .double(let d): return d
            case .float(let f): return Double(f)
            default: return nil
            }
        }
    }

    private let buf: [UInt8]
    public let nodeCount: Int
    public let recordSize: Int
    public let ipVersion: Int
    public let databaseType: String
    private let treeSize: Int
    private let dataStart: Int
    private var ipv4Start = 0
    private var countryCache: [Int: String] = [:]

    public convenience init(path: String) throws {
        let data = try Data(contentsOf: URL(fileURLWithPath: path), options: .mappedIfSafe)
        try self.init(bytes: [UInt8](data))
    }

    public init(bytes: [UInt8]) throws {
        buf = bytes
        let marker: [UInt8] = [0xAB, 0xCD, 0xEF] + Array("MaxMind.com".utf8)
        let searchFrom = max(0, bytes.count - 128 * 1024)
        var metaStart: Int? = nil
        var i = bytes.count - marker.count
        while i >= searchFrom {
            if bytes[i] == marker[0] && Array(bytes[i..<i + marker.count]) == marker {
                metaStart = i + marker.count
                break
            }
            i -= 1
        }
        guard let ms = metaStart else { throw MMDBError.noMetadata }
        var dec = Decoder(buf: bytes, sectionStart: ms)
        guard case .map(let meta)? = try? dec.decode(at: ms).0 else { throw MMDBError.badMetadata("not a map") }
        guard case .uint(let nc)? = meta["node_count"], case .uint(let rs)? = meta["record_size"],
            case .uint(let iv)? = meta["ip_version"]
        else { throw MMDBError.badMetadata("missing fields") }
        guard [24, 28, 32].contains(Int(rs)), iv == 4 || iv == 6, nc > 0, nc < UInt64(Int32.max) else {
            throw MMDBError.badMetadata("unsupported layout")
        }
        nodeCount = Int(nc)
        recordSize = Int(rs)
        ipVersion = Int(iv)
        databaseType = meta["database_type"]?.stringValue ?? ""
        treeSize = nodeCount * recordSize * 2 / 8
        dataStart = treeSize + 16
        guard dataStart <= ms else { throw MMDBError.corrupt("tree overlaps metadata") }

        if ipVersion == 6 {
            var node = 0
            for _ in 0..<96 where node < nodeCount { node = try record(node, 0) }
            ipv4Start = node
        }
    }

    // MARK: Tree

    private func record(_ node: Int, _ side: Int) throws -> Int {
        let width = recordSize * 2 / 8
        let off = node * width
        guard node >= 0, node < nodeCount, off + width <= treeSize, off + width <= buf.count else {
            throw MMDBError.corrupt("node out of range")
        }
        let b = buf
        switch recordSize {
        case 24:
            let o = off + side * 3
            return Int(b[o]) << 16 | Int(b[o + 1]) << 8 | Int(b[o + 2])
        case 28:
            if side == 0 {
                return (Int(b[off + 3]) & 0xF0) << 20 | Int(b[off]) << 16 | Int(b[off + 1]) << 8 | Int(b[off + 2])
            }
            return (Int(b[off + 3]) & 0x0F) << 24 | Int(b[off + 4]) << 16 | Int(b[off + 5]) << 8 | Int(b[off + 6])
        default:
            let o = off + side * 4
            return Int(b[o]) << 24 | Int(b[o + 1]) << 16 | Int(b[o + 2]) << 8 | Int(b[o + 3])
        }
    }

    /// Data-section offset for an address, or nil if it is not in the database.
    private func dataOffset(for ip: IPAddress) -> Int? {
        let addr = ip.unmapped
        if addr.family == .v6 && ipVersion == 4 { return nil }
        var node = addr.family == .v4 && ipVersion == 6 ? ipv4Start : 0
        let width = addr.family.bitWidth
        for i in 0..<width {
            if node >= nodeCount { break }
            guard let next = try? record(node, addr.value.bit(i, width: width) ? 1 : 0) else { return nil }
            node = next
        }
        return resolve(node)
    }

    private func resolve(_ value: Int) -> Int? {
        guard value > nodeCount else { return nil }
        let off = value - nodeCount - 16
        guard off >= 0, dataStart + off < buf.count else { return nil }
        return off
    }

    public func lookup(_ ip: IPAddress) -> Value? {
        guard let off = dataOffset(for: ip) else { return nil }
        var dec = Decoder(buf: buf, sectionStart: dataStart)
        return try? dec.decode(at: dataStart + off).0
    }

    public func countryCode(_ ip: IPAddress) -> String? {
        guard let off = dataOffset(for: ip) else { return nil }
        return country(atDataOffset: off)
    }

    private func country(atDataOffset off: Int) -> String? {
        if let c = countryCache[off] { return c.isEmpty ? nil : c }
        var dec = Decoder(buf: buf, sectionStart: dataStart)
        let v = try? dec.decode(at: dataStart + off).0
        let code = v?["country"]?["iso_code"]?.stringValue ?? ""
        if countryCache.count < 100_000 { countryCache[off] = code }
        return code.isEmpty ? nil : code
    }

    /// All networks whose country is in `codes`, grouped by country.
    public func networks(forCountries codes: Set<String>) -> [String: [CIDR]] {
        var out: [String: [CIDR]] = [:]
        guard !codes.isEmpty else { return out }

        // Depth-first walk using a stack of (node, depth, prefix bits).
        func walk(root: Int, family: IPAddress.Family, skipIPv4Subtree: Bool) {
            let width = family.bitWidth
            var stack: [(Int, Int, U128)] = [(root, 0, .zero)]
            var visited = 0
            while let (node, depth, bits) = stack.popLast() {
                visited += 1
                if visited > nodeCount * 2 + 16 { return }  // corrupt-file guard
                for side in stride(from: 1, through: 0, by: -1) {
                    guard let v = try? record(node, side) else { return }
                    let childBits = side == 1 ? bits | (U128.one << (width - 1 - depth)) : bits
                    let childDepth = depth + 1
                    if v < nodeCount {
                        if childDepth >= width { continue }
                        // IPv4 lives at ::/96 and is linked from elsewhere too, so walk it once, separately.
                        if skipIPv4Subtree && v == ipv4Start { continue }
                        stack.append((v, childDepth, childBits))
                    } else if let off = resolve(v), let code = country(atDataOffset: off), codes.contains(code),
                        let c = CIDR(
                            address: family == .v4
                                ? IPAddress(v4: UInt32(truncatingIfNeeded: childBits.lo))
                                : IPAddress(v6: childBits),
                            prefix: childDepth)
                    {
                        out[code, default: []].append(c)
                    }
                }
            }
        }

        if ipVersion == 6 {
            walk(root: ipv4Start, family: .v4, skipIPv4Subtree: false)
            walk(root: 0, family: .v6, skipIPv4Subtree: true)
        } else {
            walk(root: 0, family: .v4, skipIPv4Subtree: false)
        }
        return out
    }

    // MARK: Data section decoder

    struct Decoder {
        let buf: [UInt8]
        let sectionStart: Int
        var depth = 0
        /// Values left to decode. Pointers can make a small file expand
        /// enormously, so the total work is capped.
        var budget = 50_000

        mutating func decode(at offset: Int) throws -> (Value, Int) {
            depth += 1
            defer { depth -= 1 }
            guard depth < 32 else { throw MMDBError.corrupt("nesting too deep") }
            budget -= 1
            guard budget >= 0 else { throw MMDBError.corrupt("too many values") }
            var pos = offset
            let ctrl = try byte(&pos)
            var type = Int(ctrl >> 5)
            if type == 1 {
                let target = try pointer(ctrl, &pos)
                // Decoding continues after the pointer, not after its target.
                let (v, _) = try decode(at: sectionStart + target)
                return (v, pos)
            }
            if type == 0 {
                type = 7 + Int(try byte(&pos))
                guard type > 7 else { throw MMDBError.corrupt("bad extended type") }
            }
            var size = Int(ctrl & 0x1f)
            if size == 29 {
                size = 29 + Int(try byte(&pos))
            } else if size == 30 {
                size = 285 + (Int(try byte(&pos)) << 8 | Int(try byte(&pos)))
            } else if size == 31 {
                size = 65821 + (Int(try byte(&pos)) << 16 | Int(try byte(&pos)) << 8 | Int(try byte(&pos)))
            }
            switch type {
            case 2:
                let b = try take(&pos, size)
                return (.string(String(decoding: b, as: UTF8.self)), pos)
            case 3:
                guard size == 8 else { throw MMDBError.corrupt("bad double") }
                let raw = try uint(&pos, 8)
                return (.double(Double(bitPattern: raw)), pos)
            case 4:
                return (.bytes(Array(try take(&pos, size))), pos)
            case 5, 6, 9, 10:
                guard size <= 16 else { throw MMDBError.corrupt("bad uint") }
                // Values above 64 bits are truncated. Country data has none.
                if size > 8 { _ = try take(&pos, size - 8) }
                return (.uint(try uint(&pos, min(size, 8))), pos)
            case 8:
                guard size <= 4 else { throw MMDBError.corrupt("bad int32") }
                return (.int(Int32(bitPattern: UInt32(truncatingIfNeeded: try uint(&pos, size)))), pos)
            case 7:
                guard size <= 4096 else { throw MMDBError.corrupt("map too large") }
                var m = [String: Value]()
                for _ in 0..<size {
                    let (k, p1) = try decode(at: pos)
                    guard case .string(let key) = k else { throw MMDBError.corrupt("non-string key") }
                    let (v, p2) = try decode(at: p1)
                    m[key] = v
                    pos = p2
                }
                return (.map(m), pos)
            case 11:
                guard size <= 4096 else { throw MMDBError.corrupt("array too large") }
                var a = [Value]()
                for _ in 0..<size {
                    let (v, p) = try decode(at: pos)
                    a.append(v)
                    pos = p
                }
                return (.array(a), pos)
            case 14:
                return (.bool(size != 0), pos)
            case 15:
                guard size == 4 else { throw MMDBError.corrupt("bad float") }
                return (.float(Float(bitPattern: UInt32(try uint(&pos, 4)))), pos)
            default:
                throw MMDBError.corrupt("unsupported type \(type)")
            }
        }

        func byte(_ pos: inout Int) throws -> UInt8 {
            guard pos >= 0, pos < buf.count else { throw MMDBError.corrupt("read past end") }
            defer { pos += 1 }
            return buf[pos]
        }

        func take(_ pos: inout Int, _ n: Int) throws -> ArraySlice<UInt8> {
            guard n >= 0, pos >= 0, pos + n <= buf.count else { throw MMDBError.corrupt("read past end") }
            defer { pos += n }
            return buf[pos..<pos + n]
        }

        func uint(_ pos: inout Int, _ n: Int) throws -> UInt64 {
            var v: UInt64 = 0
            for b in try take(&pos, n) { v = v << 8 | UInt64(b) }
            return v
        }

        func pointer(_ ctrl: UInt8, _ pos: inout Int) throws -> Int {
            let ss = Int(ctrl >> 3) & 0x3
            let vvv = Int(ctrl & 0x7)
            switch ss {
            case 0: return vvv << 8 | Int(try byte(&pos))
            case 1: return 2048 + (vvv << 16 | Int(try uint(&pos, 2)))
            case 2: return 526_336 + (vvv << 24 | Int(try uint(&pos, 3)))
            default: return Int(try uint(&pos, 4))
            }
        }
    }
}
