import Foundation

/// An IPv4 or IPv6 address. IPv4 values live in the low 32 bits of `value`.
public struct IPAddress: Hashable, Comparable, Codable, CustomStringConvertible, Sendable {
    public enum Family: Int, Codable, Sendable {
        case v4 = 4
        case v6 = 6

        public var bitWidth: Int { self == .v4 ? 32 : 128 }
    }

    public let family: Family
    public let value: U128

    public init(v4 raw: UInt32) {
        family = .v4
        value = U128(lo: UInt64(raw))
    }

    public init(v6 value: U128) {
        family = .v6
        self.value = value
    }

    init(family: Family, value: U128) {
        self.family = family
        self.value = family == .v4 ? (value & U128.lowMask(32)) : value
    }

    /// 4 bytes for IPv4, 16 for IPv6, in network byte order.
    public init?<C: Collection>(bytes: C) where C.Element == UInt8 {
        switch bytes.count {
        case 4:
            var v: UInt32 = 0
            for b in bytes { v = (v << 8) | UInt32(b) }
            self.init(v4: v)
        case 16:
            var hi: UInt64 = 0, lo: UInt64 = 0
            for (i, b) in bytes.enumerated() {
                if i < 8 { hi = (hi << 8) | UInt64(b) } else { lo = (lo << 8) | UInt64(b) }
            }
            self.init(v6: U128(hi: hi, lo: lo))
        default:
            return nil
        }
    }

    /// Strict parser for IPv4 (no leading zeros) and IPv6 (no zone ids).
    public init?(_ text: String) {
        if text.contains(":") {
            guard let v = IPAddress.parseV6(Substring(text)) else { return nil }
            self.init(v6: v)
        } else {
            guard let v = IPAddress.parseV4(Substring(text)) else { return nil }
            self.init(v4: v)
        }
    }

    public var bytes: [UInt8] {
        if family == .v4 {
            let v = UInt32(truncatingIfNeeded: value.lo)
            return [UInt8(v >> 24), UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)]
        }
        var out = [UInt8]()
        out.reserveCapacity(16)
        for shift in stride(from: 56, through: 0, by: -8) { out.append(UInt8((value.hi >> UInt64(shift)) & 0xff)) }
        for shift in stride(from: 56, through: 0, by: -8) { out.append(UInt8((value.lo >> UInt64(shift)) & 0xff)) }
        return out
    }

    /// Turns `::ffff:a.b.c.d` into `a.b.c.d`. Other addresses are unchanged.
    public var unmapped: IPAddress {
        if family == .v6, value.hi == 0, (value.lo >> 32) == 0xffff {
            return IPAddress(v4: UInt32(truncatingIfNeeded: value.lo))
        }
        return self
    }

    public var isLoopback: Bool {
        let a = unmapped
        if a.family == .v4 { return (a.value.lo >> 24) == 127 }
        return a.value == .one
    }

    public var isUnspecified: Bool { value.isZero }

    public static func < (a: IPAddress, b: IPAddress) -> Bool {
        a.family.rawValue != b.family.rawValue ? a.family.rawValue < b.family.rawValue : a.value < b.value
    }

    public var description: String {
        if family == .v4 { return bytes.map(String.init).joined(separator: ".") }
        if value.hi == 0, (value.lo >> 32) == 0xffff {
            return "::ffff:" + unmapped.description
        }
        var groups = [UInt16]()
        for shift in stride(from: 48, through: 0, by: -16) {
            groups.append(UInt16((value.hi >> UInt64(shift)) & 0xffff))
        }
        for shift in stride(from: 48, through: 0, by: -16) {
            groups.append(UInt16((value.lo >> UInt64(shift)) & 0xffff))
        }
        // RFC 5952: shorten the longest run of two or more zero groups (the first, on a tie).
        var bestStart = -1, bestLen = 0, i = 0
        while i < 8 {
            if groups[i] == 0 {
                var j = i
                while j < 8 && groups[j] == 0 { j += 1 }
                if j - i > bestLen && j - i >= 2 { bestStart = i; bestLen = j - i }
                i = j
            } else {
                i += 1
            }
        }
        let hex = groups.map { String($0, radix: 16) }
        if bestStart < 0 { return hex.joined(separator: ":") }
        let head = hex[0..<bestStart].joined(separator: ":")
        let tail = hex[(bestStart + bestLen)...].joined(separator: ":")
        return head + "::" + tail
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        let s = try c.decode(String.self)
        guard let ip = IPAddress(s) else {
            throw DecodingError.dataCorruptedError(in: c, debugDescription: "invalid IP address")
        }
        self = ip
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(description)
    }

    // MARK: Parsing

    static func parseV4(_ s: Substring) -> UInt32? {
        let parts = s.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var v: UInt32 = 0
        for p in parts {
            guard !p.isEmpty, p.count <= 3, p.allSatisfy({ $0 >= "0" && $0 <= "9" }) else { return nil }
            if p.count > 1 && p.first == "0" { return nil }
            guard let n = UInt32(p), n <= 255 else { return nil }
            v = (v << 8) | n
        }
        return v
    }

    static func parseV6(_ s: Substring) -> U128? {
        guard s.count >= 2, s.count <= 45, !s.contains("%") else { return nil }
        let halves = s.components(separatedBy: "::")
        guard halves.count <= 2 else { return nil }

        func groups(_ part: String) -> [UInt16]? {
            if part.isEmpty { return [] }
            let items = part.split(separator: ":", omittingEmptySubsequences: false)
            var out = [UInt16]()
            for (idx, item) in items.enumerated() {
                if item.contains(".") {
                    // An embedded IPv4 address must come last.
                    guard idx == items.count - 1, let v4 = parseV4(item) else { return nil }
                    out.append(UInt16(v4 >> 16))
                    out.append(UInt16(v4 & 0xffff))
                } else {
                    guard !item.isEmpty, item.count <= 4, item.allSatisfy(\.isHexDigit), let g = UInt16(item, radix: 16)
                    else { return nil }
                    out.append(g)
                }
            }
            return out
        }

        var all: [UInt16]
        if halves.count == 2 {
            guard let head = groups(halves[0]), let tail = groups(halves[1]) else { return nil }
            // An IPv4 part must come last, so never before "::".
            if halves[0].contains(".") { return nil }
            guard head.count + tail.count <= 7 else { return nil }
            all = head + Array(repeating: 0, count: 8 - head.count - tail.count) + tail
        } else {
            guard let g = groups(halves[0]), g.count == 8 else { return nil }
            all = g
        }
        var hi: UInt64 = 0, lo: UInt64 = 0
        for (i, g) in all.enumerated() {
            if i < 4 { hi = (hi << 16) | UInt64(g) } else { lo = (lo << 16) | UInt64(g) }
        }
        return U128(hi: hi, lo: lo)
    }
}
