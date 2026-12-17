/// A network prefix. Host bits are always zero.
public struct CIDR: Hashable, Comparable, Codable, CustomStringConvertible, Sendable {
    public let network: IPAddress
    public let prefix: Int

    public init?(address: IPAddress, prefix: Int) {
        let width = address.family.bitWidth
        guard prefix >= 0, prefix <= width else { return nil }
        let mask = CIDR.networkMask(width: width, prefix: prefix)
        network = IPAddress(family: address.family, value: address.value & mask)
        self.prefix = prefix
    }

    public init(host: IPAddress) {
        network = host
        prefix = host.family.bitWidth
    }

    /// Parses "addr" or "addr/len". Host bits are cleared.
    public init?(_ text: String) {
        let parts = text.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 1 || parts.count == 2, let ip = IPAddress(String(parts[0])) else { return nil }
        if parts.count == 1 {
            self.init(host: ip)
            return
        }
        let len = parts[1]
        guard !len.isEmpty, len.count <= 3, len.allSatisfy({ $0 >= "0" && $0 <= "9" }), let n = Int(len) else {
            return nil
        }
        self.init(address: ip, prefix: n)
    }

    /// The fewest prefixes that cover first to last. Empty if they do not form a range.
    public static func covering(_ first: IPAddress, _ last: IPAddress) -> [CIDR] {
        guard first.family == last.family, first.value <= last.value else { return [] }
        return CIDRSet.cover(CIDRSet.Range(lo: first.value, hi: last.value), family: first.family)
    }

    public var family: IPAddress.Family { network.family }
    public var first: U128 { network.value }
    public var last: U128 { network.value | CIDR.hostMask(width: family.bitWidth, prefix: prefix) }

    public func contains(_ ip: IPAddress) -> Bool {
        guard ip.family == family else { return false }
        return first <= ip.value && ip.value <= last
    }

    public func contains(_ other: CIDR) -> Bool {
        other.family == family && first <= other.first && other.last <= last
    }

    public func overlaps(_ other: CIDR) -> Bool {
        other.family == family && first <= other.last && other.first <= last
    }

    public var description: String { "\(network)/\(prefix)" }

    public static func < (a: CIDR, b: CIDR) -> Bool {
        a.network != b.network ? a.network < b.network : a.prefix < b.prefix
    }

    static func hostMask(width: Int, prefix: Int) -> U128 { U128.lowMask(width - prefix) }

    static func networkMask(width: Int, prefix: Int) -> U128 {
        U128.lowMask(width) & ~hostMask(width: width, prefix: prefix)
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        guard let v = CIDR(try c.decode(String.self)) else {
            throw DecodingError.dataCorruptedError(in: c, debugDescription: "invalid CIDR")
        }
        self = v
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(description)
    }
}

/// A set of addresses, stored as sorted, merged ranges so lookups are a
/// binary search.
public struct CIDRSet: Sendable, Equatable {
    struct Range: Equatable, Sendable {
        var lo: U128
        var hi: U128
    }

    private var v4: [Range] = []
    private var v6: [Range] = []

    public init() {}

    public init<S: Sequence>(_ cidrs: S) where S.Element == CIDR {
        var a4 = [Range](), a6 = [Range]()
        for c in cidrs {
            if c.family == .v4 {
                a4.append(Range(lo: c.first, hi: c.last))
            } else {
                a6.append(Range(lo: c.first, hi: c.last))
            }
        }
        v4 = CIDRSet.merge(a4, width: 32)
        v6 = CIDRSet.merge(a6, width: 128)
    }

    public var isEmpty: Bool { v4.isEmpty && v6.isEmpty }

    public func contains(_ ip: IPAddress) -> Bool {
        let a = ip.unmapped
        return CIDRSet.search(a.family == .v4 ? v4 : v6, a.value)
    }

    public func overlaps(_ c: CIDR) -> Bool {
        let ranges = c.family == .v4 ? v4 : v6
        // Find the last range starting at or before c.last, then check it reaches c.first.
        var lo = 0, hi = ranges.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if ranges[mid].lo <= c.last { lo = mid + 1 } else { hi = mid }
        }
        return lo > 0 && ranges[lo - 1].hi >= c.first
    }

    /// The fewest prefixes that cover exactly this set.
    public var cidrs: [CIDR] {
        var out = [CIDR]()
        for r in v4 { out += CIDRSet.cover(r, family: .v4) }
        for r in v6 { out += CIDRSet.cover(r, family: .v6) }
        return out
    }

    /// How many IPv4 addresses the set covers.
    public var v4Count: Int {
        v4.reduce(0) { n, r in CIDRSet.cover(r, family: .v4).reduce(n) { $0 + 1 << (32 - $1.prefix) } }
    }

    /// How much of IPv6 the set covers, in /32 blocks.
    public var v6Blocks: Double {
        v6.reduce(0) { n, r in
            CIDRSet.cover(r, family: .v6).reduce(n) {
                $0 + Double(sign: .plus, exponent: 32 - $1.prefix, significand: 1)
            }
        }
    }

    public func union(_ other: CIDRSet) -> CIDRSet {
        var s = CIDRSet()
        s.v4 = CIDRSet.merge(v4 + other.v4, width: 32)
        s.v6 = CIDRSet.merge(v6 + other.v6, width: 128)
        return s
    }

    /// The part that is in both sets, and the part that is only in this one.
    func split(by other: CIDRSet) -> (common: CIDRSet, rest: CIDRSet) {
        var common = CIDRSet()
        var rest = CIDRSet()
        (common.v4, rest.v4) = CIDRSet.split(v4, other.v4)
        (common.v6, rest.v6) = CIDRSet.split(v6, other.v6)
        return (common, rest)
    }

    private static func split(_ a: [Range], _ b: [Range]) -> ([Range], [Range]) {
        var common = [Range](), rest = [Range]()
        var j = 0
        for r in a {
            var lo = r.lo
            while j < b.count, b[j].hi < lo { j += 1 }
            var k = j
            var done = false
            while k < b.count, b[k].lo <= r.hi {
                if b[k].lo > lo { rest.append(Range(lo: lo, hi: b[k].lo &- .one)) }
                common.append(Range(lo: max(lo, b[k].lo), hi: min(r.hi, b[k].hi)))
                if b[k].hi >= r.hi {
                    done = true
                    break
                }
                lo = b[k].hi &+ .one
                k += 1
            }
            if !done { rest.append(Range(lo: lo, hi: r.hi)) }
        }
        return (common, rest)
    }

    static func search(_ ranges: [Range], _ v: U128) -> Bool {
        var lo = 0, hi = ranges.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if ranges[mid].lo <= v { lo = mid + 1 } else { hi = mid }
        }
        return lo > 0 && v <= ranges[lo - 1].hi
    }

    static func merge(_ input: [Range], width: Int) -> [Range] {
        guard !input.isEmpty else { return [] }
        let top = U128.lowMask(width)
        let sorted = input.sorted { $0.lo < $1.lo }
        var out = [sorted[0]]
        for r in sorted.dropFirst() {
            let cur = out[out.count - 1]
            // Adjacent or overlapping. Avoid overflow at the end of the address space.
            if cur.hi == top || r.lo <= cur.hi &+ .one {
                if r.hi > cur.hi { out[out.count - 1].hi = r.hi }
            } else {
                out.append(r)
            }
        }
        return out
    }

    static func cover(_ r: Range, family: IPAddress.Family) -> [CIDR] {
        let width = family.bitWidth
        var out = [CIDR]()
        var start = r.lo
        while true {
            var k = min(start.trailingZeroBitCount, width)
            while k > 0 && (start &+ U128.lowMask(k)) > r.hi { k -= 1 }
            if let c = CIDR(address: IPAddress(family: family, value: start), prefix: width - k) { out.append(c) }
            let end = start &+ U128.lowMask(k)
            if end >= r.hi { break }
            start = end &+ .one
        }
        return out
    }
}
