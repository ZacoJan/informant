/// Unsigned 128-bit integer for address math. Swift's UInt128 needs macOS 15.
public struct U128: Hashable, Comparable, Sendable {
    public var hi: UInt64
    public var lo: UInt64

    public init(hi: UInt64 = 0, lo: UInt64) {
        self.hi = hi
        self.lo = lo
    }

    public static let zero = U128(lo: 0)
    public static let one = U128(lo: 1)
    public static let max = U128(hi: .max, lo: .max)

    public var isZero: Bool { hi == 0 && lo == 0 }

    public static func < (a: U128, b: U128) -> Bool {
        a.hi < b.hi || (a.hi == b.hi && a.lo < b.lo)
    }

    public static func &+ (a: U128, b: U128) -> U128 {
        let (l, o) = a.lo.addingReportingOverflow(b.lo)
        return U128(hi: a.hi &+ b.hi &+ (o ? 1 : 0), lo: l)
    }

    public static func &- (a: U128, b: U128) -> U128 {
        let (l, o) = a.lo.subtractingReportingOverflow(b.lo)
        return U128(hi: a.hi &- b.hi &- (o ? 1 : 0), lo: l)
    }

    public static func & (a: U128, b: U128) -> U128 { U128(hi: a.hi & b.hi, lo: a.lo & b.lo) }
    public static func | (a: U128, b: U128) -> U128 { U128(hi: a.hi | b.hi, lo: a.lo | b.lo) }
    public static prefix func ~ (a: U128) -> U128 { U128(hi: ~a.hi, lo: ~a.lo) }

    public static func << (a: U128, n: Int) -> U128 {
        if n <= 0 { return a }
        if n >= 128 { return .zero }
        if n >= 64 { return U128(hi: a.lo << UInt64(n - 64), lo: 0) }
        return U128(hi: (a.hi << UInt64(n)) | (a.lo >> UInt64(64 - n)), lo: a.lo << UInt64(n))
    }

    public static func >> (a: U128, n: Int) -> U128 {
        if n <= 0 { return a }
        if n >= 128 { return .zero }
        if n >= 64 { return U128(hi: 0, lo: a.hi >> UInt64(n - 64)) }
        return U128(hi: a.hi >> UInt64(n), lo: (a.lo >> UInt64(n)) | (a.hi << UInt64(64 - n)))
    }

    public var trailingZeroBitCount: Int {
        if lo != 0 { return lo.trailingZeroBitCount }
        if hi != 0 { return 64 + hi.trailingZeroBitCount }
        return 128
    }

    /// The lowest `bits` bits set (0...128).
    public static func lowMask(_ bits: Int) -> U128 {
        if bits >= 128 { return .max }
        if bits <= 0 { return .zero }
        return (U128.one << bits) &- .one
    }

    /// Bit `index` of a `width`-bit value, counting from the most significant bit.
    public func bit(_ index: Int, width: Int) -> Bool {
        let shift = width - 1 - index
        return !((self >> shift) & .one).isZero
    }
}
