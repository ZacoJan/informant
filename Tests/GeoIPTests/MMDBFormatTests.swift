@testable import GeoIP
import InformantCore
import XCTest

/// Builds small MaxMind DB files by hand to test every record size, value
/// type and size encoding. The bundled database uses only a few of them.
final class MMDBFormatTests: XCTestCase {
    // MARK: Encoding helpers

    private func ctrl(_ type: Int, _ size: Int) -> [UInt8] {
        let t = type <= 7 ? type : 0
        var out: [UInt8]
        switch size {
        case ..<29: out = [UInt8(t << 5 | size)]
        case ..<285: out = [UInt8(t << 5 | 29), UInt8(size - 29)]
        case ..<65821: out = [UInt8(t << 5 | 30), UInt8((size - 285) >> 8), UInt8((size - 285) & 0xff)]
        default:
            let v = size - 65821
            out = [UInt8(t << 5 | 31), UInt8(v >> 16), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)]
        }
        if type > 7 { out.insert(UInt8(type - 7), at: 1) }
        return out
    }

    private func str(_ s: String) -> [UInt8] { ctrl(2, s.utf8.count) + Array(s.utf8) }

    private func uint(_ v: UInt64, type: Int = 6) -> [UInt8] {
        var bytes = [UInt8]()
        var x = v
        while x > 0 { bytes.insert(UInt8(x & 0xff), at: 0); x >>= 8 }
        return ctrl(type, bytes.count) + bytes
    }

    private func map(_ pairs: [(String, [UInt8])]) -> [UInt8] {
        var out = ctrl(7, pairs.count)
        for (k, v) in pairs {
            out += str(k)
            out += v
        }
        return out
    }

    /// Tree and data sections (everything before the metadata) of a database
    /// mapping prefixes to country codes, and its node count.
    private func body(recordSize: Int, ipVersion: Int, _ entries: [(String, String)]) -> ([UInt8], Int) {
        enum Child { case empty, node(Int), data(String) }
        var nodes: [[Child]] = [[.empty, .empty]]
        for (cidrText, code) in entries {
            let c = CIDR(cidrText)!
            let offset = c.family == .v4 && ipVersion == 6 ? 96 : 0
            let last = c.prefix + offset - 1
            var node = 0
            for depth in 0...last {
                let bit = depth < offset ? 0 : (c.network.value.bit(depth - offset, width: c.family.bitWidth) ? 1 : 0)
                if depth == last {
                    nodes[node][bit] = .data(code)
                    continue
                }
                switch nodes[node][bit] {
                case .node(let next):
                    node = next
                case .data(let old):
                    // A longer prefix splits a range. Both halves keep the old data.
                    nodes.append([.data(old), .data(old)])
                    nodes[node][bit] = .node(nodes.count - 1)
                    node = nodes.count - 1
                case .empty:
                    nodes.append([.empty, .empty])
                    nodes[node][bit] = .node(nodes.count - 1)
                    node = nodes.count - 1
                }
            }
        }
        let nodeCount = nodes.count
        var data = [UInt8]()
        var offsets = [String: Int]()
        for code in Set(entries.map(\.1)).sorted() {
            offsets[code] = data.count
            data += map([("country", map([("iso_code", str(code))]))])
        }
        func record(_ c: Child) -> Int {
            switch c {
            case .empty: return nodeCount
            case .node(let i): return i
            case .data(let code): return nodeCount + 16 + offsets[code]!
            }
        }
        var tree = [UInt8]()
        for n in nodes {
            let l = record(n[0]), r = record(n[1])
            switch recordSize {
            case 24:
                tree += [
                    UInt8(l >> 16), UInt8((l >> 8) & 0xff), UInt8(l & 0xff), UInt8(r >> 16), UInt8((r >> 8) & 0xff),
                    UInt8(r & 0xff),
                ]
            case 28:
                tree += [
                    UInt8((l >> 16) & 0xff), UInt8((l >> 8) & 0xff), UInt8(l & 0xff),
                    UInt8(((l >> 24) & 0x0f) << 4 | ((r >> 24) & 0x0f)),
                    UInt8((r >> 16) & 0xff), UInt8((r >> 8) & 0xff), UInt8(r & 0xff),
                ]
            default:
                for v in [l, r] {
                    tree += [UInt8(v >> 24), UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)]
                }
            }
        }
        return (tree + [UInt8](repeating: 0, count: 16) + data, nodeCount)
    }

    private let marker: [UInt8] = [0xAB, 0xCD, 0xEF] + Array("MaxMind.com".utf8)

    private func database(recordSize: Int, ipVersion: Int = 4, _ entries: [(String, String)]) -> [UInt8] {
        let (b, nodeCount) = body(recordSize: recordSize, ipVersion: ipVersion, entries)
        let meta = map([
            ("node_count", uint(UInt64(nodeCount))), ("record_size", uint(UInt64(recordSize), type: 5)),
            ("ip_version", uint(UInt64(ipVersion), type: 5)), ("database_type", str("Test-Country")),
        ])
        return b + marker + meta
    }

    // MARK: Tree layouts

    func testAllRecordSizesIPv4() throws {
        for size in [24, 28, 32] {
            let r = try MMDBReader(
                bytes: database(
                    recordSize: size,
                    [
                        ("10.0.0.0/8", "AA"), ("192.0.2.0/24", "BB"),
                        ("192.0.2.128/25", "CC"),
                    ]))
            XCTAssertEqual(r.recordSize, size)
            XCTAssertEqual(r.ipVersion, 4)
            XCTAssertEqual(r.databaseType, "Test-Country")
            XCTAssertEqual(r.countryCode(IPAddress("10.1.2.3")!), "AA", "record size \(size)")
            XCTAssertEqual(r.countryCode(IPAddress("192.0.2.5")!), "BB")
            XCTAssertEqual(r.countryCode(IPAddress("192.0.2.200")!), "CC")
            XCTAssertNil(r.countryCode(IPAddress("8.8.8.8")!))
            XCTAssertNil(r.countryCode(IPAddress("2001:db8::1")!), "IPv6 is not in an IPv4 database")
            XCTAssertEqual(r.lookup(IPAddress("10.0.0.1")!)?["country"]?["iso_code"]?.stringValue, "AA")
            XCTAssertNil(r.lookup(IPAddress("8.8.8.8")!))
            let nets = r.networks(forCountries: ["AA", "CC"])
            XCTAssertEqual(nets["AA"]?.map(\.description), ["10.0.0.0/8"])
            XCTAssertEqual(nets["CC"]?.map(\.description), ["192.0.2.128/25"])
            XCTAssertNil(nets["BB"])
            XCTAssertTrue(r.networks(forCountries: []).isEmpty)
        }
    }

    func testIPv6DatabaseWithIPv4Subtree() throws {
        let r = try MMDBReader(
            bytes: database(recordSize: 28, ipVersion: 6, [("2001:db8::/32", "DD"), ("198.51.100.0/24", "EE")]))
        XCTAssertEqual(r.countryCode(IPAddress("2001:db8:1::5")!), "DD")
        XCTAssertEqual(r.countryCode(IPAddress("198.51.100.9")!), "EE")
        XCTAssertEqual(r.countryCode(IPAddress("::ffff:198.51.100.9")!), "EE")
        let nets = r.networks(forCountries: ["DD", "EE"])
        XCTAssertEqual(nets["DD"]?.map(\.description), ["2001:db8::/32"])
        XCTAssertEqual(nets["EE"]?.map(\.description), ["198.51.100.0/24"])
    }

    func testRejectsUnsupportedMetadata() {
        let (b, _) = body(recordSize: 24, ipVersion: 4, [("10.0.0.0/8", "AA")])
        let layouts: [[UInt8]] = [
            map([("node_count", uint(1)), ("record_size", uint(20, type: 5)), ("ip_version", uint(4, type: 5))]),
            map([("node_count", uint(1)), ("record_size", uint(24, type: 5)), ("ip_version", uint(5, type: 5))]),
            map([("node_count", uint(0)), ("record_size", uint(24, type: 5)), ("ip_version", uint(4, type: 5))]),
            map([("node_count", uint(1))]),
            str("not a map"),
            // A tree that would be larger than the file.
            map([("node_count", uint(1_000_000)), ("record_size", uint(24, type: 5)), ("ip_version", uint(4, type: 5))]
            ),
        ]
        for meta in layouts { XCTAssertThrowsError(try MMDBReader(bytes: b + marker + meta)) }
        XCTAssertThrowsError(try MMDBReader(bytes: b), "no metadata marker")
    }

    // MARK: Value types

    private func decode(_ bytes: [UInt8]) throws -> MMDBReader.Value {
        var d = MMDBReader.Decoder(buf: bytes, sectionStart: 0)
        return try d.decode(at: 0).0
    }

    func testEveryValueType() throws {
        let pi = 3.25
        XCTAssertEqual(try decode(ctrl(3, 8) + withUnsafeBytes(of: pi.bitPattern.bigEndian) { Array($0) }), .double(pi))
        let f: Float = 1.5
        let fv = try decode(ctrl(15, 4) + withUnsafeBytes(of: f.bitPattern.bigEndian) { Array($0) })
        XCTAssertEqual(fv, .float(f))
        XCTAssertNil(MMDBReader.Value.uint(1).stringValue)
        XCTAssertNil(MMDBReader.Value.uint(1)["k"])
        XCTAssertEqual(try decode(ctrl(8, 4) + [0xff, 0xff, 0xff, 0xfe]), .int(-2))
        XCTAssertEqual(try decode(ctrl(14, 1)), .bool(true))
        XCTAssertEqual(try decode(ctrl(14, 0)), .bool(false))
        XCTAssertEqual(try decode(ctrl(4, 3) + [1, 2, 3]), .bytes([1, 2, 3]))
        XCTAssertEqual(try decode(ctrl(11, 2) + str("a") + uint(7)), .array([.string("a"), .uint(7)]))
        XCTAssertEqual(try decode(ctrl(10, 16) + [UInt8](repeating: 0, count: 15) + [9]), .uint(9))
        XCTAssertEqual(try decode(ctrl(9, 8) + [0, 0, 0, 0, 0, 0, 1, 0]), .uint(256))
        // Long strings use each size encoding.
        for n in [28, 29, 284, 285, 65820, 65821, 70000] {
            XCTAssertEqual(
                try decode(str(String(repeating: "x", count: n))), .string(String(repeating: "x", count: n)), "\(n)")
        }
        // Pointers of every size.
        var buf = str("target")  // at 0
        buf += [0x20, 0x00]  // ss = 0: 11-bit offset 0
        var d = MMDBReader.Decoder(buf: buf, sectionStart: 0)
        XCTAssertEqual(try d.decode(at: buf.count - 2).0, .string("target"))
        var big = [UInt8](repeating: 0, count: 600_000)
        let t = str("far")
        big.replaceSubrange(560_000..<560_000 + t.count, with: t)
        // Size 2 pointer: offset is 526336 + value.
        let v = 560_000 - 526_336
        big += [0x30, UInt8(v >> 16), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)]
        var d2 = MMDBReader.Decoder(buf: big, sectionStart: 0)
        XCTAssertEqual(try d2.decode(at: big.count - 4).0, .string("far"))
        // Size 1 pointer: offset is 2048 + value.
        var mid = [UInt8](repeating: 0, count: 3000)
        let t2 = str("mid")
        mid.replaceSubrange(2500..<2500 + t2.count, with: t2)
        let v1 = 2500 - 2048
        mid += [0x28, UInt8(v1 >> 8), UInt8(v1 & 0xff)]
        var d3 = MMDBReader.Decoder(buf: mid, sectionStart: 0)
        XCTAssertEqual(try d3.decode(at: mid.count - 3).0, .string("mid"))
        // Size 3 pointer: a 32-bit offset.
        var abs = str("abs")
        abs += [0x38, 0, 0, 0, 0]
        var d4 = MMDBReader.Decoder(buf: abs, sectionStart: 0)
        XCTAssertEqual(try d4.decode(at: abs.count - 5).0, .string("abs"))
    }

    func testMalformedValuesThrow() {
        let bad: [[UInt8]] = [
            ctrl(3, 4) + [0, 0, 0, 0],  // double must be 8 bytes
            ctrl(15, 8) + [UInt8](repeating: 0, count: 8),  // float must be 4 bytes
            ctrl(8, 5) + [UInt8](repeating: 0, count: 5),  // int32 at most 4 bytes
            ctrl(6, 17) + [UInt8](repeating: 0, count: 17),  // uint at most 16 bytes
            ctrl(7, 4097),  // map too large
            ctrl(11, 4097),  // array too large
            [0x00, 0x00],  // extended type 7 is invalid
            [0x00, 0x05],  // type 12 (container) unsupported
            ctrl(7, 1) + uint(1) + uint(2),  // non-string map key
            ctrl(2, 10) + [1, 2],  // string past the end
            [],  // nothing at all
            [0x20],  // truncated pointer
        ]
        for b in bad { XCTAssertThrowsError(try decode(b), "\(b.prefix(6))") }
        var d = MMDBReader.Decoder(buf: [0x20, 0x00], sectionStart: 0)
        XCTAssertThrowsError(try d.decode(at: 0), "a pointer to itself must not loop forever")
    }
}

extension MMDBReader.Decoder {
    /// The copy is never freed, which is fine in a test.
    init(buf: [UInt8], sectionStart: Int) {
        let copy = UnsafeMutableRawBufferPointer.allocate(byteCount: buf.count, alignment: 8)
        copy.copyBytes(from: buf)
        self.init(buf: UnsafeRawBufferPointer(copy), sectionStart: sectionStart)
    }
}
