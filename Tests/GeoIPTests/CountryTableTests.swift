import GeoIP
import InformantCore
import XCTest

/// The tables shipped in Resources.
func resource(_ name: String) -> String {
    URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().appendingPathComponent("Resources/" + name).path
}

final class CountryTableTests: XCTestCase {
    func testLookups() throws {
        let t = try CountryTable(path: resource("countries.bin"))
        for (ip, country) in [
            ("8.8.8.8", "US"), ("77.88.8.8", "RU"), ("175.45.177.1", "KP"), ("2a02:6b8::1", "RU"),
            ("::ffff:8.8.8.8", "US"),
            // 8.8.8.8 inside 6to4, Teredo and IPv4-compatible addresses.
            ("2002:808:808::1", "US"), ("2001:0:808:808::1", "US"), ("::8.8.8.8", "US"),
        ] { XCTAssertEqual(t.countryCode(IPAddress(ip)!), country, ip) }
        for ip in ["10.0.0.1", "127.0.0.1", "0.0.0.0", "255.255.255.255", "::", "::1", "fe80::1", "2002:a00:1::1"] {
            XCTAssertNil(t.countryCode(IPAddress(ip)!), ip)
        }
    }

    func testAddressesOfCountries() throws {
        let t = try CountryTable(path: resource("countries.bin"))
        let sets = t.addresses(of: ["KP", "RU", "XX"])
        XCTAssertEqual(Set(sets.keys), ["KP", "RU"])
        XCTAssertTrue(t.addresses(of: []).isEmpty)
        let ru = try XCTUnwrap(sets["RU"])
        XCTAssertTrue(try XCTUnwrap(sets["KP"]).contains(IPAddress("175.45.177.1")!))
        // Small enough for pf.
        XCTAssertLessThan(ru.cidrs.count, 60_000)
        // Both ends of every network agree with a lookup, and the address after it
        // is either in the set too or somewhere else.
        for c in ru.cidrs.shuffled().prefix(2000) {
            let v4 = c.family == .v4
            let last = v4 ? IPAddress(v4: UInt32(c.last.lo)) : IPAddress(v6: c.last)
            let next = v4 ? IPAddress(v4: UInt32(c.last.lo) &+ 1) : IPAddress(v6: c.last &+ .one)
            XCTAssertEqual(t.countryCode(c.network), "RU", c.description)
            XCTAssertEqual(t.countryCode(last), "RU", c.description)
            XCTAssertEqual(t.countryCode(next) == "RU", ru.contains(next), c.description)
        }
    }

    func testDamagedFilesNeverCrash() throws {
        XCTAssertThrowsError(try CountryTable(data: Data()))
        XCTAssertThrowsError(try CountryTable(data: Data("INFIPTB1".utf8)))
        XCTAssertThrowsError(try CountryTable(data: Data("INFIPTB1".utf8) + Data(repeating: 0xff, count: 500)))
        // A table of places is not a table of countries.
        XCTAssertThrowsError(try CountryTable(path: resource("places.bin")))
        let good = Table.countries
        let t = try CountryTable(data: good)
        XCTAssertEqual(t.countryCode(IPAddress("1.2.3.0")!), "AA")
        XCTAssertEqual(t.countryCode(IPAddress("1.2.3.255")!), "AA")
        XCTAssertNil(t.countryCode(IPAddress("1.2.2.255")!))
        XCTAssertEqual(t.countryCode(IPAddress("1.2.4.0")!), "BB")
        XCTAssertNil(t.countryCode(IPAddress("1.2.5.0")!))
        XCTAssertEqual(t.countryCode(IPAddress("ffff::1")!), "BB", "the last range runs to the end")
        let sets = t.addresses(of: ["AA", "BB"])
        XCTAssertEqual(sets["AA"]?.cidrs.map(\.description), ["1.2.3.0/24"])
        XCTAssertEqual(
            sets["BB"]?.cidrs.prefix(3).map(\.description), ["1.2.4.0/24", "2001:db8::/29", "2001:dc0::/26"])
        XCTAssertEqual(sets["BB"]?.contains(IPAddress(v6: .max)), true)
        Table.damage(good) { bad in
            guard let t = try? CountryTable(data: bad) else { return }
            _ = t.countryCode(IPAddress("1.2.3.4")!)
            _ = t.countryCode(IPAddress("2001:db8::1")!)
            _ = t.addresses(of: ["AA", "BB"])
        }
    }
}

/// Small tables in the format of scripts/make-ip-tables.py.
enum Table {
    private static func le(_ n: Int, _ bytes: Int) -> [UInt8] {
        (0..<bytes).map { $0 < 8 ? UInt8(truncatingIfNeeded: n >> (8 * $0)) : 0 }
    }

    private static func build(
        _ records: [UInt8], size: Int, names: [UInt8] = [],
        _ families: [(leftOut: Int, key: Int, first: [UInt8], count: Int, data: [UInt8])]
    ) -> Data {
        var b =
            Array("INFIPTB1".utf8) + le(records.count / size, 4) + le(size, 4) + le(names.count, 4) + records + names
        for f in families {
            b += le(f.leftOut, 1) + le(f.key, 1) + le(f.count, 4) + le(f.data.count, 4)
            // The only common step is 256.
            b += le(256, f.key) + [UInt8](repeating: 0, count: 14 * f.key)
            b += f.first + le(0, 4) + f.data
        }
        return Data(b)
    }

    /// 1.2.3.0/24 in AA, 1.2.4.0/24 in BB, and 2001:db8:: to the end in BB.
    static let countries = build(
        Array("AABB".utf8), size: 2,
        [
            // New value 1; new value 2 one common step on; new value 0 at shift 8, 1 on.
            (0, 4, le(0x0102_0300, 4), 3, [0xf0, 1, 0xf0, 2, 0xff, 0, 8, 1]),
            (0, 16, [UInt8](repeating: 0, count: 12) + le(0x2001_0db8, 4), 1, [0xf0, 2]),
        ])

    /// One place, covering 1.2.3.0/24 and 2001:db8::/40.
    static let places = build(
        Array("US".utf8) + le(4000, 2) + le(7000, 2) + le(0, 4), size: 10, names: [1, 65, 1, 66],
        [
            (8, 4, le(0x010203, 4), 2, [0xf0, 1, 0xff, 0, 0, 1]),
            (88, 8, le(0x20_010d_b800, 8), 1, [0xf0, 1]),
        ])

    static func damage(_ good: Data, _ check: (Data) -> Void) {
        for _ in 0..<20_000 {
            var bad = good
            for _ in 0..<Int.random(in: 1...4) { bad[Int.random(in: 8..<bad.count)] = .random(in: 0...255) }
            if Bool.random() { bad = bad.prefix(Int.random(in: 0...bad.count)) }
            check(bad)
        }
    }
}
