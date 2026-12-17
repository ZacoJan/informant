@testable import GeoIP
import InformantCore
import XCTest

final class GeoIPTests: XCTestCase {
    static let dbPath = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("Resources/dbip-country-lite.mmdb").path

    private static var shared: MMDBReader?

    private func reader() throws -> MMDBReader {
        if let r = GeoIPTests.shared { return r }
        let r = try MMDBReader(path: GeoIPTests.dbPath)
        GeoIPTests.shared = r
        return r
    }

    func testLookups() throws {
        let r = try reader()
        XCTAssertEqual(r.ipVersion, 6)
        XCTAssertEqual(r.countryCode(IPAddress("8.8.8.8")!), "US")
        XCTAssertEqual(r.countryCode(IPAddress("77.88.8.8")!), "RU")
        XCTAssertEqual(r.countryCode(IPAddress("175.45.177.1")!), "KP")
        XCTAssertEqual(r.countryCode(IPAddress("2a02:6b8::1")!), "RU")
        XCTAssertEqual(r.countryCode(IPAddress("::ffff:8.8.8.8")!), "US")
        XCTAssertNil(r.countryCode(IPAddress("10.0.0.1")!))
        XCTAssertNil(r.countryCode(IPAddress("127.0.0.1")!))
    }

    func testCountryNetworks() throws {
        let r = try reader()
        let nets = r.networks(forCountries: ["KP", "RU"])
        let kp = CIDRSet(nets["KP"] ?? [])
        XCTAssertTrue(kp.contains(IPAddress("175.45.177.1")!))
        XCTAssertFalse(kp.contains(IPAddress("8.8.8.8")!))
        let ru = CIDRSet(nets["RU"] ?? [])
        XCTAssertTrue(ru.contains(IPAddress("77.88.8.8")!))
        XCTAssertFalse(ru.contains(IPAddress("1.1.1.1")!))
        // Aggregation keeps the pf table small.
        XCTAssertLessThan(ru.cidrs.count, 60_000)
        // Every network must agree with a point lookup.
        for c in (nets["RU"] ?? []).prefix(200) {
            XCTAssertEqual(r.countryCode(c.network), "RU", c.description)
        }
    }

    func testCorruptDatabases() {
        XCTAssertThrowsError(try MMDBReader(bytes: []))
        XCTAssertThrowsError(try MMDBReader(bytes: Array(repeating: 0xAB, count: 1000)))
        guard let data = FileManager.default.contents(atPath: GeoIPTests.dbPath) else { return XCTFail("missing db") }
        let bytes = [UInt8](data)
        // Keep the metadata but corrupt the tree and data sections.
        var corrupted = bytes
        var rng = SystemRandomNumberGenerator()
        for _ in 0..<5000 {
            corrupted[Int.random(in: 0..<(bytes.count - 4096), using: &rng)] = UInt8.random(in: 0...255, using: &rng)
        }
        if let r = try? MMDBReader(bytes: corrupted) {
            for _ in 0..<5000 {
                _ = r.countryCode(IPAddress(v4: UInt32.random(in: 0...UInt32.max, using: &rng)))
            }
        }
    }

    /// Maps that all point at the same map triple the work at each level.
    /// The work limit must stop a tiny file from causing a very long lookup.
    func testPointerExpansionIsBounded() throws {
        var buf: [UInt8] = [0xA1, 0x01]  // uint16 = 1
        var prev = 0
        var offsets = [Int]()
        for _ in 0..<14 {
            let o = buf.count
            let ptr: [UInt8] = [0x20 | UInt8(prev >> 8), UInt8(prev & 0xff)]
            buf += [0xE3]
            for key: UInt8 in [0x61, 0x62, 0x63] {
                buf += [0x41, key]
                buf += ptr
            }
            offsets.append(o)
            prev = o
        }
        try buf.withUnsafeBytes { buf in
            var small = MMDBReader.Decoder(buf: buf, sectionStart: 0)
            XCTAssertNoThrow(try small.decode(at: offsets[2]))
            var big = MMDBReader.Decoder(buf: buf, sectionStart: 0)
            let start = Date()
            XCTAssertThrowsError(try big.decode(at: offsets[13])) { err in
                XCTAssertEqual(err as? MMDBReader.MMDBError, .corrupt("too many values"))
            }
            XCTAssertLessThan(Date().timeIntervalSince(start), 5)
        }
    }

    func testTruncatedDatabasesNeverCrash() {
        guard let data = FileManager.default.contents(atPath: GeoIPTests.dbPath) else { return XCTFail("missing db") }
        let bytes = [UInt8](data)
        for cut in [0, 1, 16, 100, bytes.count / 2, bytes.count - 200_000, bytes.count - 10, bytes.count - 1]
        where cut >= 0 {
            if let r = try? MMDBReader(bytes: Array(bytes[0..<cut])) {
                _ = r.countryCode(IPAddress("8.8.8.8")!)
                _ = r.networks(forCountries: ["RU"])
            }
        }
    }
}
