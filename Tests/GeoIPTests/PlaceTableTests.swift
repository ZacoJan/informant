import GeoIP
import InformantCore
import XCTest

final class PlaceTableTests: XCTestCase {
    private var path: String {
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("Resources/places.bin").path
    }

    func testFindsTowns() throws {
        let t = try PlaceTable(path: path)
        // An address block run by a university, which stays where it is.
        let mit = try XCTUnwrap(t.place(IPAddress("18.9.22.69")!))
        XCTAssertEqual(mit.country, "US")
        XCTAssertEqual(mit.state, "Massachusetts")
        XCTAssertEqual(mit.lat, 42.36, accuracy: 0.6)
        XCTAssertEqual(mit.lon, -71.1, accuracy: 0.6)
        XCTAssertNotNil(t.place(IPAddress("2a00:1450:4001:82b::200e")!))
        XCTAssertEqual(t.place(IPAddress("::ffff:18.9.22.69")!), mit)
        for private4 in ["10.0.0.1", "192.168.1.1", "0.0.0.0", "255.255.255.255", "::1", "fe80::1"] {
            XCTAssertNil(t.place(IPAddress(private4)!), private4)
        }
    }

    func testDamagedFilesNeverCrash() throws {
        XCTAssertThrowsError(try PlaceTable(data: Data()))
        XCTAssertThrowsError(try PlaceTable(data: Data("INFPLAC1".utf8)))
        XCTAssertThrowsError(try PlaceTable(data: Data("INFPLAC1".utf8) + Data(repeating: 0xff, count: 64)))
        let good = small()
        XCTAssertEqual(try PlaceTable(data: good).place(IPAddress("1.2.3.4")!)?.town, "B")
        var random = SystemRandomNumberGenerator()
        for _ in 0..<20_000 {
            var bad = good
            for _ in 0..<Int.random(in: 1...4, using: &random) {
                bad[Int.random(in: 8..<bad.count, using: &random)] = UInt8.random(in: 0...255, using: &random)
            }
            if Bool.random() { bad = bad.prefix(Int.random(in: 0...bad.count)) }
            guard let t = try? PlaceTable(data: bad) else { continue }
            for a in ["1.2.3.4", "255.0.0.1", "2001:db8::1"] { _ = t.place(IPAddress(a)!) }
        }
    }

    /// One place, covering 1.2.3.0/24 and 2001:db8::/40.
    private func small() -> Data {
        func le(_ n: UInt64, _ bytes: Int) -> [UInt8] { (0..<bytes).map { UInt8(truncatingIfNeeded: n >> (8 * $0)) } }
        let names: [UInt8] = [1, 65, 1, 66]
        var b = Array("INFPLAC1".utf8) + le(1, 4) + le(2, 4) + le(1, 4) + le(UInt64(names.count), 4)
        b += Array("US".utf8) + le(4000, 2) + le(7000, 2) + le(0, 4) + names
        let v4: [UInt8] = [0, 1, 1, 0]
        b += le(0x010203, 8) + le(0, 4) + le(UInt64(v4.count), 4) + v4
        b += le(0x20010db800, 8) + le(0, 4) + le(2, 4) + [0, 1]
        return Data(b)
    }
}
