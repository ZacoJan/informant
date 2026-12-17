import GeoIP
import InformantCore
import XCTest

final class PlaceTableTests: XCTestCase {
    func testFindsTowns() throws {
        let t = try PlaceTable(path: resource("places.bin"))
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
        XCTAssertThrowsError(try PlaceTable(path: resource("countries.bin")))
        let t = try PlaceTable(data: Table.places)
        XCTAssertEqual(t.place(IPAddress("1.2.3.4")!)?.town, "B")
        XCTAssertEqual(t.place(IPAddress("2001:db8::1")!)?.state, "A")
        XCTAssertNil(t.place(IPAddress("1.2.4.4")!))
        Table.damage(Table.places) { bad in
            guard let t = try? PlaceTable(data: bad) else { return }
            for a in ["1.2.3.4", "255.0.0.1", "2001:db8::1"] { _ = t.place(IPAddress(a)!) }
        }
    }
}
