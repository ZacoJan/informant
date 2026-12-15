import Foundation
import WorldMap
import XCTest

final class WorldMapTests: XCTestCase {
    func testLoadBundledMap() throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Resources/world.bin")
        let map = try WorldMap(data: Data(contentsOf: url))
        XCTAssertGreaterThan(map.countries.count, 200)
        for code in ["FR", "NO", "RU", "KP", "US", "SG"] { XCTAssertNotNil(map.country(code), code) }
        XCTAssertFalse(map.country("RU")!.rings.isEmpty)
    }

    func testRejectsGarbage() {
        XCTAssertThrowsError(try WorldMap(data: Data("nope".utf8)))
        XCTAssertThrowsError(try WorldMap(data: Data("INFWMAP1\u{5}\u{0}AB".utf8)))
    }

    func testProjectionBounds() {
        for lon in stride(from: -180.0, through: 180, by: 30) {
            for lat in stride(from: -90.0, through: 90, by: 15) {
                let p = Robinson.project(lon: lon, lat: lat)
                XCTAssert((0...1).contains(p.x) && (0...1).contains(p.y))
            }
        }
        let c = Robinson.project(lon: 0, lat: 0)
        XCTAssertEqual(c.x, 0.5, accuracy: 1e-9)
        XCTAssertEqual(c.y, 0.5, accuracy: 1e-9)
        XCTAssertLessThan(Robinson.project(lon: 0, lat: 60).y, 0.5)  // north is up
    }

    func testProjectionSurvivesNonFiniteInput() {
        for v in [Double.nan, .infinity, -.infinity] {
            let p = Robinson.project(lon: v, lat: v)
            XCTAssert(p.x.isFinite && p.y.isFinite)
        }
        XCTAssertEqual(Robinson.project(lon: 500, lat: 0).x, 1, accuracy: 1e-9)
    }

    func testTruncatedAndMutatedMapsNeverCrash() throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Resources/world.bin")
        let bytes = [UInt8](try Data(contentsOf: url))
        var rng = SystemRandomNumberGenerator()
        for _ in 0..<200 {
            let cut = Int.random(in: 0..<bytes.count, using: &rng)
            XCTAssertThrowsError(try WorldMap(data: Data(bytes[0..<cut])))
            var m = bytes
            for _ in 0..<8 { m[Int.random(in: 8..<m.count, using: &rng)] = .random(in: 0...255, using: &rng) }
            _ = try? WorldMap(data: Data(m))
        }
    }
}
