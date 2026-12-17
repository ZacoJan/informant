import Foundation
import XCTest

@testable import WorldMap

final class MapCameraTests: XCTestCase {
    private let w = 760.0, h = 400.0

    func testZoomKeepsThePointUnderThePointer() {
        var c = MapCamera()
        let p = (x: 300.0, y: 180.0)
        let before = c.frame(width: w, height: h, inset: 8)
        let fx = (p.x - before.x) / before.width, fy = (p.y - before.y) / before.height
        c.zoom(by: 6, atX: p.x, y: p.y, width: w, height: h, inset: 8)
        let f = c.frame(width: w, height: h, inset: 8)
        XCTAssertEqual(f.width, before.width * 6, accuracy: 0.001)
        XCTAssertEqual(f.x + fx * f.width, p.x, accuracy: 0.001)
        XCTAssertEqual(f.y + fy * f.height, p.y, accuracy: 0.001)
    }

    func testNeverLeavesTheMap() {
        var c = MapCamera()
        let whole = c.frame(width: w, height: h, inset: 8)
        c.zoom(by: 1e9, atX: 0, y: 0, width: w, height: h, inset: 8)
        XCTAssertEqual(c.zoom, MapCamera.maxZoom)
        for (dx, dy) in [(1e7, 1e7), (-1e7, -1e7), (.nan, 1), (500, -300)] {
            c.pan(dx: dx, dy: dy, width: w, height: h, inset: 8)
            let f = c.frame(width: w, height: h, inset: 8)
            XCTAssertLessThanOrEqual(f.x, 0.001)
            XCTAssertLessThanOrEqual(f.y, 0.001)
            XCTAssertGreaterThanOrEqual(f.x + f.width, w - 0.001)
            XCTAssertGreaterThanOrEqual(f.y + f.height, h - 0.001)
        }
        // Dragging back moves at once, however far it went past the edge.
        c.pan(dx: 1e7, dy: 0, width: w, height: h, inset: 8)
        c.pan(dx: -10, dy: 0, width: w, height: h, inset: 8)
        XCTAssertEqual(c.frame(width: w, height: h, inset: 8).x, -10, accuracy: 0.01)
        c.zoom(by: 1e-9, atX: 5, y: 5, width: w, height: h, inset: 8)
        let back = c.frame(width: w, height: h, inset: 8)
        XCTAssertEqual(back.x, whole.x, accuracy: 0.001)
        XCTAssertEqual(back.y, whole.y, accuracy: 0.001)
        XCTAssertEqual(c.zoom, 1, accuracy: 0.001)
    }

    func testSurvivesAnEmptyView() {
        var c = MapCamera()
        c.zoom(by: 3, atX: 0, y: 0, width: 0, height: 0, inset: 8)
        c.zoom(by: 0, atX: 0, y: 0, width: w, height: h, inset: 8)
        c.zoom(by: .infinity, atX: 0, y: 0, width: w, height: h, inset: 8)
        c.pan(dx: 5, dy: 5, width: 0, height: 0, inset: 8)
        let f = c.frame(width: w, height: h, inset: 8)
        XCTAssertTrue(f.x.isFinite && f.y.isFinite && f.width > 0)
    }

    func testStates() throws {
        let resources = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("Resources")
        let data = try Data(contentsOf: resources.appendingPathComponent("states.bin"))
        let s = try StateMap(data: data)
        XCTAssertGreaterThan(s.lines.count, 1000)
        let virginia = try XCTUnwrap(s.labels.first { $0.country == "US" && $0.name == "Virginia" })
        XCTAssertEqual(virginia.lat, 37.7, accuracy: 1)
        for line in s.lines { for p in line { XCTAssertTrue(abs(p.0) <= 180.01 && abs(p.1) <= 90.01) } }
        XCTAssertThrowsError(try StateMap(data: data.prefix(5000)))
        XCTAssertThrowsError(try StateMap(data: Data("nope".utf8)))
        let detail = try WorldMap(data: Data(contentsOf: resources.appendingPathComponent("world-detail.bin")))
        let world = try WorldMap(data: Data(contentsOf: resources.appendingPathComponent("world.bin")))
        XCTAssertEqual(Set(detail.byCode.keys), Set(world.byCode.keys))
    }
}
