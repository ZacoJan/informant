import XCTest

@testable import WorldMap

final class TrafficArrowTests: XCTestCase {
    private typealias P = TrafficArrow.Point

    func testStartsAndEndsAtThePlacesAndDirectionsDiffer() {
        let a = P(x: 300, y: 200), b = P(x: 500, y: 220)
        let there = TrafficArrow(from: a, to: b, mapWidth: 760, mapHeight: 380)
        let back = TrafficArrow(from: b, to: a, mapWidth: 760, mapHeight: 380)
        XCTAssertEqual(there.point(at: 0), a)
        XCTAssertEqual(there.point(at: 1), b)
        XCTAssertEqual(there.shifts, [0])
        XCTAssertGreaterThan(abs(there.point(at: 0.5).y - back.point(at: 0.5).y), 30)
    }

    func testGoesTheShortWayAcrossThePacific() {
        let sydney = P(x: 700, y: 260), us = P(x: 170, y: 120)
        let t = TrafficArrow(from: sydney, to: us, mapWidth: 760, mapHeight: 380)
        XCTAssertEqual(t.point(at: 1).x, 930, accuracy: 0.001)
        XCTAssertEqual(t.shifts, [0, -760], "the second copy lands on the country")
        let back = TrafficArrow(from: us, to: sydney, mapWidth: 760, mapHeight: 380)
        XCTAssertEqual(back.point(at: 1).x, -60, accuracy: 0.001)
        XCTAssertEqual(back.shifts, [0, 760])
    }

    func testSamePlaceLoopsAndNothingIsInvalid() {
        let p = P(x: 400, y: 200)
        let t = TrafficArrow(from: p, to: p, mapWidth: 760, mapHeight: 380)
        XCTAssertLessThan(t.point(at: 0.5).y, 190)
        for w in [0.0, 760] {
            let a = TrafficArrow(from: p, to: p, mapWidth: w, mapHeight: w / 2)
            let all =
                a.ribbon(from: 0, to: 1, startWidth: 0, endWidth: 5)
                + a.ribbon(
                    from: 0.2, to: 0.2, startWidth: 1, endWidth: 1) + a.head(size: 8)
            XCTAssertTrue(all.allSatisfy { $0.x.isFinite && $0.y.isFinite })
        }
    }
}
