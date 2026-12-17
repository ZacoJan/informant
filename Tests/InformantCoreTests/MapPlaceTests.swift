import XCTest

@testable import InformantCore

final class MapPlaceTests: XCTestCase {
    private let reasons: [VerdictReason] = [
        .loopback, .essential, .allowRule(UUID()), .appRule(UUID()), .temporaryAllow, .blockRule(UUID()),
        .country("RU"), .network(1), .feed("f"), .allowList("a"), .vpnPreset, .vpnInterface, .panic, .defaultAllow,
        .defaultBlock,
    ]

    func testWhoDecided() {
        XCTAssertEqual(Verdict(allowed: true, reason: .defaultAllow).decision, .unasked)
        XCTAssertEqual(Verdict(allowed: true, reason: .panic).decision, .unasked)
        XCTAssertEqual(Verdict(allowed: true, reason: .allowRule(UUID())).decision, .approved)
        XCTAssertEqual(Verdict(allowed: true, reason: .temporaryAllow).decision, .approved)
        // An app rule can allow or block.
        XCTAssertEqual(Verdict(allowed: false, reason: .appRule(UUID())).decision, .blocked)
        for r in reasons {
            for allowed in [true, false] {
                XCTAssertEqual(
                    Decision(allowed: allowed, label: r.label), Verdict(allowed: allowed, reason: r).decision,
                    "the history gives the same answer for \(r)")
            }
        }
    }

    private func place(_ c: String, _ town: String, _ lon: Double) -> MapPlace {
        MapPlace(country: c, town: town, lon: lon, lat: 0)
    }

    func testDotsMergeWhenCloseAndSeparateWhenZoomed() {
        let a = place("US", "A", 0), b = place("US", "B", 1), far = place("US", "C", 50), ca = place("CA", "D", 0.5)
        let counts = [
            a: DecisionCounts(unasked: 9), b: DecisionCounts(blocked: 2), far: DecisionCounts(approved: 1),
            ca: DecisionCounts(unasked: 1),
        ]
        let world = MapDot.make(counts, scale: 1) { ($0.lon * 2, 0) }
        XCTAssertEqual(world.count, 3, "two towns share a dot, but never two countries")
        XCTAssertEqual(world[0].places, [a, b])
        XCTAssertEqual(world[0].x, 0, "it sits on the busiest")
        XCTAssertEqual(world[0].counts, DecisionCounts(unasked: 9, blocked: 2))
        let zoomed = MapDot.make(counts, scale: 1) { ($0.lon * 80, 0) }
        XCTAssertEqual(zoomed.count, 4)
        XCTAssertEqual(zoomed.reduce(0) { $0 + $1.counts.total }, 13)
        XCTAssertEqual(MapDot.hit(zoomed, x: 81, y: 1)?.places, [b])
        XCTAssertNil(MapDot.hit(zoomed, x: 2000, y: 0))
        XCTAssertTrue(MapDot.make([a: DecisionCounts(unasked: 1)], scale: 1) { _ in (.nan, 0) }.isEmpty)
        XCTAssertTrue(MapDot.make([:], scale: 1) { _ in (0, 0) }.isEmpty)
    }

    func testText() {
        XCTAssertEqual(
            MapPlace(country: "US", state: "Virginia", town: "Ashburn", lon: 0, lat: 0).local, "Ashburn, Virginia")
        XCTAssertEqual(MapPlace(country: "JP", state: "Tokyo", town: "Tokyo", lon: 0, lat: 0).local, "Tokyo")
        XCTAssertNil(MapPlace(country: "JP", lon: 0, lat: 0).local)
        XCTAssertEqual(DecisionCounts(approved: 2, blocked: 1).summary, "3 connections: 2 approved, 1 blocked")
        XCTAssertEqual(DecisionCounts(unasked: 1).summary, "1 connection: 1 not asked about")
    }

    func testActiveTrafficForgetsQuietAddresses() {
        let a = IPAddress("198.51.100.1")!, b = IPAddress("198.51.100.2")!
        var t = ActiveTraffic()
        t.add(a, country: "US", now: 0) { $0.bytesIn += 5 }
        t.add(a, country: "US", now: 1) { $0.bytesIn += 5 }
        t.add(b, country: nil, now: 1) { $0.bytesIn += 5 }
        XCTAssertEqual(t.totals(now: 2), ["198.51.100.1": PlaceTraffic(bytesIn: 10, country: "US")])
        XCTAssertTrue(t.totals(now: 60).isEmpty)
        for i in 0..<5000 { t.add(IPAddress(v4: UInt32(i)), country: "US", now: 60) { $0.blocked += 1 } }
        XCTAssertEqual(t.totals(now: 60).count, ActiveTraffic.limit)
        t.add(a, country: "US", now: 90) { $0.bytesIn += 1 }
        XCTAssertEqual(t.totals(now: 90).count, 1, "room again once the others are quiet")
    }

    func testAddressesInOneTownShareAnArrow() {
        let town = MapPlace(country: "US", town: "A", lon: 1, lat: 2)
        var l = LiveLanes()
        l.update([:], now: 0) { _, _ in town }
        l.update(
            [
                "1": PlaceTraffic(bytesIn: 1_000_000), "2": PlaceTraffic(bytesIn: 1_000_000),
                "3": PlaceTraffic(blocked: 1),
            ],
            now: 2
        ) { a, _ in a == "3" ? nil : town }
        let f = l.frame(now: 3)
        XCTAssertEqual(f.map(\.key), [LiveLanes.Key(place: town, direction: .inbound)])
        XCTAssertEqual(f[0].width, LiveLanes.width(bytesPerSecond: 1_000_000), accuracy: 0.001)
    }

    func testOldColoursAreReplacedUnlessChosen() {
        var c = MapColors()
        c.inbound = HexColor(hex: "#1f9d4d")!
        c.outbound = HexColor(hex: "#dc3a34")!
        var mine = c
        c.updateOldDefaults()
        XCTAssertEqual(c, MapColors())
        mine.inbound = HexColor(hex: "#123456")!
        let before = mine
        mine.updateOldDefaults()
        XCTAssertEqual(mine, before)
    }
}
