import XCTest

@testable import InformantCore

final class LiveTrafficTests: XCTestCase {
    private func key(_ c: String, _ d: TrafficDirection, blocked: Bool = false) -> LiveLanes.Key {
        LiveLanes.Key(place: LiveTrafficTests.place(c), direction: d, blocked: blocked)
    }
    private static func place(_ c: String) -> MapPlace { MapPlace(country: c, lon: 0, lat: 0) }

    func testLanesFollowTheTraffic() {
        var l = LiveLanes()
        l.update(["US": PlaceTraffic(bytesIn: 5_000_000)], now: 0) { a, _ in Self.place(a) }
        XCTAssertTrue(l.isIdle(now: 1), "what moved before the map opened is not live")
        l.update(["US": PlaceTraffic(bytesIn: 7_000_000, bytesOut: 2000), "RU": PlaceTraffic(blocked: 1)], now: 2) {
            a, _ in Self.place(a)
        }
        let f = l.frame(now: 3)
        XCTAssertEqual(
            Set(f.map(\.key)),
            [key("US", .inbound), key("US", .outbound), key("RU", .outbound, blocked: true)])
        let widths = Dictionary(uniqueKeysWithValues: f.map { ($0.key, $0.width) })
        XCTAssertGreaterThan(widths[key("US", .inbound)]!, widths[key("US", .outbound)]! + 3)
        for lane in f { XCTAssertTrue((0...1).contains(lane.progress ?? 0) && (0...1).contains(lane.opacity)) }
        l.update(["US": PlaceTraffic(bytesIn: 7_000_000, bytesOut: 2000), "RU": PlaceTraffic(blocked: 1)], now: 4) {
            a, _ in Self.place(a)
        }
        XCTAssertFalse(l.isIdle(now: 4.5))
        XCTAssertTrue(l.isIdle(now: 12), "quiet lanes stop")
        XCTAssertTrue(l.frame(now: 12).isEmpty)
    }

    func testLanesAreDrawnInAFixedOrder() {
        let open = key("US", .outbound), blocked = key("US", .outbound, blocked: true)
        XCTAssertTrue(open.order < blocked.order)
        XCTAssertFalse(blocked.order < open.order)
    }

    func testSteadyTrafficNeverStopsAndWidthIsSmooth() {
        var l = LiveLanes()
        var total: UInt64 = 0
        var last: Double?
        for step in 0..<600 {
            let now = Double(step) / 10
            if step % 20 == 0 {
                total += step % 40 == 0 ? 1_000 : 20_000_000
                l.update(["DE": PlaceTraffic(bytesIn: total)], now: now) { a, _ in Self.place(a) }
            }
            guard step >= 40 else { continue }
            let f = l.frame(now: now)
            XCTAssertEqual(f.count, 1)
            if step >= 50 { XCTAssertEqual(f[0].opacity, 1, accuracy: 0.001) }
            if let w = last { XCTAssertLessThan(abs(f[0].width - w), 1.5, "no jumps") }
            last = f[0].width
        }
    }

    func testRestartsGapsAndLimits() {
        var l = LiveLanes()
        l.update(["US": PlaceTraffic(bytesIn: 9000)], now: 0) { a, _ in Self.place(a) }
        l.update(["US": PlaceTraffic(bytesIn: 100)], now: 2) { a, _ in Self.place(a) }
        XCTAssertTrue(l.isIdle(now: 2), "the daemon restarted")
        l.update(["US": PlaceTraffic(bytesIn: 900_000)], now: 60) { a, _ in Self.place(a) }
        XCTAssertTrue(l.isIdle(now: 60), "the map was hidden")
        var many = [String: PlaceTraffic]()
        for i in 0..<200 { many["C\(i)"] = PlaceTraffic(bytesIn: UInt64(i + 1) * 1000, blocked: 1) }
        l.update(many, now: 61) { a, _ in Self.place(a) }
        let f = l.frame(now: 62)
        XCTAssertEqual(f.filter { !$0.key.blocked }.count, LiveLanes.maxLanes)
        XCTAssertLessThanOrEqual(f.filter(\.key.blocked).count, 8)
        XCTAssertTrue(f.contains { $0.key.place.country == "C199" }, "the busiest stay")
        XCTAssertEqual(LiveLanes.width(bytesPerSecond: 0), 1.5)
        XCTAssertEqual(LiveLanes.width(bytesPerSecond: 1e12), 8)
    }

    func testReadingLiveTrafficNeedsNoApproval() throws {
        XCTAssertFalse(DaemonRequest.liveTraffic.requiresAuthorization)
        let r = try IPC.decode(DaemonRequest.self, from: Data(#"{"liveTraffic":{}}"#.utf8))
        guard case .liveTraffic = r else { return XCTFail("wrong request") }
    }

    func testColors() throws {
        XCTAssertEqual(HexColor(hex: "#0a80ff")?.hex, "#0a80ff")
        XCTAssertEqual(HexColor(red: .nan, green: 2, blue: -1).hex, "#00ff00")
        for bad in ["", "#12345", "#1234567", "#+12345", "zzzzzz"] { XCTAssertNil(HexColor(hex: bad), bad) }

        var c = MapColors()
        XCTAssertEqual(c.color(.inbound, country: "AU"), MapColors.defaultInbound)
        let purple = HexColor(hex: "#800080")!
        c.set(purple, .inbound, country: "DE")
        XCTAssertEqual(c.mode, .country, "choosing a country colour switches it on")
        XCTAssertEqual(c.color(.inbound, country: "DE"), purple)
        XCTAssertEqual(c.color(.outbound, country: "DE"), c.outbound)
        XCTAssertEqual(c.color(.outbound, country: "AU").hex, "#257de0")
        XCTAssertNotEqual(c.color(.inbound, country: "AU"), c.color(.outbound, country: "AU"))
        XCTAssertEqual(c.color(.inbound, country: "FR"), c.inbound, "other countries use the direction")
        XCTAssertEqual(try JSONDecoder().decode(MapColors.self, from: JSONEncoder().encode(c)), c)
    }

    private func flow(host: String? = nil, country: String? = "US", allowed: Bool = true, bytesIn: UInt64 = 0)
        -> FlowEvent
    {
        FlowEvent(
            id: 1, time: Date(),
            app: AppInfo(identity: "T:app", displayName: "App", path: "/a", teamID: "T", signed: true, pid: 1),
            proto: .tcp, localPort: 1, remote: IPAddress("198.51.100.7")!, remotePort: 443, hostname: host,
            country: country, state: .established, bytesIn: bytesIn, bytesOut: 10,
            verdict: Verdict(allowed: allowed, reason: .defaultAllow))
    }

    func testConnectionsHaveTheColourOfTheirArrow() {
        var c = MapColors()
        XCTAssertEqual(c.arrow(of: flow(bytesIn: 99)), c.inbound)
        XCTAssertEqual(c.arrow(of: flow()), c.outbound)
        XCTAssertEqual(c.arrow(of: flow(allowed: false, bytesIn: 99)), MapColors.blocked)
        XCTAssertNil(c.arrow(of: flow(country: nil)), "not on the map")
        c.mode = .country
        XCTAssertEqual(c.arrow(of: flow()), c.countries["US"]?.to)
        XCTAssertEqual(c.arrow(of: flow(bytesIn: 99)), c.countries["US"]?.source)
    }

    func testRightClickChoicesSayWhoTheyAreFor() throws {
        for host in [nil, "example.com"] {
            let e = flow(host: host)
            let every = RuleChoice.everyApp(e), one = RuleChoice.thisApp(e)
            XCTAssertEqual(every.count, host == nil ? 2 : 3)
            XCTAssertEqual(Set((every + one).map(\.title)).count, every.count + one.count)
            // No two choices do the same thing.
            for (i, a) in (every + one).enumerated() {
                for b in (every + one).dropFirst(i + 1) {
                    XCTAssertFalse(a.action == b.action && a.rule.replaces(b.rule), "\(a.title) / \(b.title)")
                }
            }
            for c in every {
                XCTAssertTrue(c.title.hasSuffix("for every app"))
                var config = Config()
                config.settings.approvalsPerApp = true
                try config.addRule(c.rule.validated())
                XCTAssertTrue(
                    config.settles(app: "other", ip: e.remote, hostname: host, country: nil),
                    "\(c.title) covers all apps")
            }
            for c in one {
                XCTAssertTrue(c.title.contains("App"))
                var config = Config()
                try config.addRule(c.rule.validated())
                XCTAssertTrue(config.settles(app: "T:app", ip: e.remote, hostname: host, country: nil))
                XCTAssertFalse(config.settles(app: "other", ip: e.remote, hostname: host, country: nil), c.title)
            }
        }
    }

    func testMemoRepeatsWorkOnlyForNewInput() {
        var m = Memo<[Int], Int>()
        var runs = 0
        for input in [[1, 2], [1, 2], [3], [1, 2]] {
            XCTAssertEqual(
                m.value(for: input) {
                    runs += 1
                    return input.reduce(0, +)
                }, input.reduce(0, +))
        }
        XCTAssertEqual(runs, 3)
    }

    func testListsChangeWithCountriesFeedsAndLimitOnly() {
        var p = PolicySnapshot()
        p.countries = [("AA", CIDRSet([CIDR("1.0.0.0/8")!]))]
        let before = p.lists(limit: 10)
        p.blockRules = [(UUID(), CIDRSet([CIDR("9.9.9.9/32")!]))]
        XCTAssertEqual(p.lists(limit: 10), before)
        XCTAssertNotEqual(p.lists(limit: 11), before)
        p.feeds = [("f", CIDRSet([CIDR("2.0.0.0/8")!]))]
        XCTAssertNotEqual(p.lists(limit: 10), before)
    }

    func testTimeZonePlace() {
        let table =
            "# comment\nAU\t-3352+15113\tAustralia/Sydney\tNew South Wales\nUS\t+404251-0740023\tAmerica/New_York\n"
        let s = TimeZonePlace.coordinate(zone: "Australia/Sydney", table: table)!
        XCTAssertEqual(s.lat, -33.867, accuracy: 0.01)
        XCTAssertEqual(s.lon, 151.217, accuracy: 0.01)
        let n = TimeZonePlace.coordinate(zone: "America/New_York", table: table)!
        XCTAssertEqual(n.lat, 40.714, accuracy: 0.01)
        XCTAssertEqual(n.lon, -74.006, accuracy: 0.01)
        XCTAssertNil(TimeZonePlace.coordinate(zone: "Mars/Base", table: table))
        for bad in ["", "+", "+12+13", "3352+15113", "-33x2+15113", "+9900+00000"] {
            XCTAssertNil(TimeZonePlace.parse(bad), bad)
        }
    }
}
