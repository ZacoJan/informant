import InformantCore
import XCTest

final class StatisticsTests: XCTestCase {
    private var utc: Calendar {
        var c = Calendar(identifier: .gregorian)
        c.timeZone = TimeZone(secondsFromGMT: 0)!
        return c
    }
    /// 2026-12-15 20:30 UTC
    private let now = Date(timeIntervalSince1970: 1_797_366_600)

    private func app(_ id: String) -> AppInfo {
        AppInfo(identity: id, displayName: id.uppercased(), path: "", teamID: nil, signed: true, pid: 1)
    }

    private func bytes(_ i: UInt64, _ o: UInt64, connections: Int = 1) -> TrafficCounter {
        TrafficCounter(connections: connections, bytesIn: i, bytesOut: o)
    }

    func testSummary() {
        var s = TrafficStats()
        s.record(app: app("a"), place: "US", port: 443, proto: .tcp, bytes(1000, 10), at: now)
        s.record(app: app("a"), place: "US", port: 443, proto: .tcp, bytes(500, 0, connections: 0), at: now)
        s.record(app: app("b"), place: "DE", port: 53, proto: .udp, bytes(20, 20), at: now.addingTimeInterval(-7200))
        s.record(app: app("b"), place: "DE", port: 53, proto: .udp, bytes(1, 1), at: now.addingTimeInterval(-7200))
        s.record(app: app("c"), place: "FR", port: 22, proto: .tcp, bytes(9, 9), at: now.addingTimeInterval(-26 * 3600))
        let d = s.summary(hours: 24, now: now, calendar: utc)
        XCTAssertEqual(d.total, TrafficCounter(connections: 3, bytesIn: 1521, bytesOut: 31))
        XCTAssertEqual(d.apps.map(\.name), ["A", "B"])
        XCTAssertEqual(d.countries.map(\.key), ["US", "DE"])
        XCTAssertEqual(StatsSummary.ranked(d.countries, by: .connections).map(\.key), ["DE", "US"])
        XCTAssertEqual(d.kinds.map(\.key), ["Secure web (HTTPS)", "DNS lookups"])
        XCTAssertEqual(d.protocols.map(\.key), ["TCP", "UDP"])
        XCTAssertEqual(d.hourOfDay[20].bytes, 1510)
        XCTAssertEqual(d.hourOfDay[18].connections, 2)
        XCTAssertEqual(d.busiestHour(by: .volume), 20)
        XCTAssertEqual(d.busiestHour(by: .connections), 18)
        XCTAssertEqual(s.summary(hours: 168, now: now, calendar: utc).countries.count, 3)
        XCTAssertNil(TrafficStats().summary(hours: 24).busiestHour(by: .volume))
        XCTAssertEqual(s.summary(hours: -5, now: now, calendar: utc).hours, 1)
        XCTAssertEqual(s.summary(hours: .max, now: now, calendar: utc).hours, 720)
    }

    func testSavingAndLoading() throws {
        var s = TrafficStats()
        s.record(app: app("a"), place: "US", port: 443, proto: .tcp, bytes(1000, 10), at: now)
        let day = try XCTUnwrap(s.unsaved.first)
        let data = try JSONEncoder().encode(s.days[day]!)
        s.markSaved(day)
        XCTAssertTrue(s.unsaved.isEmpty)
        var back = TrafficStats()
        let saved = try JSONDecoder().decode(TrafficStats.Day.self, from: data)
        back.load(day: day + 1, saved)
        XCTAssertTrue(back.days.isEmpty, "a file under the wrong day is ignored")
        back.load(day: day, saved)
        XCTAssertEqual(back.summary(hours: 24, now: now), s.summary(hours: 24, now: now))
    }

    func testDamagedFilesCannotOverflowTheTotals() throws {
        let h = Int(now.timeIntervalSince1970) / 3600
        func loads(_ counter: String) throws -> Bool {
            let hour = #"{"total":{"c":1,"b":0,"i":1,"o":1},"apps":{},"countries":{},"protocols":{},"kinds":{"x":"#
            let json = #"{"names":{},"hours":{""# + "\(h)" + #"":"# + hour + counter + "}}}}"
            var s = TrafficStats()
            s.load(day: h / 24, try JSONDecoder().decode(TrafficStats.Day.self, from: Data(json.utf8)))
            return !s.days.isEmpty
        }
        XCTAssertTrue(try loads(#"{"c":1,"b":0,"i":1,"o":1}"#))
        XCTAssertFalse(try loads(#"{"c":9223372036854775807,"b":0,"i":1,"o":1}"#))
        XCTAssertFalse(try loads(#"{"c":1,"b":-1,"i":1,"o":1}"#))
        XCTAssertFalse(try loads(#"{"c":1,"b":0,"i":18446744073709551615,"o":1}"#))
    }

    func testPruning() {
        var s = TrafficStats()
        s.record(
            app: app("a"), place: "US", port: 443, proto: .tcp, bytes(1, 1), at: now.addingTimeInterval(-32 * 86400))
        s.record(
            app: app("a"), place: "US", port: 443, proto: .tcp, bytes(1, 1), at: now.addingTimeInterval(-29 * 86400))
        XCTAssertEqual(s.prune(now: now).count, 1)
        XCTAssertEqual(s.days.count, 1)
        XCTAssertEqual(s.unsaved.count, 1)
    }

    func testAppsPerHourAreBounded() {
        var s = TrafficStats()
        for i in 0..<250 {
            s.record(app: app("a\(i)"), place: "US", port: 443, proto: .tcp, bytes(1, 0), at: now)
        }
        let d = s.summary(hours: 1, now: now)
        XCTAssertEqual(d.apps.count, 201)
        XCTAssertEqual(d.apps.first?.name, "Other apps")
        XCTAssertEqual(d.total.connections, 250, "nothing is lost")
    }

    func testPlacesAndKinds() {
        XCTAssertEqual(TrafficStats.place(country: "US", ip: IPAddress("1.2.3.4")!), "US")
        XCTAssertEqual(TrafficStats.place(country: nil, ip: IPAddress("192.168.1.4")!), "LAN")
        XCTAssertEqual(TrafficStats.place(country: nil, ip: IPAddress("1.2.3.4")!), "??")
        XCTAssertEqual(TrafficKind.name(port: 443, proto: .udp), "Secure web (QUIC)")
        XCTAssertEqual(TrafficKind.name(port: 3480, proto: .udp), "Calls and video chat")
        XCTAssertEqual(TrafficKind.name(port: 12345, proto: .tcp), "Other (TCP)")
    }

    func testStatisticsRequestsNeedNoPassword() {
        XCTAssertFalse(DaemonRequest.statistics(hours: 24).requiresAuthorization)
        XCTAssertTrue(DaemonRequest.clearStatistics.requiresAuthorization)
    }
}
