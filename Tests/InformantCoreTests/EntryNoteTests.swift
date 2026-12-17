import XCTest

@testable import InformantCore

final class EntryNoteTests: XCTestCase {
    func testNotesAreReadAndSaved() {
        let r = FeedParser.read(
            """
            # my list
            45.9.148.1 # until 2027-01-31 ssh attacks
            45.9.148.0/24;old # a whole network
            AS24940# until 2027-02-30 no such day
            evil.example,x,y # until 2026-12-31
            45.9.149.1
            """)
        XCTAssertEqual(r.notes["45.9.148.1"], EntryNote(note: "ssh attacks", until: "2027-01-31"))
        XCTAssertEqual(r.notes["45.9.148.0/24"]?.note, "a whole network")
        XCTAssertEqual(r.notes["AS24940"], EntryNote(note: "until 2027-02-30 no such day"))
        XCTAssertEqual(r.notes["evil.example"], EntryNote(until: "2026-12-31"))
        XCTAssertNil(r.notes["45.9.149.1"])
        XCTAssertEqual(FeedParser.parse(r.text), r)
        XCTAssertEqual(r.firstExpiry, "2026-12-31")
        XCTAssertEqual(FeedParser.read("evil.example # seen\nevil2.example").notes["evil.example"]?.note, "seen")
        XCTAssertNil(EntryNote(note: " \n "))
        XCTAssertEqual(EntryNote(note: "until\u{7} 2027-01-31 x"), EntryNote(note: "x", until: "2027-01-31"))
        let longest = EntryNote(note: String(repeating: "y", count: 300), until: "2027-01-31")!
        XCTAssertEqual(EntryNote(note: longest.comment), longest)
        XCTAssertEqual(EntryNote(note: "a\nb\u{202e}")?.note, "ab", "cannot start a new line in the file")
        XCTAssertEqual(EntryNote(note: String(repeating: "x", count: 999))?.note.count, 200)
    }

    func testExpiry() {
        let r = FeedParser.parse("45.9.148.1 # until 2027-01-31\nevil.example # until 2027-02-01\n45.9.148.2")
        XCTAssertEqual(r.current(on: "2027-01-31").count, 3, "the last day still counts")
        XCTAssertEqual(r.current(on: "2027-02-01").entryTexts, ["45.9.148.2", "evil.example"])
        XCTAssertEqual(r.current(on: "2027-02-02").entryTexts, ["45.9.148.2"])
        let t = Date(timeIntervalSince1970: 1_798_000_000)
        XCTAssertLessThan(EntryNote.day(after: t), EntryNote.day(1, after: t))
        XCTAssertNotNil(EntryNote(until: EntryNote.day(365)))
    }

    func testChanges() {
        let r = FeedParser.parse("45.9.148.1 # a\nevil.example # until 2020-01-01 b\nAS24940")
        XCTAssertEqual(r.changed(["evil.example"], .remove).entryTexts, ["45.9.148.1", "AS24940"])
        XCTAssertNil(r.changed(["45.9.148.1"], .annotate(nil)).notes["45.9.148.1"])
        XCTAssertNil(r.changed(["8.8.8.8"], .annotate(EntryNote(note: "x"))).notes["8.8.8.8"])
        let all = r.annotated(note: "c", until: "2030-01-01")
        XCTAssertEqual(all.notes["45.9.148.1"], EntryNote(note: "a", until: "2030-01-01"))
        XCTAssertEqual(all.notes["AS24940"], EntryNote(note: "c", until: "2030-01-01"))
        let again = r.adding(FeedParser.parse("evil.example\n45.9.148.1\n45.9.148.9 # new"), today: "2026-01-01")
        XCTAssertEqual(again.count, 4)
        XCTAssertEqual(again.notes["evil.example"], EntryNote(note: "b"), "added again, so it counts again")
        XCTAssertEqual(again.notes["45.9.148.1"]?.note, "a")
        XCTAssertEqual(r.adding(FeedParser.parse("45.9.148.1 # z")).notes["45.9.148.1"]?.note, "z")
    }

    private func flow(_ app: String, _ v: Verdict, host: String? = nil) -> FlowEvent {
        FlowEvent(
            id: 1, time: Date(),
            app: AppInfo(identity: app, displayName: app, path: "", teamID: nil, signed: true, pid: 1), proto: .tcp,
            localPort: 1, remote: IPAddress("45.9.148.1")!, remotePort: 443, hostname: host, country: nil,
            state: .connecting, bytesIn: 0, bytesOut: 0, verdict: v)
    }

    func testAlerts() {
        var a = ThreatAlerts()
        let t = Date()
        let bad = Verdict(allowed: false, reason: .feed("x"))
        let names = ["x": "My honeypot"]
        XCTAssertEqual(
            a.check([flow("Slack", bad, host: "evil.example"), flow("Slack", bad)], lists: names, now: t),
            [
                ThreatAlert(
                    title: "Slack tried to reach a server on \"My honeypot\"",
                    body: "evil.example (45.9.148.1). Informant blocked it.")
            ])
        XCTAssertEqual(a.check([flow("Slack", bad)], lists: names, now: t.addingTimeInterval(3000)), [])
        XCTAssertEqual(a.check([flow("Slack", bad)], lists: names, now: t.addingTimeInterval(3601)).count, 1)
        let none = [Verdict(allowed: true, reason: .defaultAllow), Verdict(allowed: false, reason: .country("RU"))]
        XCTAssertEqual(a.check(none.map { flow("B", $0) }, lists: names), [], "only threat lists")
        let flagged = Verdict(allowed: true, reason: .defaultAllow, flaggedBy: "x")
        XCTAssertTrue(a.check([flow("C", flagged)], lists: names, now: t)[0].body.contains("not blocked"))
        a = ThreatAlerts()
        let many = a.check((0..<50).map { flow("app\($0)", bad) }, lists: names, now: t)
        XCTAssertEqual(many.count, 6, "five, and one that says there are more")
        XCTAssertTrue(many[5].title.hasPrefix("More"))
        XCTAssertEqual(a.check([flow("late", bad)], lists: names, now: t.addingTimeInterval(700)).count, 1)
        XCTAssertEqual(
            a.check([flow("app49", bad)], lists: names, now: t.addingTimeInterval(700)).count, 1,
            "one that was crowded out is still reported")
    }

    func testReleases() throws {
        func newer(_ tag: String, _ more: String = "", than v: String = "0.1.0") throws -> String? {
            try ReleaseCheck.newer(Data("{\"tag_name\":\"\(tag)\"\(more)}".utf8), than: v)
        }
        XCTAssertEqual(try newer("v0.2.0"), "0.2.0")
        XCTAssertEqual(try newer("0.10"), "0.10.0")
        XCTAssertEqual(try newer("v0.10.0", than: "0.9.9"), "0.10.0")
        for same in ["v0.1.0", "v0.0.9", "v0.1"] { XCTAssertNil(try newer(same), same) }
        XCTAssertNil(try newer("v1.0.0", ",\"prerelease\":true"))
        for bad in ["", "v", "latest", "v1", "v1.2.3.4", "v1.-2", "v1.2.999999", "v1.2 <b>", "v1..2"] {
            XCTAssertThrowsError(try newer(bad), bad)
        }
        XCTAssertThrowsError(try ReleaseCheck.newer(Data("<html>".utf8), than: "0.1.0"))
    }

    func testNotesFromTheAppAreChecked() throws {
        func decode(_ json: String) throws -> EntryNote {
            try IPC.decodeUntrusted(EntryNote.self, from: Data(json.utf8))
        }
        let n = try decode(#"{"note":"x\n8.8.8.8","until":"9999-99-99"}"#)
        XCTAssertEqual(n, EntryNote(note: "x8.8.8.8"), "cannot add a line to the list")
        XCTAssertThrowsError(try decode(#"{"note":"\n"}"#))
        let full = EntryNote(note: "a", until: "2027-01-31")
        XCTAssertEqual(try IPC.decode(EntryNote?.self, from: IPC.encode(full)), full)
    }

    func testEndlessNamesAreNotSearched() {
        let start = Date()
        let host = Array(repeating: "a", count: 1_000_000).joined(separator: ".") + ".evil.example"
        XCTAssertFalse(DomainSet(["evil.example"]).covers(host))
        XCTAssertLessThan(Date().timeIntervalSince(start), 5)
    }

    func testRequests() {
        XCTAssertTrue(DaemonRequest.changeEntries(id: "", entries: [], change: .remove).requiresAuthorization)
        XCTAssertFalse(DaemonRequest.matchLists([]).requiresAuthorization)
    }
}
