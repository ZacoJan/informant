import Foundation
import XCTest

@testable import InformantCore

final class BackupTests: XCTestCase {
    private func sample() -> Backup {
        var s = Settings()
        s.blockedCountries = ["KP"]
        let list = FeedSource(importedAs: "Mine", info: "")
        s.customFeeds = [list, FeedSource(id: "site", name: "Site", url: "https://example.com/l", info: "")]
        s.enabledFeeds = [list.id, "feodo", "site"]
        var b = Backup()
        b.settings = s
        b.lists = [Backup.SavedList(id: list.id, text: "7.7.7.7\n")]
        b.look = Backup.Look(theme: .dark, mapColors: MapColors(), liveTraffic: false)
        b.rules = [
            Rule(action: .block, target: .network(CIDR("1.2.3.0/24")!)),
            Rule(action: .allow, target: .domain("example.com"), appIdentity: "T:app", appName: "App", appOnly: true),
        ]
        return b
    }

    /// The sample as JSON, with one change made to it.
    private func changed(_ change: (inout [String: Any]) -> Void) throws -> Data {
        var o = try JSONSerialization.jsonObject(with: sample().fileData()) as! [String: Any]
        change(&o)
        return try JSONSerialization.data(withJSONObject: o)
    }

    private func refused(_ what: String, _ change: (inout [String: Any]) -> Void, line: UInt = #line) throws {
        XCTAssertThrowsError(try Backup.read(changed(change)), what, line: line)
    }

    func testExceptionsAreOffByDefault() {
        let s = Settings()
        XCTAssertFalse(s.allowPrivateNetworks)
        XCTAssertFalse(s.allowVPNInterfaces)
        XCTAssertTrue(s.vpnPresets.isEmpty)
    }

    func testRoundTrip() throws {
        let b = sample()
        let r = try Backup.read(b.fileData())
        XCTAssertEqual(r.settings, try b.settings?.validated())
        XCTAssertEqual(r.lists, b.lists)
        XCTAssertEqual(r.look, b.look)
        XCTAssertEqual(r.rules?.map(\.target), b.rules?.map(\.target))
        XCTAssertEqual(r.rules?[1].isAppOnly, true)
        // New ids, so they cannot clash with rules already here.
        XCTAssertTrue(Set(r.rules!.map(\.id)).isDisjoint(with: b.rules!.map(\.id)))
        var onlyRules = b
        onlyRules.settings = nil
        let o = try Backup.read(onlyRules.fileData())
        XCTAssertNil(o.settings)
        XCTAssertNil(o.lists)
        XCTAssertNil(o.look)
    }

    func testRefusesOtherFiles() throws {
        for text in ["", "{}", "[]", "null", "hello", #"{"format":"informant-backup"}"#, #"{"format":1,"version":1}"#] {
            XCTAssertThrowsError(try Backup.read(Data(text.utf8)), text)
        }
        let deep = String(repeating: "[", count: 200_000)
        XCTAssertThrowsError(try Backup.read(Data(deep.utf8)))
        XCTAssertThrowsError(try Backup.read(Data(#"{"format":"informant-backup","version":1,"rules":\#(deep)"#.utf8)))
        XCTAssertThrowsError(try Backup.read(Data(count: Backup.maxFileBytes + 1)))
        // Not valid text: this crashed the JSON reader itself.
        let start = [UInt8](#"{"format":"informant-backup","version":1,"x":""#.utf8)
        for bytes in [[0xff], [0xc3, 0x28], [0xed, 0xa0, 0x80], [0]] as [[UInt8]] {
            XCTAssertThrowsError(try Backup.read(Data(start + bytes + [0x22, 0x7d])))
        }
        XCTAssertThrowsError(try Backup.read(Data([0xff, 0xfe, 0x7b, 0x00, 0x7d, 0x00])))
        // Malformed keys crash JSONDecoder, in a file or in a request to the daemon.
        for key in [#"a\q"#, #"\ud800"#, "a\nb"] {
            let end = #"","\#(key)":1}"#
            XCTAssertThrowsError(try Backup.read(Data(start + [UInt8](end.utf8))))
            XCTAssertThrowsError(try IPC.decodeUntrusted(DaemonRequest.self, from: Data("{\"\(key)\":{}}".utf8)))
        }
        try refused("version") { $0["version"] = 2 }
        try refused("empty") {
            $0["settings"] = nil
            $0["rules"] = nil
        }
    }

    func testRefusesHostileSettings() throws {
        func settings(_ key: String, _ value: Any?) -> (inout [String: Any]) -> Void {
            { o in
                var s = o["settings"] as! [String: Any]
                s[key] = value
                o["settings"] = s
            }
        }
        func feed(_ id: String, _ url: String) -> [[String: Any]] {
            [["id": id, "name": "x", "url": url, "info": ""]]
        }
        try refused("country", settings("blockedCountries", ["U\n"]))
        try refused("unknown list", settings("enabledFeeds", ["nope"]))
        try refused("mode", settings("mode", "open"))
        try refused("missing", settings("enforcement", nil))
        for url in [
            "http://example.com/l", "file:///etc/passwd", "https://127.0.0.1/", "https://192.168.1.1/l",
            "https://2130706433/", "https://u:p@example.com/", "https://localhost/",
        ] {
            try refused(url) { o in
                settings("customFeeds", feed("x", url))(&o)
                settings("enabledFeeds", [String]())(&o)
                o["lists"] = nil
            }
        }
        for id in ["../../etc/x", "_networks", "a/b", ""] {
            try refused(id) { o in
                settings("customFeeds", feed(id, "https://example.com/l"))(&o)
                settings("enabledFeeds", [String]())(&o)
                o["lists"] = nil
            }
        }
        try refused("list without entries") { $0["lists"] = nil }
        try refused("entries without a list") { $0["lists"] = [["id": "../x", "text": "1.1.1.1"]] }
        try refused("colour") { o in
            var l = o["look"] as! [String: Any]
            var m = l["mapColors"] as! [String: Any]
            m["inbound"] = "red; x"
            l["mapColors"] = m
            o["look"] = l
        }
        // Panic mode is no part of a backup, so a file cannot turn filtering off.
        let b = try Backup.read(changed { $0["panic"] = true })
        XCTAssertFalse(String(decoding: try b.fileData(), as: UTF8.self).contains("panic"))
    }

    func testRefusesHostileRules() throws {
        func rule(_ changes: [String: Any]) -> (inout [String: Any]) -> Void {
            { o in
                var r = (o["rules"] as! [[String: Any]])[1]
                for (k, v) in changes { r[k] = v }
                o["rules"] = [r]
            }
        }
        try refused("cidr", rule(["target": ["network": ["_0": "1.1.1.1; pass all"]]]))
        try refused("domain", rule(["target": ["domain": ["_0": "a b\npass"]]]))
        try refused("all blocked", rule(["action": "block", "target": ["network": ["_0": "0.0.0.0/0"]]]))
        try refused(
            "dns", rule(["action": "block", "appIdentity": "apple:com.apple.mDNSResponder", "target": ["any": [:]]]))
        try refused("app", rule(["appIdentity": "T:a\u{202e}pp"]))
        try refused("app", rule(["appIdentity": "T:a\npp"]))
        try refused("id", rule(["id": "x"]))
        try refused("many") { o in
            o["rules"] = Array(repeating: (o["rules"] as! [Any])[0], count: Config.maxRules + 1)
        }
        let r = try Backup.read(
            changed(rule(["created": 1e300, "note": "a\u{1b}[2J\u{202e}b", "appName": "S\u{202e}afari\n"])))
        XCTAssertEqual(r.rules?[0].note, "a[2Jb")
        XCTAssertEqual(r.rules?[0].appName, "Safari")
        XCTAssertLessThanOrEqual(r.rules![0].created, Date())
    }

    /// Damaged files must be refused or read, never crash.
    func testDamagedFiles() throws {
        let good = [UInt8](try sample().fileData())
        var seed: UInt64 = 42
        func next(_ n: Int) -> Int {
            seed = seed &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
            return Int((seed >> 33) % UInt64(n))
        }
        for _ in 0..<20_000 {
            var b = good
            for _ in 0...next(4) {
                switch next(3) {
                case 0: b[next(b.count)] = UInt8(next(256))
                case 1: b.remove(at: next(b.count))
                default: b.insert(contentsOf: good[next(good.count)...].prefix(next(40)), at: next(b.count))
                }
            }
            if let r = try? Backup.read(Data(b)) { XCTAssertNoThrow(try r.checked()) }
        }
    }

    func testFreshListIDs() throws {
        let b = try sample().checked()
        let f = b.withFreshListIDs()
        XCTAssertTrue(Set(f.settings!.customFeeds.map(\.id)).isDisjoint(with: b.settings!.customFeeds.map(\.id)))
        XCTAssertEqual(f.lists?[0].id, f.settings!.customFeeds.first(where: \.isImported)?.id)
        XCTAssertTrue(f.settings!.enabledFeeds.contains("feodo"))
        XCTAssertNoThrow(try f.checked())
    }

    func testWarnings() {
        var b = sample()
        b.settings!.enforcement = .failClosed
        b.settings!.allowVPNInterfaces = true
        b.settings!.customFeeds[0].isAllowList = true
        b.rules = [
            Rule(action: .allow, target: .any, appIdentity: "T:x", appName: "X", appOnly: true),
            Rule(action: .allow, target: .network(CIDR("0.0.0.0/0")!)),
            Rule(action: .allow, target: .network(CIDR("1.1.1.1")!)),
        ]
        let w = b.warnings().joined(separator: "\n")
        for part in [
            "\"Mine\"", "example.com", "VPN", "fail-closed", "Allows X (T:x) to reach everything", "every app",
        ] {
            XCTAssertTrue(w.contains(part), part)
        }
        XCTAssertFalse(w.contains("1.1.1.1"))
        XCTAssertTrue(DaemonRequest.importBackup(b, replaceRules: true).requiresAuthorization)
    }

    func testAddRules() throws {
        var c = Config()
        let t = RuleTarget.domain("a.com")
        c.rules = [Rule(action: .block, target: t), Rule(action: .block, target: .domain("b.com"))]
        try c.addRules([Rule(action: .allow, target: t)], replacingAll: false)
        XCTAssertEqual(c.rules.map(\.action), [.block, .allow])
        try c.addRules([Rule(action: .allow, target: t)], replacingAll: true)
        XCTAssertEqual(c.rules.count, 1)
        let many = (0..<Config.maxRules).map { Rule(action: .block, target: .domain("h\($0).com")) }
        XCTAssertThrowsError(try c.addRules(many, replacingAll: false))
        XCTAssertEqual(c.rules.count, 1)
    }
}
