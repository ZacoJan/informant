import XCTest

@testable import InformantCore

final class ListedDomainTests: XCTestCase {
    private func domains(_ s: String) -> [String] { FeedParser.read(s).domains }

    func testPlainDomainLists() {
        let r = FeedParser.read(
            """
            # comment
            evil.example
            *.Evil2.Example
            ||ads.example^
            https://site.example/
            http://page.example/one/page.html
            port.example:8443
            evil[.]example
            hxxps://gate[.]example/a.php
            abc.de
            localhost
            printer.local
            co.uk
            com
            evil3.example,Possible C2,x
            """)
        XCTAssertEqual(
            Set(r.domains),
            [
                "evil.example", "evil2.example", "ads.example", "site.example", "port.example", "gate.example",
                "abc.de", "evil3.example",
            ])
        XCTAssertEqual(r.rejected, 5, "a link to one page, two local names and two suffixes")
        XCTAssertEqual(FeedParser.parse(r.text).domains, r.domains)
    }

    func testHostsFile() {
        let r = FeedParser.read("127.0.0.1 localhost\n0.0.0.0 a.example b.example # c.example\n::1\tc.example\n")
        XCTAssertEqual(r.domains, ["a.example", "b.example", "c.example"])
        XCTAssertTrue(r.entries.isEmpty)
    }

    func testAddressesNextToDomainsAreKept() {
        let r = FeedParser.read("evil.example,45.9.148.1\nevil2.example,45.9.148.2\n")
        XCTAssertEqual(r.domains, ["evil.example", "evil2.example"])
        XCTAssertEqual(r.entries.map(\.description), ["45.9.148.1/32", "45.9.148.2/32"])
        let mixed = FeedParser.read("45.9.148.1\nevil.example\nAS24940\n")
        XCTAssertEqual(mixed.count, 3)
    }

    func testRecords() {
        XCTAssertEqual(
            domains(
                """
                "2026-12-16 04:15:39", "1", "evil.example", "domain", "botnet_cc", "win.emotet", "https://ref.example/x"
                "2026-12-16 04:15:39", "2", "d41d8cd98f00b204e9800998ecf8427e", "md5_hash", "payload", "win.other"
                """), ["evil.example"])
        XCTAssertEqual(
            domains(#"{"a":[{"indicator":"evil.example","type":"hostname","title":"see other.example"}]}"#),
            ["evil.example"])
        XCTAssertEqual(
            domains(
                "[\n{\n\"type\": \"domain\",\n\"value\": \"evil.example\"\n},\n{\"type\":\"url\",\"value\":\"x.example\"}]"
            ),
            ["evil.example"])
        XCTAssertEqual(
            domains(#"{"pattern":"[domain-name:value = 'evil.example']","name":"good.example"}"#), ["evil.example"])
        XCTAssertEqual(domains(#"{"asn":245,"domain":"owner.example","cc":"US"}"#), [], "the owner of a network")
    }

    func testTextOnlyCountsWhatIsMarked() {
        let r = FeedParser.read(
            """
            Example.com says the malware, also seen on news.example,
            index.html
            talks to evil[.]example and hxxp://evil2[.]example/a.php, mail attacker@mail[.]example.
            See https://blog.example/post for more. Address: 45.9.148.1
            """)
        XCTAssertEqual(r.domains, ["evil.example", "evil2.example"])
        XCTAssertEqual(r.entries.count, 1)
        XCTAssertEqual(domains("<html><body>good.example\nevil[.]example</body></html>"), ["evil.example"])
    }

    func testSharedServicesAreNotBlocked() {
        for d in [
            "apple.com", "gateway.icloud.com", "raw.githubusercontent.com", "github.io", "amazonaws.com",
            "s3.eu-west-1.amazonaws.com", "windows.net", "drive.google.com",
        ] { XCTAssertTrue(Domain.isShared(d), d) }
        for d in [
            "evil.github.io", "x.workers.dev", "notapple.com", "bad.s3.amazonaws.com", "s3-evil.s3.amazonaws.com",
            "evil.example",
        ] {
            XCTAssertFalse(Domain.isShared(d), d)
        }
        let r = FeedParser.read("github.com\nevil.github.io\n").forBlocking()
        XCTAssertEqual(r.domains, ["evil.github.io"])
        XCTAssertEqual(r.rejected, 1)
    }

    func testDomainSet() {
        let s = DomainSet(["evil.example", "a.b.example"])
        for h in ["evil.example", "x.y.evil.example", "a.b.example"] { XCTAssertTrue(s.covers(h), h) }
        for h in ["notevil.example", "example", "b.example", "evil.example.org"] { XCTAssertFalse(s.covers(h), h) }
    }

    func testOneDomainCannotPushOutOthers() {
        var n = ListedNames()
        n.setLists(["l": DomainSet(["evil.example", "c2.example", "late.example"])])
        func ip(_ i: Int) -> IPAddress { IPAddress(v4: UInt32(0x2D32_0000 + i)) }
        let t = Date()
        _ = n.learn(ip: IPAddress("5.5.5.1")!, name: "c2.example", now: t)
        for i in 0..<5000 {
            _ = n.learn(ip: ip(i), name: "x\(i).evil.example", ttl: 86400, now: t.addingTimeInterval(Double(i)))
        }
        _ = n.learn(ip: IPAddress("5.5.5.2")!, name: "late.example", now: t.addingTimeInterval(5000))
        XCTAssertTrue(n.sets["l"]!.contains(IPAddress("5.5.5.1")!))
        XCTAssertTrue(n.sets["l"]!.contains(IPAddress("5.5.5.2")!))
        XCTAssertTrue(n.sets["l"]!.contains(ip(4999)), "the newest counts")
        XCTAssertEqual(n.sets["l"]!.v4Count, 258)
        // Many domains together still stay within the limit.
        var small = ListedNames(maxPerList: 10, maxPerDomain: 4)
        small.setLists(["l": DomainSet(["example"])])
        for i in 0..<100 { _ = small.learn(ip: ip(i * 2), name: "d\(i % 7).example") }
        XCTAssertEqual(small.sets["l"]!.v4Count, 10)
    }

    func testSuffixes() {
        for (host, domain) in [
            ("evil.github.io", "evil.github.io"), ("a.evil.github.io", "evil.github.io"),
            ("www.shop.com.vn", "shop.com.vn"), ("shop.com.vn", "shop.com.vn"), ("com.vn", "com.vn"),
            ("a.b.co.uk", "b.co.uk"), ("x.bucket.s3.eu-west-1.amazonaws.com", "bucket.s3.eu-west-1.amazonaws.com"),
            ("a.b.example.com", "example.com"),
        ] { XCTAssertEqual(Domain.registrable(host), domain, host) }
        for d in ["com.vn", "gov.br", "go.jp", "nhs.uk"] { XCTAssertEqual(domains(d + "\n"), [], d) }
    }

    func testListedNames() {
        var n = ListedNames(lifetime: 100, maxPerList: 2)
        let t = Date()
        func ip(_ s: String) -> IPAddress { IPAddress(s)! }
        n.setLists(["a": DomainSet(["evil.example"]), "b": DomainSet(["evil.example", "other.example"])])
        XCTAssertEqual(Set(n.learn(ip: ip("5.5.5.1"), name: "www.evil.example", now: t)), ["a", "b"])
        XCTAssertEqual(n.learn(ip: ip("5.5.5.1"), name: "evil.example", now: t), [], "already known")
        XCTAssertEqual(n.learn(ip: ip("5.5.5.2"), name: "good.example", now: t), [])
        for local in ["192.168.1.1", "127.0.0.1", "0.0.0.0", "fe80::1"] {
            XCTAssertEqual(n.learn(ip: ip(local), name: "evil.example", now: t), [], local)
        }
        XCTAssertEqual(n.learn(ip: ip("5.5.5.3"), name: "other.example", ttl: 500, now: t), ["b"])
        _ = n.learn(ip: ip("5.5.5.4"), name: "other.example", ttl: 500, now: t)
        XCTAssertEqual(
            n.sets["b"]?.cidrs.map(\.description), ["5.5.5.1/32", "5.5.5.4/32"], "bounded: a domain makes room itself")
        n.setLists(["b": DomainSet(["evil.example", "other.example"])])
        XCTAssertNil(n.sets["a"], "a list turned off")
        XCTAssertTrue(n.prune(now: t.addingTimeInterval(400)))
        XCTAssertEqual(
            n.sets["b"]?.cidrs.map(\.description), ["5.5.5.4/32"], "kept as long as the DNS answer says")
        XCTAssertTrue(n.prune(now: t.addingTimeInterval(600)))
        XCTAssertTrue(n.sets.isEmpty)
    }

    private func config() -> (Config, FeedSource) {
        var c = Config()
        var mine = FeedSource(importedAs: "Office", info: "")
        mine.isAllowList = true
        c.settings.customFeeds = [mine]
        c.settings.enabledFeeds = ["c2intel", "feodo", mine.id]
        c.settings.flagOnly = ["feodo", mine.id, "gone"]
        return (c, mine)
    }

    func testUses() throws {
        let (c, mine) = config()
        let s = try IPC.decode(Settings.self, from: IPC.encode(c.settings)).validated()
        XCTAssertEqual(s.flagOnly, ["feodo"], "an allow list cannot flag, and unknown lists are dropped")
        XCTAssertEqual([s.use(of: "feodo"), s.use(of: "c2intel"), s.use(of: mine.id)], [.flag, .block, .allow])
        XCTAssertFalse(String(decoding: try IPC.encode(Settings()), as: UTF8.self).contains("flagOnly"))
        XCTAssertEqual(s.listNames[mine.id], "Office")
        var b = Backup()
        var own = Settings()
        let link = FeedSource(id: "link-1", name: "L", url: "https://example.com/", info: "")
        own.customFeeds = [link]
        own.enabledFeeds = [link.id]
        own.flagOnly = [link.id]
        b.settings = own
        XCTAssertTrue(b.warnings().contains { $0.contains("Only flags") })
        let fresh = b.withFreshListIDs().settings!
        XCTAssertEqual(fresh.flagOnly, [fresh.customFeeds[0].id])
    }

    func testPolicy() {
        let (c, mine) = config()
        func set(_ s: String...) -> CIDRSet { CIDRSet(s.map { CIDR($0)! }) }
        var p = PolicyInputs(
            config: c, feedSets: ["c2intel": set("5.5.5.1"), "feodo": set("6.6.6.0/24", "5.5.5.1")],
            listNameSets: ["c2intel": set("5.5.5.2", "5.5.5.9"), "feodo": set("6.6.7.1"), mine.id: set("5.5.5.9")]
        ).build()
        func verdict(_ ip: String) -> Verdict {
            p.evaluate(app: "a", hostname: nil, ip: IPAddress(ip)!, port: 443, proto: .tcp)
        }
        XCTAssertEqual(verdict("5.5.5.1"), Verdict(allowed: false, reason: .feed("c2intel"), flaggedBy: "feodo"))
        XCTAssertEqual(verdict("5.5.5.2"), Verdict(allowed: false, reason: .feed("c2intel")))
        XCTAssertEqual(verdict("5.5.5.9").reason, .allowList(mine.id))
        XCTAssertEqual(verdict("6.6.6.7"), Verdict(allowed: true, reason: .defaultAllow, flaggedBy: "feodo"))
        XCTAssertEqual(verdict("6.6.7.1").threatList, "feodo")
        XCTAssertNil(verdict("7.7.7.7").threatList)
        let all = p.tables().values.flatMap { $0 }.map(\.description)
        XCTAssertFalse(all.contains { $0.hasPrefix("6.6.") }, "a list that only flags never reaches pf")
        XCTAssertEqual(p.tables()[PFCompiler.Table.feedNames]?.map(\.description), ["5.5.5.2/32", "5.5.5.9/32"])
        let lines = PFCompiler.rules(for: p).split(separator: "\n").map(String.init)
        let order = ["block>", "allownames>", "country>", "feeds>", "feednames>"].map { t in
            lines.firstIndex { $0.contains("out quick to <inf_" + t) }!
        }
        XCTAssertEqual(order, order.sorted())
        XCTAssertTrue(lines.contains("block drop in quick from <inf_feednames>"))
        p.panic = true
        XCTAssertTrue(verdict("5.5.5.1").allowed)
    }

    func testLog() throws {
        func entry(_ app: String, ended: Date?) -> LogEntry {
            LogEntry(
                time: Date(timeIntervalSince1970: 1_765_000_000), ended: ended, app: app, appID: "path:/tmp/a b",
                ip: "5.5.5.1", port: 443, proto: "tcp", host: nil, country: "DE", allowed: false,
                reason: "Threat list: x", list: "x", flagged: false, bytesIn: 1, bytesOut: 2)
        }
        let e = entry("=cmd|' /C calc'!A0", ended: nil)
        XCTAssertEqual(
            LogFormat.csv.line(e),
            "2025-12-06T05:46:40.000Z,,'=cmd|' /C calc'!A0,path:/tmp/a b,5.5.5.1,443,tcp,,DE,blocked,Threat list: x,x,false,1,2\r\n"
        )
        XCTAssertTrue(LogFormat.csv.line(entry("a\",\r\nb", ended: nil)).contains(",\"a\"\",\r\nb\","))
        XCTAssertEqual(LogFormat.field("a\r\nb"), "\"a\r\nb\"")
        XCTAssertEqual(LogFormat.field("a;=1+1;b"), "a;'=1+1;b")
        XCTAssertEqual(LogFormat.field("a-b=c"), "a-b=c")
        XCTAssertEqual(LogFormat.csv.header.split(separator: ",").count, 15)
        let line = LogFormat.json.line(entry("a\nb", ended: Date(timeIntervalSince1970: 1_765_000_001)))
        XCTAssertEqual(line.filter { $0 == "\n" }.count, 1, "one line each")
        XCTAssertEqual(try JSONDecoder().decode(LogEntry.self, from: Data(line.utf8)).app, "a\nb")
        XCTAssertTrue(line.contains("\"ended\":\"2025-12-06T05:46:41.000Z\""))
    }
}
