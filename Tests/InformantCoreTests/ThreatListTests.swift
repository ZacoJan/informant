import XCTest

@testable import InformantCore

final class ThreatListTests: XCTestCase {
    func testNumbers() {
        XCTAssertEqual(ASN.parse("AS24940"), 24940)
        XCTAssertEqual(ASN.parse("as24940"), 24940)
        XCTAssertEqual(ASN.parse("24940"), 24940)
        XCTAssertEqual(ASN.parse("AS401115"), 401115)
        for bad in [
            "", "AS", "AS0", "AS-1", "AS12x", "AS23456", "AS64512", "AS65535", "AS4200000000", "AS4294967296",
            "AS99999999999", "ASAS12", " 12",
        ] { XCTAssertNil(ASN.parse(bad), bad) }
    }

    func testPlainListMayMixAddressesRangesAndNetworks() {
        let r = FeedParser.parse(
            """
            # comment
            #ip,ioc
            1.117.74.144,Possible Cobaltstrike C2 IP
            AS24940 ; a network
            5.5.5.0-5.5.6.255
            8.8.4.4:443
            24940
            assets
            AS13335
            5.5.6.0-5.5.5.0
            """)
        XCTAssertEqual(
            r.entries.map(\.description), ["1.117.74.144/32", "5.5.5.0/24", "5.5.6.0/24", "8.8.4.4/32"])
        XCTAssertEqual(r.asns, [24940])
        XCTAssertEqual(r.rejected, 4, "a bare number, a word, a shared network and a backwards range")
        XCTAssertEqual(
            FeedParser.parse(r.text), FeedParseResult(entries: r.entries, asns: r.asns), "survives a round trip")
    }

    func testSpamhausJSON() {
        let r = FeedParser.read(
            """
            {"asn":245,"rir":"arin","domain":"example.com","cc":"US","asname":"PRC-AS"}
            {"asn":2601,"rir":"ripencc","domain":"1234","cc":"UA","asname":"RADIOLINK-AS"}
            {"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}
            {"cidr":"2001:678:254::/48","sblid":"SBL697648","rir":"ripencc"}
            {"type":"metadata","timestamp":1797393404,"size":44187,"records":497}
            """)
        XCTAssertEqual(r.asns, [245, 2601])
        XCTAssertEqual(r.entries.map(\.description), ["1.10.16.0/20", "2001:678:254::/48"])
    }

    func testOtherFormats() {
        let csv = """
            "2026-12-16 04:15:39", "1234567", "45.9.148.99:8443", "ip:port", "botnet_cc", "win.cobalt_strike"
            "2026-12-16 04:15:39", "1234568", "evil.example", "domain", "botnet_cc", "win.x"
            "2026-12-16 04:15:39", "1234569", "d41d8cd98f00b204e9800998ecf8427e", "md5_hash", "payload", "win.x"
            """
        XCTAssertEqual(FeedParser.read(csv).entries.map(\.description), ["45.9.148.99/32"])
        let stix =
            #"{"objects":[{"pattern":"[ipv4-addr:value = '45.9.148.1' OR ipv6-addr:value = '2a14:c380:12::5']"}]}"#
        XCTAssertEqual(FeedParser.read(stix).entries.map(\.description), ["45.9.148.1/32", "2a14:c380:12::5/128"])
        let report =
            "The malware talks to 45.9.148[.]7, hxxp://45.9.148[.]8/a.php and 45.9.148.9. It was hosted on AS24940."
        let r = FeedParser.read(report)
        XCTAssertEqual(r.entries.map(\.description), ["45.9.148.7/32", "45.9.148.8/32", "45.9.148.9/32"])
        XCTAssertEqual(r.asns, [24940])
        XCTAssertEqual(FeedParser.read("nothing here at all 10:15:30 v1.2.3").count, 0)
        XCTAssertEqual(FeedParser.read(#"{"ip":"192.168.1.1"}"#).count, 0, "private addresses are never blocked")
        XCTAssertEqual(FeedParser.read("").count, 0)
    }

    func testWebPage() {
        let page = """
            <!DOCTYPE html>
            <html><head><title>Bad IPs v10.2.3.4</title>
            <style>.a{margin:.5.6.7.8}</style><script src="/jquery-3.4.5.6.js">var v = "9.8.7.6";</SCRIPT></head>
            <body><!-- 45.9.148.50 --><svg><path d="M1 45.9.148.51"/></svg>
            45.9.148.1
            <table><tr><td>45.9.148.2</td><td>AS24940</td></tr><tr><td><b>45.9.149.0/24</b>&nbsp;bad</td></tr></table>
            <a href="/ip/45.9.148.52">45.9.148[.]3</a>, 45.9.148.4.</body></html>
            """
        let r = FeedParser.read(page)
        XCTAssertEqual(
            r.entries.map(\.description),
            ["45.9.148.1/32", "45.9.148.2/32", "45.9.149.0/24", "45.9.148.3/32", "45.9.148.4/32"])
        XCTAssertEqual(r.asns, [24940])
        for broken in ["<html", "<html><script>1.2.3.4", "<html><!-- 1.2.3.4", "<html><"] {
            XCTAssertEqual(FeedParser.read(broken).count, 0, broken)
        }
    }

    func testAllowListPrecedence() throws {
        var c = Config()
        var mine = FeedSource(importedAs: "Office", info: "")
        mine.isAllowList = true
        c.settings.customFeeds = [mine]
        c.settings.enabledFeeds = [mine.id, "c2intel"]
        c.settings.blockedCountries = ["RU"]
        c.settings.enforcement = .failClosed
        c.rules = [Rule(action: .block, target: .network(CIDR("5.5.5.9")!))]
        c = try IPC.decode(Config.self, from: IPC.encode(c)).validated()
        XCTAssertTrue(c.settings.customFeeds[0].isAllowList)
        let all = CIDRSet([CIDR("5.5.0.0/16")!])
        let p = PolicyInputs(
            config: c, countrySets: ["RU": all],
            feedSets: [mine.id: CIDRSet([CIDR("5.5.5.0/24")!]), "c2intel": all]
        ).build()
        func verdict(_ ip: String) -> Verdict { p.evaluate(ip: IPAddress(ip)!, port: 443, proto: .tcp) }
        XCTAssertEqual(verdict("5.5.5.1"), Verdict(allowed: true, reason: .allowList(mine.id)))
        XCTAssertFalse(verdict("5.5.5.9").allowed, "a block rule wins")
        XCTAssertEqual(verdict("5.5.6.1").reason, .country("RU"))
        // pf must check in the same order.
        let lines = PFCompiler.rules(for: p).split(separator: "\n").map(String.init)
        let order = [
            "to <inf_block>", "to <inf_allowlists>", "to <inf_country>", "to <inf_networks>", "to <inf_feeds>",
        ]
        .map { t in lines.firstIndex { $0.contains(t) }! }
        XCTAssertEqual(order, order.sorted())
        XCTAssertEqual(p.tables()[PFCompiler.Table.allowLists]?.map(\.description), ["5.5.5.0/24"])
        XCTAssertEqual(p.tables()[PFCompiler.Table.feeds]?.map(\.description), ["5.5.0.0/16"])
    }

    func testSharedNetworksAreNeverBlockedByAList() {
        for n in ASN.shared.keys { XCTAssertEqual(FeedParser.read("{\"asn\":\(n)}").count, 0) }
        XCTAssertTrue(ASN.shared.keys.allSatisfy(ASN.isPublic))
    }

    func testListsThatBlockTooMuchAreRefused() {
        let half = CIDRSet((1...9).map { CIDR("\($0 + 20).0.0.0/8")! })
        XCTAssertEqual(half.v4Count, 9 << 24)
        if case .accept = FeedSanity.check(newCount: 9, previousCount: nil, set: half) {
            XCTFail("accepted")
        }
        XCTAssertEqual(FeedSanity.check(newCount: 9, previousCount: nil, set: CIDRSet([CIDR("5.0.0.0/12")!])), .accept)
        XCTAssertEqual(CIDRSet([CIDR("0.0.0.0/0")!, CIDR("2a00::/16")!]).v4Count, 1 << 32)
    }

    func testListsThatBlockMostOfIPv6AreRefused() {
        XCTAssertTrue(FeedSanity.coversTooMuch(CIDRSet([CIDR("2a00::/16")!])))
        XCTAssertFalse(
            FeedSanity.coversTooMuch(CIDRSet((0..<1000).map { CIDR("2a0a:\(String($0, radix: 16))::/32")! })))
        XCTAssertEqual(CIDRSet([CIDR("2a00::/31")!, CIDR("2b00::/33")!]).v6Blocks, 2.5)
    }

    func testLinksMustLeadToAPublicWebsite() {
        for bad in [
            "http://example.com/x", "https://u:p@example.com/", "https://u@example.com/", "file:///etc/passwd",
            "https://localhost/", "https://localhost./", "https://a.localhost/", "https://a.local./",
            "https://printer/",
            "https://router.lan/", "https://router.home.arpa/", "https://metadata.google.internal/",
            "https://127.0.0.1/", "https://127.1/", "https://2130706433/", "https://0x7f.0.0.1/", "https://0x7f000001/",
            "https://017700000001/", "https://0177.0.0.1/", "https://1.2.3.4.5/", "https://10.0.0.1./",
            "https://169.254.169.254/latest", "https://100.100.100.200/", "https://[::1]/", "https://[::]/",
            "https://[::ffff:127.0.0.1]/", "https://[::ffff:7f00:1]/", "https://[fe80::1%25en0]/", "https://[fd00::1]/",
            "https://[64:ff9b::7f00:1]/", "https://%31%32%37.0.0.1/",
            "https://example.com:22/", "https://example.com:8443/", "https://a..com/", "https:///x", "https://", "",
            "https://example.com\n.evil/", "https://example.com\0/",
            "https://" + String(repeating: "a", count: 600) + ".com/",
        ] { XCTAssertThrowsError(try ListSource.checkedURL(bad), bad) }
        for good in [
            "https://example.com/list.txt", "HTTPS://Example.com:443/x?y=1", "https://xn--bcher-kva.example/",
            "https://1.1.1.1/x", "https://[2606:4700::1111]/", "https://a_b.example.co.uk/", "https://3com.com/",
        ] { XCTAssertNoThrow(try ListSource.checkedURL(good), good) }
        for feed in FeedCatalog.builtIn { XCTAssertNoThrow(try feed.validated(), feed.id) }
        XCTAssertNoThrow(try ListSource.checkedURL(FeedCatalog.networkTableURL))
        XCTAssertTrue(ListSource.isPublic(IPAddress("64:ff9b::808:808")!))
        XCTAssertFalse(ListSource.isPublic(IPAddress("64:ff9b::a00:1")!))
    }

    func testASavedListThatIsNoLongerValidDoesNotLoseTheRest() throws {
        var c = Config()
        c.rules = [Rule(action: .block, target: .domain("example.com"))]
        c.settings.customFeeds = [FeedSource(id: "x", name: "", url: "https://127.1/", info: "")]
        c.settings.enabledFeeds = ["x", "feodo", "gone"]
        XCTAssertThrowsError(try c.validated())
        c.settings.dropInvalidLists()
        XCTAssertEqual(try c.validated().settings.enabledFeeds, ["feodo"])
        XCTAssertEqual(c.rules.count, 1)
    }

    func testOnlyOrdinaryFilesOfLimitedSize() throws {
        let dir = NSTemporaryDirectory() + "informant-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let file = dir + "/a b.txt"
        try Data("1.2.3.4".utf8).write(to: URL(fileURLWithPath: file))
        XCTAssertEqual(try ListSource.readFile(file), Data("1.2.3.4".utf8))
        XCTAssertNoThrow(try ListSource.readFile(file, limit: 7))
        XCTAssertThrowsError(try ListSource.readFile(file, limit: 6))
        XCTAssertEqual(mkfifo(dir + "/pipe", 0o600), 0)
        for bad in [dir, dir + "/pipe", dir + "/missing", "/dev/zero", "/dev/null"] {
            XCTAssertThrowsError(try ListSource.readFile(bad), bad)
        }
    }

    func testEncodings() {
        let text = "ip\r\n45.9.148.1\r\n45.9.148.2\r\n"
        for e in [String.Encoding.utf16, .utf16LittleEndian, .utf8] {
            var d = text.data(using: e)!
            if e == .utf16LittleEndian { d = Data([0xff, 0xfe]) + d }
            if e == .utf8 { d = Data([0xef, 0xbb, 0xbf]) + Data(text.dropFirst(4).utf8) }
            XCTAssertEqual(FeedParser.read(d).entries.count, 2)
        }
    }

    /// Random and damaged input: no crash, and nothing unusable gets through.
    func testFuzz() {
        var rng = SystemRandomNumberGenerator()
        let pieces = [
            "1.2.3.4", "45.9.148.0/24", "5.5.5.1-5.5.9.9", "AS24940", "AS13335", "asn", ":", "\"", "{", "}", "[.]",
            "[:]", "[",
            "]", "\n", "\r\n", "#", ";", ",", " ", "\t", "<html>", "<script>", "</script>", "<!--", "-->", "<", ">",
            "https://",
            "::", "2a00:1::/32", "::ffff:1.2.3.4", "/", "-", ".", "0.0.0.0/0", "::/0", "10.0.0.1", "999.1.1.1",
            "1.2.3.4:443",
            "\u{301}", "\u{feff}", "\0", "4294967296", "AS4294967296", String(repeating: "9", count: 97), "é", "/129",
            " # ", "until ", "2027-01-31", "evil.example", "evil[.]example", "hxxp://", "domain",
            "domain-name:value = ", "@", "||", "^", "*.",
            "0.0.0.0 ",
            "/33",
        ]
        for _ in 0..<4000 {
            var bytes = (0..<Int.random(in: 0...40, using: &rng)).flatMap { _ in
                Array(pieces.randomElement(using: &rng)!.utf8)
            }
            for _ in 0..<Int.random(in: 0...3, using: &rng) where !bytes.isEmpty {
                bytes[Int.random(in: 0..<bytes.count, using: &rng)] = .random(in: 0...255, using: &rng)
            }
            let r = FeedParser.read(Data(bytes))
            XCTAssertTrue(r.entries.allSatisfy(FeedParser.isUsable))
            XCTAssertTrue(r.asns.allSatisfy { ASN.isPublic($0) && ASN.shared[$0] == nil })
            XCTAssertTrue(r.domains.allSatisfy { Domain.normalize($0) == $0 && Domain.isListable($0) })
            var clean = r
            clean.rejected = 0
            XCTAssertEqual(FeedParser.parse(r.text), clean)
            _ = ASNRanges.parse(String(decoding: bytes, as: UTF8.self))
            var s = ASNTableScanner(wanted: [24940])
            bytes.withUnsafeBufferPointer { s.consume($0) }
            _ = s.finish()
        }
    }

    /// The worst files that fit the size limit must not keep the Mac busy.
    func testHostileFilesAreReadInLinearTime() {
        let start = Date()
        for s in [
            "a", "1", "a.b,", "a.example,domain\n", "{", "{\"domain\",", "a[.]", "0.0.0.0 a.b ", "-", ":", "a://", "<",
            "<!--", "<a>", "[.]", "\r\n", "\u{301}", "5.0.0.1-5.255.255.254\n",
            "::1-ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe\n",
        ] {
            for prefix in ["", "<html>"] {
                _ = FeedParser.read(prefix + String(repeating: s, count: 200_000 / s.utf8.count))
            }
        }
        XCTAssertLessThan(-start.timeIntervalSinceNow, 20)
    }

    // MARK: The network table

    private let table = """
        1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET
        5.9.0.0\t5.9.255.255\t24940\tDE\tHETZNER-AS Hetzner Online GmbH
        5.10.0.0\t5.10.2.255\t24940\tDE\tHETZNER-AS Hetzner Online GmbH
        10.0.0.0\t10.0.0.255\t24940\tDE\tHETZNER-AS Hetzner Online GmbH
        bad\t5.10.2.255\t24940\tDE\tX
        6.0.0.0\t6.0.0.255\t249400\tDE\tOther
        2a01:4f8::\t2a01:4f8:ffff:ffff:ffff:ffff:ffff:ffff\t24940\tDE\tHETZNER-AS
        """

    private func scan(_ text: String, _ wanted: Set<UInt32>, pieces: Int) -> [UInt32: ASNetwork] {
        var s = ASNTableScanner(wanted: wanted)
        let bytes = Array(text.utf8)
        for i in stride(from: 0, to: bytes.count, by: pieces) {
            Array(bytes[i..<min(i + pieces, bytes.count)]).withUnsafeBufferPointer { s.consume($0) }
        }
        return s.finish()
    }

    func testScannerFindsOnlyWantedNetworksHoweverTheDataIsCut() {
        for pieces in [1, 2, 7, 64, 10_000] {
            let found = scan(table, [24940, 999], pieces: pieces)
            XCTAssertEqual(Set(found.keys), [24940, 999])
            XCTAssertEqual(found[999], ASNetwork(name: "", cidrs: []), "asked for but not announced")
            XCTAssertEqual(found[24940]?.name, "HETZNER-AS Hetzner Online GmbH")
            XCTAssertEqual(
                found[24940]?.cidrs.map(\.description),
                ["5.9.0.0/16", "5.10.0.0/23", "5.10.2.0/24", "10.0.0.0/24", "2a01:4f8::/32"])
        }
    }

    func testScannerSurvivesGarbage() {
        XCTAssertTrue(scan(String(repeating: "x", count: 100_000), [1], pieces: 999)[1]!.cidrs.isEmpty)
        XCTAssertTrue(scan("\t\t\t\t\n\n\t\t99999999999999999999999\t\t\n", [1], pieces: 3)[1]!.cidrs.isEmpty)
    }

    func testRangesFileRoundTripAndChecks() throws {
        let text = ASNRanges.text(scan(table, [24940, 999], pieces: 50))
        let back = try XCTUnwrap(ASNRanges.parse(text, wanted: [24940, 999]))
        XCTAssertEqual(Set(back.keys), [24940, 999])
        XCTAssertFalse(back[24940]!.cidrs.contains(CIDR("10.0.0.0/24")!), "reserved ranges are dropped")
        XCTAssertEqual(ASNRanges.text(back), text)
        XCTAssertNil(ASNRanges.parse(text, wanted: [999]), "a network nobody asked for")
        for bad in [
            "5.5.5.0/24", "AS1 a\nnope", "AS1 a\n10.0.0.0/8", "AS1 a\n0.0.0.0/0", "AS1\nAS1", "AS1\nAS2\nAS1", "ASx",
        ] {
            XCTAssertNil(ASNRanges.parse(bad), bad)
        }
    }

    // MARK: Settings and policy

    func testSettings() throws {
        var s = Settings()
        XCTAssertFalse(String(decoding: try IPC.encode(s), as: UTF8.self).contains("blockedNetworks"))
        s.blockedASNs = [24940, 5, 24940]
        XCTAssertEqual(try s.validated().blockedASNs, [5, 24940])
        s.blockedASNs = [64512]
        XCTAssertThrowsError(try s.validated())
        s.blockedASNs = (1...101).map { UInt32($0) }
        XCTAssertThrowsError(try s.validated())
        s = Settings()
        let feed = FeedSource(importedAs: "Mine\u{202e}", info: "")
        s.customFeeds = [feed]
        s.enabledFeeds = [feed.id]
        let v = try IPC.decode(Settings.self, from: IPC.encode(s)).validated()
        XCTAssertTrue(v.customFeeds[0].isImported)
        XCTAssertEqual(v.customFeeds[0].name, "Mine")
        s.customFeeds = [FeedSource(id: "x", name: "", url: "", info: "")]
        s.enabledFeeds = []
        XCTAssertThrowsError(try s.validated(), "only an imported list may have no link")
        XCTAssertTrue(DaemonRequest.importList(name: "", text: "", use: .block).requiresAuthorization)
    }

    func testBlockedNetworkAndPrecedence() {
        var c = Config()
        c.settings.blockedASNs = [24940]
        c.settings.enabledFeeds = ["c2intel"]
        c.rules = [Rule(action: .allow, target: .network(CIDR("5.9.1.1")!))]
        let p = PolicyInputs(
            config: c, networkSets: [24940: CIDRSet([CIDR("5.9.0.0/16")!]), 7: CIDRSet([CIDR("7.7.7.0/24")!])],
            feedSets: ["c2intel": CIDRSet([CIDR("5.9.2.2")!, CIDR("6.6.6.6")!])]
        ).build()
        func verdict(_ ip: String) -> Verdict { p.evaluate(ip: IPAddress(ip)!, port: 443, proto: .tcp) }
        XCTAssertEqual(verdict("5.9.2.2"), Verdict(allowed: false, reason: .network(24940)))
        XCTAssertEqual(verdict("6.6.6.6"), Verdict(allowed: false, reason: .feed("c2intel")))
        XCTAssertTrue(verdict("5.9.1.1").allowed, "the user's own allow rule wins")
        XCTAssertTrue(verdict("7.7.7.7").allowed, "a network that is no longer blocked")
        XCTAssertEqual(p.tables()[PFCompiler.Table.networks]?.map(\.description), ["5.9.0.0/16"])
        let rules = PFCompiler.rules(for: p)
        XCTAssertTrue(rules.contains("block drop out quick to <inf_networks>"))
        XCTAssertTrue(rules.contains("block drop in quick from <inf_networks>"))
        XCTAssertEqual(p.listTables(limit: 1).dropped, 2, "lists are trimmed before networks")
        XCTAssertEqual(p.listTables(limit: 1).tables[PFCompiler.Table.networks]?.count, 1)
    }
}
