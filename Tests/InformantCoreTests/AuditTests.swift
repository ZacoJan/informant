import Foundation
@testable import InformantCore
import XCTest

/// Tests for security-relevant behaviour.
final class AuditTests: XCTestCase {
    // MARK: Buffers

    func testRingKeepsNewestInOrder() {
        var r = Ring<Int>(capacity: 3)
        XCTAssertEqual(r.elements, [])
        for i in 1...2 { r.append(i) }
        XCTAssertEqual(r.elements, [1, 2])
        for i in 3...7 { r.append(i) }
        XCTAssertEqual(r.elements, [5, 6, 7])
        XCTAssertEqual(r.count, 3)
        var tiny = Ring<Int>(capacity: 0)
        tiny.append(1)
        tiny.append(2)
        XCTAssertEqual(tiny.elements, [2])
    }

    func testLatestReportPerFlow() {
        let app = AppInfo(identity: "x", displayName: "x", path: "", teamID: nil, signed: false, pid: 1)
        func ev(_ id: UInt64, _ state: FlowState) -> FlowEvent {
            FlowEvent(
                id: id, time: Date(timeIntervalSince1970: 0), app: app, proto: .tcp, localPort: 1,
                remote: IPAddress("192.0.2.1")!, remotePort: 443, hostname: nil, country: nil, state: state,
                bytesIn: 0, bytesOut: 0, verdict: Verdict(allowed: true, reason: .defaultAllow))
        }
        let events = [ev(1, .connecting), ev(2, .connecting), ev(1, .established), ev(3, .connecting), ev(2, .closed)]
        let latest = FlowEvent.latestPerFlow(events)
        XCTAssertEqual(latest.map(\.id), [1, 3, 2])
        XCTAssertEqual(latest.map(\.state), [.established, .connecting, .closed])
        XCTAssertEqual(FlowEvent.latestPerFlow([]), [])

        // Client-side merge: newest first, no duplicates, updates in place, capped.
        let current = FlowEvent.merge([], [ev(1, .connecting), ev(2, .connecting)], limit: 10)
        XCTAssertEqual(current.map(\.id), [2, 1])
        let merged = FlowEvent.merge(
            current, [ev(1, .established), ev(3, .connecting), ev(3, .established), ev(4, .closed)], limit: 10)
        XCTAssertEqual(merged.map(\.id), [4, 3, 2, 1])
        XCTAssertEqual(merged.map(\.state), [.closed, .established, .connecting, .established])
        XCTAssertEqual(FlowEvent.merge(merged, [ev(5, .connecting)], limit: 3).map(\.id), [5, 4, 3])
        XCTAssertEqual(FlowEvent.merge(merged, [], limit: -1), [])
    }

    func testProcessNamesCannotDisguiseThemselves() {
        XCTAssertEqual(AppInfo.cleanName("curl"), "curl")
        XCTAssertEqual(AppInfo.cleanName("evil\u{202E}gpj.exe"), "evilgpj.exe")
        XCTAssertEqual(AppInfo.cleanName("a\u{2066}b\u{2069}c\u{200F}d"), "abcd")
        XCTAssertEqual(AppInfo.cleanName("line\nbreak\u{0}\u{7f}\u{85}"), "linebreak")
        XCTAssertEqual(AppInfo.cleanName(String(repeating: "x", count: 100)).count, 32)
        XCTAssertEqual(AppInfo.cleanName(String(repeating: "x", count: 100), limit: 64).count, 64)
        XCTAssertEqual(AppInfo.cleanName("Café 🚀"), "Café 🚀")
        XCTAssertEqual(AppInfo.cleanName("x", limit: -1), "")
        XCTAssertEqual(AppInfo.cleanName("Safari\u{2028}Signed by Apple"), "SafariSigned by Apple")
        XCTAssertEqual(AppInfo.cleanName("\u{200B}\u{2060}\u{FEFF}\u{3164}\u{061C}\u{AD}\u{E0041}\u{2800}"), "")
        XCTAssertEqual(AppInfo.cleanName("e" + String(repeating: "\u{301}", count: 60)).unicodeScalars.count, 3)
        XCTAssertEqual(AppInfo.cleanName("a\u{2003}b"), "a b")
        XCTAssertTrue(AppInfo.isValidIdentity("path:/Users/me/👩\u{200D}💻/tool"))
        XCTAssertFalse(AppInfo.isValidIdentity("path:/a\u{202E}b"))
    }

    func testPromptsShowWhereAProgramReallyComesFrom() {
        func app(_ id: String, _ path: String, _ team: String?, _ signed: Bool) -> String {
            AppInfo(identity: id, displayName: "Google Chrome", path: path, teamID: team, signed: signed, pid: 1).origin
        }
        XCTAssertEqual(
            app("ABCDE12345:org.python.python", "/tmp/Google Chrome.app/x", "ABCDE12345", true),
            "Signed · Team ABCDE12345 · org.python.python")
        XCTAssertEqual(app("apple:com.apple.curl", "/usr/bin/curl", nil, true), "Signed by Apple · com.apple.curl")
        XCTAssertEqual(app("path:/tmp/a/x", "/tmp/a/x", nil, false), "Unsigned · /tmp/a/x")
    }

    func testImportWarnsAboutWhatOpensAlmostEverything() {
        func rule(_ t: RuleTarget, _ app: String? = nil, _ name: String? = nil) -> Rule {
            Rule(action: .allow, target: t, appIdentity: app, appName: name, appOnly: app != nil)
        }
        var b = Backup()
        b.rules = (1..<200).map { rule(.network(CIDR("\($0).0.0.0/9")!)) }
        XCTAssertEqual(b.warnings(), ["Together, its rules allow a large part of the internet."])
        b.rules = [
            rule(.domain("com")), rule(.any, "path:/Users/me/.cache/evil", "Safari"), rule(.domain("a.example")),
        ]
        XCTAssertEqual(
            b.warnings(),
            [
                "Allows every app to reach com.",
                "Allows Safari (path:/Users/me/.cache/evil) to reach \(RuleTarget.any).",
            ])
        var old = Settings()
        old.mode = .ask
        old.blockedCountries = ["RU"]
        b = Backup()
        b.settings = Settings()
        XCTAssertTrue(b.warnings(current: old).contains { $0.hasPrefix("Stops blocking 1 countries") })
        XCTAssertTrue(b.warnings(current: b.settings).isEmpty)
    }

    func testRecentKeysForgetsOldest() {
        var k = RecentKeys(capacity: 3)
        XCTAssertTrue(k.insert("a"))
        XCTAssertFalse(k.insert("a"))
        XCTAssertTrue(k.insert("b"))
        XCTAssertTrue(k.insert("c"))
        XCTAssertTrue(k.insert("d"))  // forgets "a"
        XCTAssertFalse(k.contains("a"))
        XCTAssertTrue(k.contains("b") && k.contains("c") && k.contains("d"))
        XCTAssertTrue(k.insert("a"))
        XCTAssertFalse(k.contains("b"))
        var r = Ring<Int>(capacity: 2)
        XCTAssertNil(r.oldest)
        r.append(1)
        XCTAssertEqual(r.oldest, 1)
        r.append(2)
        r.append(3)
        XCTAssertEqual(r.oldest, 2)
    }

    func testDNSCacheEvictsOldestAndUpdatesInPlace() {
        var c = DNSCache(capacity: 2)
        let a = IPAddress("192.0.2.1")!, b = IPAddress("192.0.2.2")!, d = IPAddress("192.0.2.3")!
        c.insert(ip: a, name: "a.test")
        c.insert(ip: b, name: "b.test")
        c.insert(ip: a, name: "a2.test")  // update, no eviction
        XCTAssertEqual(c.name(for: a), "a2.test")
        XCTAssertEqual(c.count, 2)
        c.insert(ip: d, name: "d.test")  // evicts a (oldest insertion)
        XCTAssertNil(c.name(for: a))
        XCTAssertEqual(c.name(for: b), "b.test")
        XCTAssertEqual(c.name(for: d), "d.test")
        XCTAssertEqual(Set(c.entries.map(\.1)), ["b.test", "d.test"])
        for i in 0..<1000 { c.insert(ip: IPAddress(v4: UInt32(i)), name: "n\(i)") }
        XCTAssertEqual(c.count, 2)
    }

    // MARK: pf output

    func testTablesLoadAtomicallyFromFiles() {
        let rules = PFCompiler.rules(
            for: PolicySnapshot(), tableDirectory: "/Library/Application Support/Informant/tables")
        for t in PFCompiler.Table.all {
            XCTAssertTrue(
                rules.contains("table <\(t)> persist file \"/Library/Application Support/Informant/tables/\(t).txt\""),
                t)
        }
        XCTAssertFalse(PFCompiler.rules(for: PolicySnapshot()).contains("file"))
    }

    func testPanicRulesHaveNoFilters() {
        var p = PolicySnapshot()
        p.panic = true
        p.enforcement = .failClosed
        let rules = PFCompiler.rules(for: p)
        // Only comments and table declarations: no pass or block rules at all.
        for line in rules.split(separator: "\n") {
            XCTAssertTrue(line.hasPrefix("#") || line.hasPrefix("table <"), String(line))
        }
    }

    func testEveryGeneratedRuleLineIsFromTheFixedGrammar() {
        var cfg = Config()
        cfg.settings.enforcement = .failClosed
        cfg.settings.allowVPNInterfaces = true
        let p = PolicyInputs(config: cfg, vpnInterfaces: ["utun3", "evil0; pass all", "ipsec0"]).build()
        let lines = PFCompiler.rules(for: p).split(separator: "\n")
        let allowedPrefixes = ["#", "table <inf_", "pass ", "block drop ", "anchor \"apps\""]
        for l in lines { XCTAssertTrue(allowedPrefixes.contains { l.hasPrefix($0) }, String(l)) }
        XCTAssertFalse(lines.contains { $0.contains("evil") })
        XCTAssertTrue(lines.contains("pass out quick on utun3 all no state"))
    }

    func testTableLimitTrimsFeedsThenCountriesButNeverRules() {
        var p = PolicySnapshot()
        p.blockRules = [(UUID(), CIDRSet((0..<10).map { CIDR(host: IPAddress(v4: 0x0b00_0000 + UInt32($0) * 4)) }))]
        p.countries = [("RU", CIDRSet((0..<20).map { CIDR(host: IPAddress(v4: 0x0c00_0000 + UInt32($0) * 4)) }))]
        p.feeds = [("feodo", CIDRSet((0..<30).map { CIDR(host: IPAddress(v4: 0x0d00_0000 + UInt32($0) * 4)) }))]
        let essentialCount = p.tables()[PFCompiler.Table.essential]!.count
        let full = p.tables(limit: .max)
        XCTAssertEqual(full.dropped, 0)

        let (t1, d1) = p.tables(limit: essentialCount + 10 + 20 + 5)
        XCTAssertEqual(d1, 25)
        XCTAssertEqual(t1[PFCompiler.Table.feeds]!.count, 5)
        XCTAssertEqual(t1[PFCompiler.Table.country]!.count, 20)

        let (t2, d2) = p.tables(limit: essentialCount + 10 + 3)
        XCTAssertEqual(d2, 47)
        XCTAssertEqual(t2[PFCompiler.Table.feeds]!.count, 0)
        XCTAssertEqual(t2[PFCompiler.Table.country]!.count, 3)
        XCTAssertEqual(t2[PFCompiler.Table.block]!.count, 10)

        let (t3, _) = p.tables(limit: 0)
        XCTAssertEqual(t3[PFCompiler.Table.block]!.count, 10, "explicit rules are never dropped")
    }

    func testEssentialPortsMatchThePFRules() {
        XCTAssertTrue(PolicySnapshot.isEssentialPort(123, proto: .udp, family: .v4))
        XCTAssertTrue(PolicySnapshot.isEssentialPort(123, proto: .udp, family: .v6))
        XCTAssertTrue(PolicySnapshot.isEssentialPort(67, proto: .udp, family: .v4))
        XCTAssertFalse(PolicySnapshot.isEssentialPort(67, proto: .udp, family: .v6))
        XCTAssertTrue(PolicySnapshot.isEssentialPort(547, proto: .udp, family: .v6))
        XCTAssertFalse(PolicySnapshot.isEssentialPort(547, proto: .udp, family: .v4))
        XCTAssertFalse(PolicySnapshot.isEssentialPort(123, proto: .tcp, family: .v4))
        // Fail-closed + feed-listed NTP server: the port exemption wins, as in pf.
        var p = PolicySnapshot()
        p.enforcement = .failClosed
        p.feeds = [("x", CIDRSet([CIDR("192.0.2.0/24")!]))]
        XCTAssertEqual(p.evaluate(ip: IPAddress("192.0.2.1")!, port: 123, proto: .udp).reason, .essential)
        XCTAssertEqual(p.evaluate(ip: IPAddress("192.0.2.1")!, port: 443, proto: .tcp).reason, .feed("x"))
    }

    // MARK: Network essentials

    func testHostileNetmasksCannotExemptLargeRanges() {
        func prefix(_ ip: String, _ mask: Int) -> Int {
            SpecialRanges.essentialSubnetPrefix(for: IPAddress(ip)!, netmaskPrefix: mask)
        }
        XCTAssertEqual(prefix("77.88.8.20", 1), 20)
        XCTAssertEqual(prefix("77.88.8.20", 24), 24)
        XCTAssertEqual(prefix("10.1.2.3", 1), 8)
        XCTAssertEqual(prefix("192.168.1.5", 24), 24)
        XCTAssertEqual(prefix("100.101.1.1", 10), 10)
        XCTAssertEqual(prefix("100.101.1.1", 4), 10)
        XCTAssertEqual(prefix("172.16.5.5", 8), 12)
        XCTAssertEqual(prefix("192.168.1.5", 8), 16)
        XCTAssertEqual(prefix("2a02:6b8::5", 16), 56)
        XCTAssertEqual(prefix("2a02:6b8::5", 64), 64)
        XCTAssertEqual(prefix("fd00::5", 8), 48)
        XCTAssertEqual(prefix("::ffff:77.88.8.20", 0), 20)
        XCTAssertEqual(prefix("8.8.8.8", 99), 32)
    }

    // MARK: Validation

    func testFeedURLsMustBePublicHTTPS() {
        func valid(_ url: String) -> Bool {
            (try? FeedSource(id: "x", name: "x", url: url, info: "").validated()) != nil
        }
        XCTAssertTrue(valid("https://example.com/list.txt"))
        XCTAssertTrue(valid("https://93.184.216.34/list.txt"))
        for bad in [
            "http://example.com/x", "https://user:pw@example.com/x", "https://localhost/x", "https://foo.localhost/x",
            "https://printer.local/x", "https://127.0.0.1/x", "https://10.0.0.5/x", "https://192.168.1.1/x",
            "https://169.254.169.254/latest", "https://[::1]/x", "https://[fd00::1]/x", "ftp://example.com/x",
            "https:///nohost", "file:///etc/passwd", "https://metadata.google.internal/x",
        ] {
            XCTAssertFalse(valid(bad), bad)
        }
        XCTAssertFalse(valid("https://example.com/" + String(repeating: "a", count: 600)))
        XCTAssertThrowsError(try FeedSource(id: "Bad_ID", name: "", url: "https://example.com", info: "").validated())
        XCTAssertThrowsError(try FeedSource(id: "", name: "", url: "https://example.com", info: "").validated())
        let long = try? FeedSource(
            id: "ok", name: String(repeating: "n", count: 100), url: "https://example.com",
            info: String(repeating: "i", count: 500)
        ).validated()
        XCTAssertEqual(long?.name.count, 64)
        XCTAssertEqual(long?.info.count, 200)
    }

    func testSettingsLimits() throws {
        var s = Settings()
        s.customFeeds = (0...Settings.maxCustomFeeds).map {
            FeedSource(id: "f\($0)", name: "", url: "https://example.com/\($0)", info: "")
        }
        XCTAssertThrowsError(try s.validated())
        s.customFeeds = [FeedSource(id: "feodo", name: "", url: "https://example.com", info: "")]
        XCTAssertThrowsError(try s.validated(), "custom feed may not shadow a built-in id")
        s.customFeeds = [
            FeedSource(id: "a", name: "", url: "https://example.com", info: ""),
            FeedSource(id: "a", name: "", url: "https://example.org", info: ""),
        ]
        XCTAssertThrowsError(try s.validated())
        s.customFeeds = [FeedSource(id: "mine", name: "", url: "https://example.com", info: "")]
        s.enabledFeeds = ["mine", "feodo", "mine"]
        s.vpnPresets = [.wireguard, .wireguard, .ipsec]
        let v = try s.validated()
        XCTAssertEqual(v.enabledFeeds, ["feodo", "mine"])
        XCTAssertEqual(v.vpnPresets, [.ipsec, .wireguard])
        XCTAssertEqual(v.allFeeds.count, FeedCatalog.builtIn.count + 1)
    }

    func testConfigLimits() throws {
        var c = Config()
        c.version = 2
        XCTAssertThrowsError(try c.validated())
        c.version = Config.currentVersion
        c.rules = (0...Config.maxRules).map { i in
            Rule(action: .block, target: .network(CIDR(host: IPAddress(v4: UInt32(i) + 0x0800_0000))))
        }
        XCTAssertThrowsError(try c.validated())
        c.rules = [Rule(action: .block, target: .domain("Example.COM."), note: String(repeating: "x", count: 300))]
        let v = try c.validated()
        XCTAssertEqual(v.rules[0].target, .domain("example.com"))
        XCTAssertEqual(v.rules[0].note?.count, 200)
        c.rules = [Rule(action: .block, target: .domain("bad domain"))]
        XCTAssertThrowsError(try c.validated())
        c.rules = [Rule(action: .allow, target: .network(CIDR("0.0.0.0/0")!))]
        XCTAssertNoThrow(try c.validated(), "allowing everything is allowed (it needs admin approval)")
        c.rules = [Rule(action: .block, target: .network(CIDR("0.0.0.0/0")!))]
        XCTAssertThrowsError(try c.validated(), "blocking the whole Internet is refused")
        c.rules = [Rule(action: .block, target: .domain("a.test"), appIdentity: String(repeating: "x", count: 2000))]
        XCTAssertThrowsError(try c.validated())
    }

    func testCorruptConfigJSONIsRejectedNotTrusted() {
        let bad = [
            #"{"version":1}"#,
            #"{"version":1,"settings":{},"rules":[{"id":"x"}],"failClosedConfirmed":false,"panic":false}"#,
            #"{"version":1,"settings":{"mode":"ask","enforcement":"failOpen","allowPrivateNetworks":true,"vpnPresets":[],"allowVPNInterfaces":false,"blockedCountries":[],"enabledFeeds":[],"customFeeds":[]},"rules":[{"id":"8D1C8B39-2B1B-4C55-9B83-3D3B5E7A2B11","action":"block","target":{"network":{"_0":"999.1.1.1/32"}},"created":0}],"failClosedConfirmed":false,"panic":false}"#,
            "",
            "[]",
        ]
        for json in bad {
            XCTAssertThrowsError(try IPC.decode(Config.self, from: Data(json.utf8)).validated(), json)
        }
        XCTAssertThrowsError(try IPC.decode(Config.self, from: Data(count: IPC.maxMessageSize + 1)))
    }

    // MARK: Prompts and rules

    func testPromptTargetsAndCoalescing() {
        let app = AppInfo(identity: "T:com.x", displayName: "X", path: "/x", teamID: "T", signed: true, pid: 1)
        let p = PromptRequest(
            app: app, remote: IPAddress("::ffff:192.0.2.7")!, remotePort: 443, proto: .tcp,
            hostname: "www.bbc.co.uk", country: "GB", held: false)
        XCTAssertEqual(p.target(for: .host), .domain("www.bbc.co.uk"))
        XCTAssertEqual(p.target(for: .domain), .domain("bbc.co.uk"))
        XCTAssertEqual(p.target(for: .ip), .network(CIDR(host: IPAddress("192.0.2.7")!)))
        XCTAssertNil(p.target(for: .country))
        XCTAssertEqual(p.coalescingKey, "T:com.x|bbc.co.uk")
        var bare = p
        bare.hostname = nil
        XCTAssertEqual(bare.target(for: .host), .network(CIDR(host: IPAddress("192.0.2.7")!)))
        XCTAssertEqual(bare.target(for: .domain), .network(CIDR(host: IPAddress("192.0.2.7")!)))
        XCTAssertEqual(bare.coalescingKey, "T:com.x|::ffff:192.0.2.7")
    }

    func testRuleMatching() {
        let r = Rule(action: .block, target: .domain("example.com"))
        XCTAssertTrue(r.matches(ip: IPAddress("192.0.2.1")!, hostname: "api.example.com"))
        XCTAssertFalse(r.matches(ip: IPAddress("192.0.2.1")!, hostname: "notexample.com"))
        XCTAssertFalse(r.matches(ip: IPAddress("192.0.2.1")!, hostname: nil))
        let n = Rule(action: .block, target: .network(CIDR("192.0.2.0/24")!))
        XCTAssertTrue(n.matches(ip: IPAddress("::ffff:192.0.2.9")!, hostname: nil))
        XCTAssertFalse(n.matches(ip: IPAddress("198.51.100.1")!, hostname: "x"))
        XCTAssertEqual(RuleTarget.network(CIDR("192.0.2.1/32")!).description, "192.0.2.1")
        XCTAssertEqual(RuleTarget.network(CIDR("192.0.2.0/24")!).description, "192.0.2.0/24")
    }

    func testEveryVerdictHasALabel() {
        let reasons: [VerdictReason] = [
            .loopback, .essential, .allowRule(UUID()), .appRule(UUID()), .temporaryAllow, .blockRule(UUID()),
            .country("RU"), .feed("feodo"), .vpnPreset, .vpnInterface, .panic,
            .defaultAllow, .defaultBlock,
        ]
        XCTAssertEqual(Set(reasons.map(\.label)).count, reasons.count)
        for preset in VPNPreset.allCases {
            XCTAssertFalse(preset.ports.isEmpty)
            for port in preset.ports { XCTAssertTrue(preset.title.contains(String(port.port)), preset.title) }
        }
    }

    func testDomainHelpers() {
        XCTAssertEqual(Domain.normalize("WWW.Example.COM."), "www.example.com")
        XCTAssertEqual(Domain.normalize("_dmarc.example.com"), "_dmarc.example.com")
        for bad in [
            "", ".", "a..b", "-a.com", "a-.com", "ex ample.com", "exämple.com", "1.2.3.4",
            String(repeating: "a", count: 64) + ".com", String(repeating: "a.", count: 127) + "com",
        ] {
            XCTAssertNil(Domain.normalize(bad), bad)
        }
        XCTAssertEqual(Domain.registrable("a.b.example.com"), "example.com")
        XCTAssertEqual(Domain.registrable("www.bbc.co.uk"), "bbc.co.uk")
        XCTAssertEqual(Domain.registrable("example.com"), "example.com")
        XCTAssertEqual(Domain.registrable("localhost"), "localhost")
        XCTAssertTrue(Domain.matches(host: "example.com", domain: "example.com"))
        XCTAssertFalse(Domain.matches(host: "badexample.com", domain: "example.com"))
    }

    // MARK: Arithmetic

    func testU128() {
        let x = U128(hi: 0x1, lo: 0x8000_0000_0000_0000)
        XCTAssertEqual(x << 1, U128(hi: 0x3, lo: 0))
        XCTAssertEqual(x >> 64, U128(lo: 1))
        XCTAssertEqual(x >> 1, U128(hi: 0, lo: 0xC000_0000_0000_0000))
        XCTAssertEqual(x << 0, x)
        XCTAssertEqual(x << 128, .zero)
        XCTAssertEqual(x >> 200, .zero)
        XCTAssertEqual(U128(lo: 1) << 100, U128(hi: 1 << 36, lo: 0))
        XCTAssertEqual(U128.zero &- .one, .max)
        XCTAssertEqual(U128.max &+ .one, .zero)
        XCTAssertEqual(U128.lowMask(0), .zero)
        XCTAssertEqual(U128.lowMask(64), U128(lo: .max))
        XCTAssertEqual(U128.lowMask(128), .max)
        XCTAssertEqual(U128(hi: 1, lo: 0).trailingZeroBitCount, 64)
        XCTAssertEqual(U128.zero.trailingZeroBitCount, 128)
        XCTAssertTrue(U128(lo: 0x8000_0000).bit(0, width: 32))
        XCTAssertFalse(U128(lo: 0x8000_0000).bit(1, width: 32))
        XCTAssertTrue(U128(lo: 1) < U128(hi: 1, lo: 0))
        XCTAssertEqual(~U128.zero, .max)
    }

    func testCIDREdges() {
        let all4 = CIDR("0.0.0.0/0")!
        XCTAssertTrue(all4.contains(IPAddress("255.255.255.255")!))
        XCTAssertFalse(all4.contains(IPAddress("::1")!))
        XCTAssertEqual(CIDRSet([all4]).cidrs, [all4])
        let all6 = CIDR("::/0")!
        XCTAssertEqual(CIDRSet([all6]).cidrs, [all6])
        XCTAssertEqual(CIDR("192.0.2.77/24")?.description, "192.0.2.0/24")
        for bad in ["192.0.2.0/33", "::/129", "192.0.2.0/", "192.0.2.0/-1", "192.0.2.0/1/2", "/24", "192.0.2.0/0024"] {
            XCTAssertNil(CIDR(bad), bad)
        }
        XCTAssertTrue(CIDR("192.0.2.0/24")!.overlaps(CIDR("192.0.2.128/25")!))
        XCTAssertFalse(CIDR("192.0.2.0/25")!.overlaps(CIDR("192.0.2.128/25")!))
        XCTAssertTrue(CIDR("192.0.2.0/24")!.contains(CIDR("192.0.2.128/25")!))
        // Adjacent ranges merge; the top of the address space does not overflow.
        let s = CIDRSet([CIDR("255.255.255.254/32")!, CIDR("255.255.255.255/32")!, CIDR("255.255.255.0/25")!])
        XCTAssertEqual(s.cidrs.map(\.description), ["255.255.255.0/25", "255.255.255.254/31"])
        XCTAssertFalse(CIDRSet().overlaps(all4))
        XCTAssertTrue(CIDRSet([CIDR("10.0.0.0/8")!]).overlaps(CIDR("10.1.0.0/16")!))
        // Random sets: cover() must reproduce exactly the same membership.
        var rng = SystemRandomNumberGenerator()
        for _ in 0..<50 {
            let cidrs = (0..<20).map { _ in
                CIDR(
                    address: IPAddress(v4: .random(in: 0...UInt32.max, using: &rng)),
                    prefix: Int.random(in: 8...32, using: &rng))!
            }
            let set = CIDRSet(cidrs)
            let again = CIDRSet(set.cidrs)
            XCTAssertEqual(set, again)
            for _ in 0..<200 {
                let ip = IPAddress(v4: .random(in: 0...UInt32.max, using: &rng))
                XCTAssertEqual(set.contains(ip), cidrs.contains { $0.contains(ip) })
            }
        }
    }

    func testOrderingAndEmptiness() {
        XCTAssertLessThan(IPAddress("10.0.0.1")!, IPAddress("10.0.0.2")!)
        XCTAssertLessThan(IPAddress("255.255.255.255")!, IPAddress("::")!, "IPv4 sorts before IPv6")
        XCTAssertLessThan(CIDR("10.0.0.0/8")!, CIDR("10.0.0.0/16")!)
        XCTAssertLessThan(CIDR("10.0.0.0/16")!, CIDR("11.0.0.0/8")!)
        XCTAssertTrue(IPAddress("0.0.0.0")!.isUnspecified)
        XCTAssertTrue(IPAddress("::")!.isUnspecified)
        XCTAssertFalse(IPAddress("::1")!.isUnspecified)
        XCTAssertTrue(CIDRSet().isEmpty)
        XCTAssertFalse(CIDRSet([CIDR("::1/128")!]).isEmpty)
        XCTAssertNil(IPAddress(bytes: [1, 2, 3]))
        XCTAssertNil(IPAddress(bytes: [UInt8](repeating: 0, count: 5)))
        XCTAssertThrowsError(try JSONDecoder().decode([IPAddress].self, from: Data(#"["1.2.3"]"#.utf8)))
        XCTAssertThrowsError(try JSONDecoder().decode([CIDR].self, from: Data(#"["1.2.3.4/33"]"#.utf8)))
        XCTAssertEqual(
            try JSONDecoder().decode([CIDR].self, from: Data(#"["1.2.3.4/24"]"#.utf8)), [CIDR("1.2.3.0/24")!])
    }

    func testSnapshotRoundTrip() throws {
        let app = AppInfo(
            identity: "apple:com.apple.curl", displayName: "curl", path: "/usr/bin/curl", teamID: nil, signed: true,
            pid: 7)
        let flow = FlowEvent(
            id: 3, time: Date(timeIntervalSince1970: 1_700_000_000), app: app, proto: .udp, localPort: 5000,
            remote: IPAddress("2001:db8::7")!, remotePort: 443, hostname: "x.test", country: "NL",
            state: .established, bytesIn: 10, bytesOut: 20, verdict: Verdict(allowed: false, reason: .country("NL")))
        let status = DaemonStatus(
            version: "1", monitor: "m", pfActive: true, pfError: "e",
            failClosedRevertDeadline: Date(timeIntervalSince1970: 5),
            dnsHelperRunning: true, droppedEvents: 1, countryEntries: 2, feedEntries: 3, dnsNames: 4,
            dnsHelperRestarts: 5, pfRepairs: 6, trackedFlows: 7)
        let prompt = PromptRequest(
            app: app, remote: IPAddress("192.0.2.1")!, remotePort: 80, proto: .tcp, hostname: nil, country: nil,
            held: true)
        let snap = DaemonSnapshot(
            status: status, config: Config(), prompts: [prompt], flows: [flow],
            feeds: [FeedStatus(id: "feodo", lastUpdated: nil, entries: 9, error: "x")])
        let back = try IPC.decode(DaemonResponse.self, from: IPC.encode(DaemonResponse.snapshot(snap)))
        guard case .snapshot(let s) = back else { return XCTFail("not a snapshot") }
        XCTAssertEqual(s.status, status)
        XCTAssertEqual(s.flows, [flow])
        // Dates travel as whole seconds, so compare everything else.
        XCTAssertEqual(s.prompts.map(\.id), [prompt.id])
        XCTAssertEqual(s.prompts.map(\.app), [app])
        XCTAssertEqual(s.prompts.map(\.remote), [prompt.remote])
        XCTAssertEqual(s.prompts.map(\.held), [true])
        XCTAssertEqual(s.prompts[0].created.timeIntervalSince(prompt.created), 0, accuracy: 1)
        XCTAssertEqual(s.feeds, snap.feeds)
        XCTAssertEqual(s.config, Config())
        for event in [
            DaemonEvent.flows([flow]), .prompt(prompt), .promptResolved(prompt.id), .status(status), .config(Config()),
            .feeds(snap.feeds),
        ] {
            XCTAssertNoThrow(try IPC.decode(DaemonEvent.self, from: IPC.encode(event)))
        }
    }

    func testAnAppWithManyConnectionsCannotPushOutOtherAppRules() {
        func o(_ app: String, _ port: Int, _ exceptions: Int = 0) -> AppOverride {
            AppOverride(
                allowed: false, proto: .udp, localPort: UInt16(port), remote: nil, remotePort: 0,
                exceptions: (0..<exceptions).map { CIDR("198.51.100.\($0)")! }, app: app)
        }
        let flood = (1024..<11_000).map { o("flood", $0, 64) } + [o("other", 60_000, 3)]
        let (kept, dropped) = PFCompiler.fitting(flood)
        XCTAssertEqual(kept.count, PFCompiler.maxOverrides)
        XCTAssertTrue(kept.contains(o("other", 60_000, 3)), "a small app keeps everything")
        XCTAssertEqual(dropped, ["flood": flood.count - PFCompiler.maxOverrides])
        let text = PFCompiler.appRules(kept)
        XCTAssertLessThanOrEqual(text.split(separator: "\n").count, PFCompiler.maxAppRules)
        XCTAssertTrue(text.contains("block drop out quick proto udp from any port = 1024 to any"), "blocks stay")
        let few = PFCompiler.fitting([o("a", 2000, 64)])
        XCTAssertEqual(few.kept.first?.exceptions.count, 64)
        XCTAssertTrue(few.dropped.isEmpty)
    }

    func testListsCannotBlockWholeSharedNetworks() {
        let text = "17.0.0.0/8\n104.16.0.0/12 # note\n140.82.121.3\n45.9.148.0/24\n2606:4700::/32\n"
        let list = FeedParser.parse(text).forBlocking()
        XCTAssertEqual(list.entries, [CIDR("140.82.121.3")!, CIDR("45.9.148.0/24")!])
        XCTAssertEqual(list.rejected, 3)
        XCTAssertTrue(list.notes.isEmpty)
        // The same in many small pieces.
        let pieces = (0..<256).map { "17.1.\($0).0/24" }.joined(separator: "\n") + "\n17.2.3.4\n"
        XCTAssertEqual(FeedParser.parse(pieces).forBlocking().entries, [CIDR("17.2.3.4")!])
        XCTAssertEqual(FeedParser.parse("17.1.2.0/24\n").forBlocking().entries.count, 1)
        XCTAssertEqual(FeedParser.parse(text).entries.count, 5, "allow lists are not limited")
    }

    func testListsCannotBlockSharedNetworksInDisguise() {
        func left(_ s: [String]) -> CIDRSet {
            FeedSanity.withoutShared(CIDRSet(FeedParser.parse(s.joined(separator: "\n")).forBlocking().entries))
        }
        let v6 = left(["2606:4700::/56", "2606:4700:0:0:8000::/65", "2606:4700:4700::/64", "2606:4700::5"])
        XCTAssertTrue(v6.contains(IPAddress("2606:4700::5")!), "one server is fine")
        XCTAssertFalse(v6.contains(IPAddress("2606:4700::6810:84e5")!))
        let singles = left((0..<65536).map { "151.101.\($0 >> 8).\($0 & 255)" } + ["45.9.148.1"])
        XCTAssertEqual(singles.cidrs, [CIDR("45.9.148.1")!])
        // As from a network number.
        let network = CIDRSet([CIDR("151.101.0.0/16")!, CIDR("151.102.0.0/24")!, CIDR("151.100.255.0/24")!])
        XCTAssertEqual(
            FeedSanity.withoutShared(network).cidrs.map(\.description), ["151.100.255.0/24", "151.102.0.0/24"])
        XCTAssertTrue(FeedSanity.isTooLargeForANetwork(CIDRSet((32..<64).map { CIDR("\($0).0.0.0/8")! })))
    }

    func testSplittingSets() {
        var rng = SystemRandomNumberGenerator()
        for _ in 0..<300 {
            func set() -> CIDRSet {
                CIDRSet(
                    (0..<Int.random(in: 0...8, using: &rng)).map { _ in
                        CIDR(
                            address: IPAddress(v4: UInt32.random(in: 0...255, using: &rng)),
                            prefix: Int.random(in: 24...32, using: &rng))!
                    })
            }
            let a = set(), b = set()
            let (common, rest) = a.split(by: b)
            for i in 0..<UInt32(256) {
                let ip = IPAddress(v4: i)
                XCTAssertEqual(common.contains(ip), a.contains(ip) && b.contains(ip))
                XCTAssertEqual(rest.contains(ip), a.contains(ip) && !b.contains(ip))
            }
        }
    }

    func testANetworkNameCannotSpoilTheTable() {
        let t = ASNRanges.parse("AS3356 x\n4.0.0.0/9\n")
        XCTAssertEqual(t?[3356]?.name, "x")
        XCTAssertNotNil(ASNRanges.parse("AS3356 \u{301}x\n4.0.0.0/9\n"))
        XCTAssertEqual(ASNRanges.parse("AS3356\n")?[3356]?.name, "")
    }

    func testBlockRulesWorkBothWays() {
        let rules = PFCompiler.rules(for: PolicySnapshot())
        XCTAssertTrue(rules.contains("block drop in quick from <inf_block>"))
        XCTAssertFalse(PFCompiler.blocksByDefault(rules))
        var closed = PolicySnapshot()
        closed.enforcement = .failClosed
        XCTAssertTrue(PFCompiler.blocksByDefault(PFCompiler.rules(for: closed)))
    }

    func testHelperLinesCannotSmuggleFields() {
        XCTAssertNil(HelperProtocol.parseDNSLine("A 192.0.2.1 60 9.9.9.9 example.com extra"))
        XCTAssertNil(HelperProtocol.parseDNSLine("A 192.0.2.1  60 9.9.9.9 example.com"))
        XCTAssertNil(HelperProtocol.parseDNSLine("A 192.0.2.1 99999999999 9.9.9.9 example.com"))
        XCTAssertNil(HelperProtocol.parseDNSLine("A 192.0.2.1 60 9.9.9.9 exa\u{0}mple.com"))
        XCTAssertNil(
            HelperProtocol.parseDNSLine(Substring("A 192.0.2.1 60 9.9.9.9 " + String(repeating: "a", count: 700))))
        let line = HelperProtocol.dnsLine(
            ip: IPAddress("2001:db8::1")!, ttl: 5, server: IPAddress("9.9.9.9")!, name: "x.test")
        let parsed = HelperProtocol.parseDNSLine(Substring(line.dropLast()))
        XCTAssertEqual(parsed?.ip, IPAddress("2001:db8::1"))
        XCTAssertEqual(parsed?.ttl, 5)
        XCTAssertEqual(parsed?.name, "x.test")
    }

    func testBacklogOfAClientThatStopsReading() {
        var b = SendBacklog(limit: 100)
        XCTAssertTrue(b.add(500), "a large message on its own is sent")
        XCTAssertFalse(b.add(1))
        b.sent(500)
        XCTAssertTrue(b.add(60))
        XCTAssertTrue(b.add(40))
        XCTAssertFalse(b.add(1))
        XCTAssertFalse(b.add(.max), "no overflow")
        b.sent(1000)
        XCTAssertEqual(b.bytes, 0)
    }
}
