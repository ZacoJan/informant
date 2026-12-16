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
        XCTAssertEqual(prefix("100.101.1.1", 4), 8)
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

    func testHelperLinesCannotSmuggleFields() {
        XCTAssertNil(HelperProtocol.parseDNSLine("A 192.0.2.1 60 example.com extra"))
        XCTAssertNil(HelperProtocol.parseDNSLine("A 192.0.2.1  60 example.com"))
        XCTAssertNil(HelperProtocol.parseDNSLine("A 192.0.2.1 99999999999 example.com"))
        XCTAssertNil(HelperProtocol.parseDNSLine("A 192.0.2.1 60 exa\u{0}mple.com"))
        XCTAssertNil(HelperProtocol.parseDNSLine(Substring("A 192.0.2.1 60 " + String(repeating: "a", count: 700))))
        let line = HelperProtocol.dnsLine(ip: IPAddress("2001:db8::1")!, ttl: 5, name: "x.test")
        let parsed = HelperProtocol.parseDNSLine(Substring(line.dropLast()))
        XCTAssertEqual(parsed?.0, IPAddress("2001:db8::1"))
        XCTAssertEqual(parsed?.1, 5)
        XCTAssertEqual(parsed?.2, "x.test")
    }
}
