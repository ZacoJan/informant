import InformantCore
import XCTest

final class FeedAndIPCTests: XCTestCase {
    func testSpamhausFormat() {
        let text = """
            ; Spamhaus DROP List 2026/12/14
            1.10.16.0/20 ; SBL256894
            1.19.0.0/16 ; SBL434604
            2001:678:254::/48 ; SBL697648
            """
        let r = FeedParser.parse(text)
        XCTAssertEqual(r.entries.map(\.description), ["1.10.16.0/20", "1.19.0.0/16", "2001:678:254::/48"])
        XCTAssertEqual(r.rejected, 0)
    }

    func testReservedAndBroadEntriesAreStripped() {
        let text = """
            # firehol style
            0.0.0.0/8
            10.0.0.0/8
            100.64.0.0/10
            127.0.0.0/8
            192.168.0.0/16
            224.0.0.0/3
            1.0.0.0/7
            5.188.10.0/23
            fe80::/10
            2000::/8
            185.220.101.1
            01.2.3.4
            garbage line
            185.220.101.1
            """
        let r = FeedParser.parse(text)
        XCTAssertEqual(r.entries.map(\.description), ["5.188.10.0/23", "185.220.101.1/32"])
        XCTAssertEqual(r.rejected, 11)
    }

    func testFeedCap() {
        let text = (1...50).map { "8.8.\($0).1" }.joined(separator: "\n")
        XCTAssertEqual(FeedParser.parse(text, maxEntries: 10).entries.count, 10)
    }

    func testFeedSanity() {
        XCTAssertEqual(FeedSanity.check(newCount: 100, previousCount: 90), .accept)
        XCTAssertEqual(FeedSanity.check(newCount: 100, previousCount: nil), .accept)
        if case .accept = FeedSanity.check(newCount: 0, previousCount: 90) { XCTFail("empty feed accepted") }
        if case .accept = FeedSanity.check(newCount: 1000, previousCount: 100) { XCTFail("5x growth accepted") }
        XCTAssertEqual(FeedSanity.check(newCount: 1000, previousCount: 10), .accept)  // tiny lists may grow
    }

    func testSettingsValidation() throws {
        var s = Settings()
        s.blockedCountries = ["ru", "KP", "RU"]
        XCTAssertEqual(try s.validated().blockedCountries, ["KP", "RU"])
        s.blockedCountries = ["RUS"]
        XCTAssertThrowsError(try s.validated())
        s.blockedCountries = []
        s.enabledFeeds = ["nope"]
        XCTAssertThrowsError(try s.validated())
        s.enabledFeeds = []
        s.customFeeds = [FeedSource(id: "mine", name: "x", url: "http://example.com/list.txt", info: "")]
        XCTAssertThrowsError(try s.validated())
        s.customFeeds = [FeedSource(id: "mine", name: "x", url: "https://user:pw@example.com/l", info: "")]
        XCTAssertThrowsError(try s.validated())
        s.customFeeds = [FeedSource(id: "feodo", name: "x", url: "https://example.com/l", info: "")]
        XCTAssertThrowsError(try s.validated())
        s.customFeeds = [FeedSource(id: "mine", name: "x", url: "https://example.com/l", info: "")]
        s.enabledFeeds = ["mine", "feodo"]
        XCTAssertEqual(try s.validated().enabledFeeds, ["feodo", "mine"])
    }

    func testRuleValidation() throws {
        XCTAssertThrowsError(try Rule(action: .block, target: .network(CIDR("0.0.0.0/0")!)).validated())
        XCTAssertThrowsError(try Rule(action: .block, target: .domain("bad domain")).validated())
        let r = try Rule(action: .block, target: .domain("Example.COM")).validated()
        XCTAssertEqual(r.target, .domain("example.com"))
    }

    func testHelperLineParsing() {
        let line = HelperProtocol.dnsLine(
            ip: IPAddress("93.184.216.34")!, ttl: 300, server: IPAddress("9.9.9.9")!, name: "example.com")
        let parsed = HelperProtocol.parseDNSLine(Substring(line.dropLast()))
        XCTAssertEqual(parsed?.ip, IPAddress("93.184.216.34"))
        XCTAssertEqual(parsed?.ttl, 300)
        XCTAssertEqual(parsed?.name, "example.com")
        XCTAssertEqual(parsed?.server, IPAddress("9.9.9.9"))
        for bad in [
            "A 1.2.3.4 60 9.9.9.9 evil.com extra", "B 1.2.3.4 60 9.9.9.9 a.com", "A 1.2.3.4 -1 9.9.9.9 a.com",
            "A 1.2.3.4 99999999999 9.9.9.9 a.com", "A notanip 60 9.9.9.9 a.com", "A 1.2.3.4 60 nope a.com",
            "A 1.2.3.4 60 a.com", "A 1.2.3.4 60 9.9.9.9 bad_label-.com", "",
        ] {
            XCTAssertNil(HelperProtocol.parseDNSLine(Substring(bad)), bad)
        }
    }

    func testIPCRoundTrip() throws {
        let p = PromptRequest(
            created: Date(timeIntervalSince1970: 1_700_000_000),
            app: AppInfo(
                identity: "ABCDE12345:com.example", displayName: "Example", path: "/Applications/Example.app",
                teamID: "ABCDE12345", signed: true, pid: 42),
            remote: IPAddress("2001:db8::1")!, remotePort: 443, proto: .tcp, hostname: "x.example.com",
            country: "US", held: false)
        let reqs: [DaemonRequest] = [
            .answerPrompt(id: p.id, decision: .block(.domain)),
            .addRule(Rule(action: .allow, target: .network(CIDR("1.2.3.0/24")!))),
            .updateSettings(Settings()),
            .setPanic(true),
        ]
        for r in reqs {
            let data = try IPC.encode(r)
            _ = try IPC.decode(DaemonRequest.self, from: data)
        }
        let ev = try IPC.decode(DaemonEvent.self, from: try IPC.encode(DaemonEvent.prompt(p)))
        guard case .prompt(let back) = ev else { return XCTFail() }
        XCTAssertEqual(back, p)
        XCTAssertEqual(p.target(for: .domain), .domain("example.com"))
        XCTAssertNil(p.target(for: .country))

        XCTAssertThrowsError(try IPC.decode(DaemonRequest.self, from: Data(#"{"setPanic":{"_0":"yes"}}"#.utf8)))
    }

    func testAuthorizationRequirements() {
        XCTAssertTrue(DaemonRequest.updateSettings(Settings()).requiresAuthorization)
        XCTAssertTrue(DaemonRequest.setPanic(true).requiresAuthorization)
        XCTAssertTrue(DaemonRequest.removeRule(UUID()).requiresAuthorization)
        // Replacing can undo a block, so even a new block needs approval.
        XCTAssertTrue(DaemonRequest.replaceRule(Rule(action: .block, target: .domain("a.com"))).requiresAuthorization)
        XCTAssertTrue(DaemonRequest.addRule(Rule(action: .allow, target: .domain("a.com"))).requiresAuthorization)
        XCTAssertFalse(DaemonRequest.addRule(Rule(action: .block, target: .domain("a.com"))).requiresAuthorization)
        XCTAssertFalse(DaemonRequest.answerPrompt(id: UUID(), decision: .allowOnce).requiresAuthorization)
    }
}
