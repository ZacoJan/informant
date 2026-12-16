import InformantCore
import XCTest

final class AppRuleTests: XCTestCase {
    private let lan = IPAddress("10.0.0.1")!
    private let web = IPAddress("203.0.113.9")!

    private func app(_ action: RuleAction, _ target: RuleTarget, _ id: String = "app") -> Rule {
        Rule(action: action, target: target, appIdentity: id, appName: id, appOnly: true)
    }

    private func policy(_ rules: [Rule], _ change: (inout PolicyInputs) -> Void = { _ in }) -> PolicySnapshot {
        var c = Config()
        c.rules = rules
        var i = PolicyInputs(config: c)
        change(&i)
        return i.build()
    }

    private func allowed(_ p: PolicySnapshot, _ ip: IPAddress, app: String = "app", host: String? = nil) -> Bool {
        p.evaluate(app: app, hostname: host, ip: ip, port: 443, proto: .tcp).allowed
    }

    private func override(_ p: PolicySnapshot, _ ip: IPAddress, app: String = "app", host: String? = nil)
        -> AppOverride?
    {
        p.override(app: app, hostname: host, proto: .tcp, localPort: 50000, remote: ip, remotePort: 443)
    }

    func testAllowOneAddressAndDenyTheRest() {
        let p = policy([app(.allow, .network(CIDR("10.0.0.1")!)), app(.block, .any)])
        XCTAssertTrue(allowed(p, lan))
        XCTAssertNil(override(p, lan), "the general rules already allow it")
        XCTAssertFalse(allowed(p, web))
        XCTAssertFalse(allowed(p, IPAddress("10.0.0.2")!), "the rest of the local network is denied too")
        XCTAssertEqual(override(p, IPAddress("10.0.0.2")!)?.allowed, false)
        XCTAssertTrue(allowed(p, web, app: "other"), "other apps are not affected")
        XCTAssertNil(override(p, web, app: "other"))
        XCTAssertTrue(allowed(p, IPAddress("127.0.0.1")!), "loopback stays open")
    }

    func testAppRulesStayOutOfTheSharedTables() {
        let p = policy([app(.block, .network(CIDR("203.0.113.0/24")!)), app(.allow, .any), app(.block, .any, "b")])
        XCTAssertTrue(p.allowRules.isEmpty && p.blockRules.isEmpty)
        XCTAssertEqual(p.tables()[PFCompiler.Table.allow], [])
        XCTAssertEqual(p.tables()[PFCompiler.Table.block], [])
    }

    func testAllowAllAndDenySome() {
        let p = policy([app(.allow, .any), app(.block, .network(CIDR("203.0.113.0/24")!))])
        XCTAssertFalse(allowed(p, web))
        XCTAssertTrue(allowed(p, IPAddress("198.51.100.1")!))
    }

    func testAllowAllOnlyReplacesTheDefault() {
        let closed = policy([app(.allow, .any)]) {
            $0.config.settings.enforcement = .failClosed
            $0.config.settings.blockedCountries = ["RU"]
            $0.countrySets = ["RU": CIDRSet([CIDR("203.0.113.0/24")!])]
        }
        XCTAssertFalse(allowed(closed, web), "a blocked country stays blocked")
        let other = IPAddress("198.51.100.1")!
        XCTAssertTrue(allowed(closed, other))
        XCTAssertEqual(override(closed, other)?.allowed, true, "let through fail-closed")
        XCTAssertFalse(allowed(closed, other, app: "other"))
        let both = policy([app(.allow, .any), app(.block, .any)])
        XCTAssertFalse(allowed(both, other), "block wins a tie")
    }

    func testDomainsMatchByNameAndByAddress() {
        let rules = [app(.allow, .domain("example.com")), app(.block, .any)]
        XCTAssertTrue(allowed(policy(rules), web, host: "www.example.com"), "name known, address not yet")
        XCTAssertFalse(allowed(policy(rules), web))
        let resolved = policy(rules) { $0.resolutions = [(IPAddress("203.0.113.9")!, "example.com")] }
        XCTAssertTrue(allowed(resolved, web))
    }

    func testPanicTurnsAppRulesOff() {
        let p = policy([app(.block, .any)]) { $0.config.panic = true }
        XCTAssertTrue(allowed(p, web))
        XCTAssertNil(override(p, web))
        XCTAssertNil(p.unconnectedOverride(app: "app", localPort: 50000))
    }

    func testUnconnectedSockets() {
        let p = policy([app(.allow, .network(CIDR("10.0.0.1")!)), app(.block, .any)])
        XCTAssertEqual(p.unconnectedOverride(app: "app", localPort: 50000)?.exceptions, [CIDR("10.0.0.1")!])
        XCTAssertNil(p.unconnectedOverride(app: "app", localPort: 5353), "mDNS port is shared between apps")
        XCTAssertNil(p.unconnectedOverride(app: "app", localPort: 68), "system port")
        XCTAssertNil(p.unconnectedOverride(app: "other", localPort: 50000))
        let some = policy([app(.block, .network(CIDR("203.0.113.0/24")!))])
        XCTAssertNil(some.unconnectedOverride(app: "app", localPort: 50000))
    }

    func testValidation() throws {
        XCTAssertThrowsError(try Rule(action: .block, target: .any).validated(), "never for all apps")
        XCTAssertThrowsError(try Rule(action: .allow, target: .any).validated())
        XCTAssertThrowsError(try app(.block, .any, "apple:com.apple.mDNSResponder").validated(), "keeps DNS working")
        XCTAssertThrowsError(
            try app(.block, .network(CIDR("10.0.0.0/8")!), "apple:com.apple.mDNSResponder").validated())
        XCTAssertNoThrow(try app(.allow, .any, "apple:com.apple.mDNSResponder").validated())
        let r = try Rule(action: .block, target: .any, appIdentity: "app").validated()
        XCTAssertTrue(r.isAppOnly, "a rule about everything is always for one app")
        XCTAssertNil(try Rule(action: .block, target: .domain("a.com"), appOnly: true).validated().appOnly)
        XCTAssertEqual(try JSONDecoder().decode(Rule.self, from: JSONEncoder().encode(r)), r)
    }

    func testAnAppRuleNeverReplacesAGeneralBlock() throws {
        var c = Config()
        let general = Rule(action: .block, target: .domain("a.com"), appIdentity: "app")
        try c.addRule(general)
        try c.addRule(app(.block, .domain("a.com")))
        XCTAssertEqual(c.rules.count, 2, "adding needs no password, so it must not weaken the general block")
        try c.addRule(app(.allow, .any))
        try c.addRule(app(.block, .any))
        XCTAssertEqual(c.rules.filter { $0.target == .any }.map(\.action), [.block], "one default per app")
    }

    func testSettles() {
        var c = Config()
        c.rules = [app(.block, .domain("a.com"))]
        XCTAssertTrue(c.settles(app: "app", ip: web, hostname: "a.com", country: nil))
        XCTAssertFalse(c.settles(app: "other", ip: web, hostname: "a.com", country: nil))
        c.rules = [app(.block, .any)]
        XCTAssertTrue(c.settles(app: "app", ip: web, hostname: nil, country: nil))
        XCTAssertFalse(c.settles(app: "other", ip: web, hostname: nil, country: nil))
    }

    func testSeparateApprovals() throws {
        let youtube = Rule(action: .allow, target: .network(CIDR(host: web)), appIdentity: "youtube")
        var c = Config()
        c.settings.enforcement = .failClosed
        c.rules = [youtube]
        func allowed(_ app: String) -> Bool {
            PolicyInputs(config: c).build().evaluate(app: app, hostname: nil, ip: web, port: 443, proto: .tcp).allowed
        }
        XCTAssertTrue(allowed("youtube") && allowed("spotify"), "shared by default")
        c.settings.approvalsPerApp = true
        XCTAssertTrue(allowed("youtube"))
        XCTAssertFalse(allowed("spotify"))
        XCTAssertFalse(c.settles(app: "spotify", ip: web, hostname: nil, country: nil), "it is asked about")
        let p = PolicyInputs(config: c).build()
        XCTAssertEqual(p.tables()[PFCompiler.Table.allow], [], "nothing is opened for every app")
        XCTAssertEqual(
            p.override(app: "youtube", hostname: nil, proto: .tcp, localPort: 50000, remote: web, remotePort: 443)?
                .allowed, true)
        XCTAssertNil(
            p.override(app: "spotify", hostname: nil, proto: .tcp, localPort: 50001, remote: web, remotePort: 443))
        let udp = p.unconnectedOverride(app: "youtube", localPort: 50002)
        XCTAssertEqual(udp?.exceptions, [CIDR(host: web)])
        XCTAssertFalse(PFCompiler.appRules([udp!]).contains("block"), "only opens, DNS must go on working")

        c.rules.append(Rule(action: .allow, target: youtube.target, appIdentity: "spotify"))
        XCTAssertTrue(allowed("spotify"), "two approvals")
        c.rules = [Rule(action: .allow, target: youtube.target)]
        XCTAssertTrue(allowed("spotify"), "a rule for all apps stays one")
        c.rules = [Rule(action: .block, target: youtube.target, appIdentity: "youtube")]
        XCTAssertFalse(allowed("spotify"), "blocks keep their reach")
    }

    func testSettingsFromOlderVersionsStillLoad() throws {
        var s = try JSONSerialization.jsonObject(with: JSONEncoder().encode(Settings())) as! [String: Any]
        XCTAssertNil(s["perAppApprovals"], "the default is saved as before")
        XCTAssertFalse(
            try JSONDecoder().decode(Settings.self, from: JSONSerialization.data(withJSONObject: s)).approvalsPerApp)
        s["perAppApprovals"] = true
        let on = try JSONDecoder().decode(Settings.self, from: JSONSerialization.data(withJSONObject: s))
        XCTAssertTrue(try on.validated().approvalsPerApp)
    }

    func testDomainAddressesSurviveSharedHosting() {
        let t = Date(timeIntervalSince1970: 1000)
        let ip = IPAddress("203.0.113.1")!, ip2 = IPAddress("203.0.113.2")!
        var d = DomainAddresses(lifetime: 100, maxPerDomain: 2)
        d.track(["a.com"], known: [(ip, "www.a.com"), (ip2, "b.com")], now: t)
        XCTAssertEqual(d.resolutions.map(\.0), [ip])
        XCTAssertFalse(d.learn(ip: ip, name: "b.com", now: t), "another site's answer changes nothing")
        XCTAssertFalse(d.learn(ip: ip, name: "a.com", now: t.addingTimeInterval(90)), "known, but refreshed")
        XCTAssertTrue(d.learn(ip: ip2, name: "x.a.com", now: t.addingTimeInterval(50)))
        XCTAssertFalse(d.prune(now: t.addingTimeInterval(120)))
        XCTAssertTrue(d.prune(now: t.addingTimeInterval(160)))
        XCTAssertEqual(d.resolutions.map(\.0), [ip])
        XCTAssertTrue(d.learn(ip: ip2, name: "a.com", now: t.addingTimeInterval(170)))
        XCTAssertTrue(d.learn(ip: web, name: "a.com", now: t.addingTimeInterval(180)))
        XCTAssertEqual(Set(d.resolutions.map(\.0)), [ip2, web], "bounded: the oldest goes")
        d.track([], known: [])
        XCTAssertTrue(d.resolutions.isEmpty)
    }

    func testPFRules() {
        let block = AppOverride(allowed: false, proto: .tcp, localPort: 50000, remote: web, remotePort: 443)
        XCTAssertEqual(
            PFCompiler.appRules([block, block]),
            """
            block drop out quick proto tcp from any port = 50000 to 203.0.113.9 port = 443
            block drop in quick proto tcp from 203.0.113.9 port = 443 to any port = 50000

            """)
        let pass = AppOverride(
            allowed: true, proto: .udp, localPort: 50001, remote: IPAddress("2001:db8::1")!, remotePort: 53)
        let open = AppOverride(
            allowed: false, proto: .udp, localPort: 50002, remote: nil, remotePort: 0,
            exceptions: [CIDR("10.0.0.1")!])
        XCTAssertEqual(
            PFCompiler.appRules([open, pass]).split(separator: "\n"),
            [
                "pass out quick proto udp from any port = 50001 to 2001:db8::1 port = 53 no state",
                "pass in quick proto udp from 2001:db8::1 port = 53 to any port = 50001 no state",
                "pass out quick proto udp from any port = 50002 to 10.0.0.1/32 no state",
                "pass in quick proto udp from 10.0.0.1/32 to any port = 50002 no state",
                "block drop out quick proto udp from any port = 50002 to any",
                "block drop in quick proto udp from any to any port = 50002",
            ])
        XCTAssertEqual(PFCompiler.appRules([]), "")
        let rules = PFCompiler.rules(for: policy([]))
        XCTAssertLessThan(
            rules.range(of: "anchor \"apps\"")!.lowerBound, rules.range(of: "to <inf_essential>")!.lowerBound,
            "checked before the local network is let through")
        XCTAssertFalse(PFCompiler.rules(for: policy([]) { $0.config.panic = true }).contains("anchor \""))
    }

    func testPromptChoiceForEverything() {
        let info = AppInfo(identity: "app", displayName: "Tool", path: "/t", teamID: nil, signed: true, pid: 1)
        let p = PromptRequest(
            app: info, remote: web, remotePort: 443, proto: .tcp, hostname: nil, country: nil, held: false)
        XCTAssertEqual(p.choices(countryName: nil).last?.title, "Everything Tool connects to")
        XCTAssertEqual(p.target(for: .everything), .any)
    }

    func testRulesHaveAFixedOrderWithBlocksFirst() {
        func o(_ allowed: Bool, _ port: UInt16, _ remote: String?) -> AppOverride {
            AppOverride(
                allowed: allowed, proto: .udp, localPort: port, remote: remote.flatMap { IPAddress($0) },
                remotePort: remote == nil ? 0 : 443)
        }
        let all = [o(true, 5000, "1.1.1.1"), o(false, 6000, nil), o(false, 5002, "1.1.1.1"), o(false, 5001, "1.1.1.1")]
        let text = PFCompiler.appRules(all)
        XCTAssertEqual(text, PFCompiler.appRules(all.reversed()))
        let ports = text.split(separator: "\n").filter { $0.contains(" out ") }.map {
            $0.components(separatedBy: "from any port = ")[1].prefix(4)
        }
        XCTAssertEqual(ports, ["5001", "5002", "5000", "6000"])
    }

    func testEverythingRuleIsDescribed() {
        XCTAssertEqual(RuleTarget.any.friendly.title, "Everything")
        XCTAssertEqual(StatsSummary.Row(key: "k", name: "n", counter: TrafficCounter()).id, "k")
        XCTAssertThrowsError(try JSONDecoder().decode([HexColor].self, from: Data("[\"red\"]".utf8)))
    }
}
