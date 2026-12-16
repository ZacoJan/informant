import InformantCore
import XCTest

final class PromptChoiceTests: XCTestCase {
    private let app = AppInfo(
        identity: "apple:com.apple.curl", displayName: "curl", path: "/usr/bin/curl", teamID: nil, signed: true, pid: 1)

    private func prompt(_ ip: String, host: String?, country: String? = "CA") -> PromptRequest {
        PromptRequest(
            app: app, remote: IPAddress(ip)!, remotePort: 443, proto: .tcp, hostname: host, country: country,
            held: false)
    }

    func testChoicesForASubdomain() {
        let c = prompt("151.101.195.19", host: "www.mozilla.org").choices(countryName: "Canada")
        XCTAssertEqual(c.map(\.scope), [.host, .domain, .ip, .nearby, .wide, .country, .everything])
        XCTAssertEqual(c[0].title, "This website: www.mozilla.org")
        XCTAssertEqual(c[1].title, "All of mozilla.org")
        XCTAssertEqual(c[2].title, "Only this address: 151.101.195.19")
        XCTAssertEqual(c[3].title, "Nearby addresses: 151.101.195.0 – 151.101.195.255")
        XCTAssertTrue(c[3].detail.contains("256 addresses (151.101.195.0/24)"))
        XCTAssertEqual(c[4].title, "Wider network: 151.101.0.0 – 151.101.255.255")
        XCTAssertTrue(c[4].detail.contains("65,536 addresses (151.101.0.0/16)"))
        XCTAssertEqual(c[5].title, "All of Canada")
        XCTAssertTrue(c[5].blockOnly)
        XCTAssertFalse(c[0..<5].contains { $0.blockOnly })
    }

    func testNoDuplicateWhenHostIsTheDomain() {
        let c = prompt("93.184.215.14", host: "example.com", country: nil).choices(countryName: nil)
        XCTAssertEqual(c.map(\.scope), [.host, .ip, .nearby, .wide, .everything])
        XCTAssertEqual(c[0].title, "example.com and its subdomains")
    }

    func testChoicesWithoutHostname() {
        let c = prompt("203.0.113.9", host: nil).choices(countryName: nil)
        XCTAssertEqual(c.map(\.scope), [.ip, .nearby, .wide, .country, .everything])
        XCTAssertEqual(c[0].detail, "Just this one server.")
        XCTAssertEqual(c[3].title, "All of CA", "falls back to the code without a name")
    }

    func testNetworkTargets() {
        let p = prompt("::ffff:192.168.1.77", host: nil)
        XCTAssertEqual(p.target(for: .nearby), .network(CIDR("192.168.1.0/24")!))
        XCTAssertEqual(p.target(for: .wide), .network(CIDR("192.168.0.0/16")!))
        let v6 = prompt("2001:db8:1:2:3:4:5:6", host: nil)
        XCTAssertEqual(v6.target(for: .nearby), .network(CIDR("2001:db8:1:2::/64")!))
        XCTAssertEqual(v6.target(for: .wide), .network(CIDR("2001:db8:1::/48")!))
        XCTAssertEqual(
            v6.choices(countryName: nil)[1].title, "Nearby addresses: 2001:db8:1:2:: – 2001:db8:1:2:ffff:ffff:ffff:ffff"
        )
        XCTAssertTrue(v6.choices(countryName: nil)[1].detail.hasPrefix("a whole IPv6 network"))
        XCTAssertNil(PromptScope.host.prefix(for: .v4))
        for scope in [PromptScope.nearby, .wide] {
            guard case .network(let c)? = p.target(for: scope) else { return XCTFail() }
            XCTAssertNoThrow(
                try Rule(action: .block, target: .network(c)).validated(), "ranges from prompts are allowed")
        }
    }

    func testRulesSettlePrompts() {
        func settles(_ rules: [Rule], countries: [String] = [], host: String? = "a.example.com") -> Bool {
            var c = Config()
            c.rules = rules
            c.settings.blockedCountries = countries
            return c.settles(app: "app", ip: IPAddress("203.0.113.9")!, hostname: host, country: "CA")
        }
        let net = RuleTarget.network(CIDR("203.0.113.0/24")!)
        XCTAssertFalse(settles([]))
        XCTAssertTrue(settles([Rule(action: .allow, target: net)]))
        XCTAssertTrue(settles([Rule(action: .allow, target: net, appIdentity: "app")]))
        XCTAssertTrue(settles([Rule(action: .allow, target: net, appIdentity: "other")]), "approvals are shared")
        XCTAssertFalse(settles([Rule(action: .allow, target: net, appIdentity: "other", appOnly: true)]))
        XCTAssertTrue(settles([Rule(action: .block, target: net, appIdentity: "other")]), "blocks apply to every app")
        XCTAssertTrue(settles([Rule(action: .block, target: .domain("example.com"))]))
        XCTAssertFalse(settles([Rule(action: .block, target: .domain("example.com"))], host: nil))
        XCTAssertTrue(settles([], countries: ["CA"]))
        XCTAssertFalse(settles([], countries: ["RU"]))
    }

    func testReplaceRule() throws {
        var c = Config()
        let a = Rule(action: .block, target: .domain("a.com"))
        let b = Rule(action: .block, target: .domain("b.com"))
        c.rules = [a, b]
        var edited = a
        edited.action = .allow
        edited.target = .domain("c.com")
        try c.replaceRule(edited)
        XCTAssertEqual(c.rules, [edited, b], "edited in place")
        edited.target = b.target
        try c.replaceRule(edited)
        XCTAssertEqual(c.rules, [edited], "a duplicate of the new version is dropped")
        XCTAssertThrowsError(try c.replaceRule(b), "a removed rule is not brought back")
    }

    func testShortNames() {
        XCTAssertEqual(AppInfo.shortName(identity: "apple:com.apple.Safari"), "Safari")
        XCTAssertEqual(AppInfo.shortName(identity: "path:/opt/homebrew/bin/wget2.1"), "wget2.1")
        XCTAssertEqual(AppInfo.shortName(identity: "exited:curl"), "curl")
        XCTAssertEqual(AppInfo.shortName(identity: "..."), "...")
    }

    func testUnnamedFlowsOnlyNameRecentConnections() {
        let ip = IPAddress("203.0.113.9")!
        let t = Date(timeIntervalSince1970: 1000)
        var u = UnnamedFlows(window: 5)
        u.add(ip: ip, key: "old", id: 1, now: t)
        u.add(ip: ip, key: "new", id: 2, now: t.addingTimeInterval(8))
        XCTAssertEqual(u.take(ip: IPAddress("203.0.113.10")!, now: t).count, 0)
        XCTAssertEqual(u.take(ip: ip, now: t.addingTimeInterval(9)).map(\.id), [2])
        XCTAssertTrue(u.isEmpty, "each connection is named once")
        u.add(ip: ip, key: "a", id: 3, now: t)
        u.prune(now: t.addingTimeInterval(2))
        XCTAssertFalse(u.isEmpty)
        u.prune(now: t.addingTimeInterval(6))
        XCTAssertTrue(u.isEmpty)
        for i in 0..<200 { u.add(ip: ip, key: "k\(i)", id: UInt64(i), now: t) }
        XCTAssertEqual(u.take(ip: ip, now: t).count, 100, "bounded per address")
    }

    func testFriendlyDescriptions() {
        XCTAssertEqual(RuleTarget.domain("example.com").friendly.title, "example.com")
        XCTAssertEqual(RuleTarget.network(CIDR("203.0.113.7")!).friendly.detail, "This address only")
        let r = RuleTarget.network(CIDR("210.0.0.0/18")!).friendly
        XCTAssertEqual(r.title, "210.0.0.0 – 210.0.63.255")
        XCTAssertEqual(r.detail, "16,384 addresses · 210.0.0.0/18")
        XCTAssertEqual(CIDR("10.0.0.0/8")!.sizeText, "16,777,216 addresses")
        XCTAssertEqual(CIDR("1.2.3.4")!.sizeText, "1 address")
        XCTAssertEqual(CIDR("1.2.3.4")!.rangeText, "1.2.3.4")
        XCTAssertEqual(CIDR("2001:db8::/32")!.sizeText, "a whole IPv6 network")
        XCTAssertEqual(CIDR("2001:db8::/100")!.sizeText, "268,435,456 addresses")
        XCTAssertEqual(CIDR("0.0.0.0/0")!.sizeText, "4,294,967,296 addresses")
    }

    func testRuleAppNames() throws {
        let r = try Rule(
            action: .allow, target: .domain("example.com"), appIdentity: "x", appName: "Evil\u{202E}txt.app"
        ).validated()
        XCTAssertEqual(r.appName, "Eviltxt.app")
        let noApp = try Rule(action: .allow, target: .domain("example.com"), appName: "stray").validated()
        XCTAssertNil(noApp.appName, "a name without an app is dropped")
        // Rules saved before app names existed still decode.
        let old =
            #"{"id":"11111111-2222-3333-4444-555555555555","action":"block","target":{"domain":{"_0":"a.com"}},"created":0}"#
        let decoded = try JSONDecoder().decode(Rule.self, from: Data(old.utf8))
        XCTAssertNil(decoded.appName)
    }
}
