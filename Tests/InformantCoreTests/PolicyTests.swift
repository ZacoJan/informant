import InformantCore
import XCTest

final class PolicyTests: XCTestCase {
    private func ip(_ s: String) -> IPAddress { IPAddress(s)! }

    func testFailOpenDefaultsAndOrdering() {
        var config = Config()
        let allow = Rule(action: .allow, target: .network(CIDR("5.5.5.5")!))
        let block = Rule(action: .block, target: .domain("bad.example"))
        config.rules = [allow, block]
        config.settings.blockedCountries = ["RU"]
        config.settings.enabledFeeds = ["feodo"]
        let p = PolicyInputs(
            config: config,
            dynamicEssentials: [CIDR("77.88.8.8")!],  // e.g. a DNS server inside a blocked country
            resolutions: [(ip("9.9.9.1"), "www.bad.example")],
            countrySets: ["RU": CIDRSet([CIDR("77.88.0.0/16")!, CIDR("5.5.0.0/16")!])],
            feedSets: ["feodo": CIDRSet([CIDR("6.6.6.6")!])]
        ).build()

        XCTAssertEqual(
            p.evaluate(ip: ip("1.1.1.1"), port: 443, proto: .tcp), Verdict(allowed: true, reason: .defaultAllow))
        XCTAssertEqual(p.evaluate(ip: ip("127.0.0.1"), port: 80, proto: .tcp).reason, .loopback)
        // Private networks are an exception only when the user turns them on.
        XCTAssertEqual(p.evaluate(ip: ip("192.168.1.1"), port: 80, proto: .tcp).reason, .defaultAllow)
        config.settings.allowPrivateNetworks = true
        XCTAssertEqual(
            PolicyInputs(config: config).build().evaluate(ip: ip("192.168.1.1"), port: 80, proto: .tcp).reason,
            .essential)
        // Essentials win over country blocks.
        XCTAssertEqual(p.evaluate(ip: ip("77.88.8.8"), port: 53, proto: .udp).reason, .essential)
        XCTAssertEqual(
            p.evaluate(ip: ip("77.88.1.1"), port: 443, proto: .tcp), Verdict(allowed: false, reason: .country("RU")))
        // Explicit allow wins over country.
        XCTAssertEqual(
            p.evaluate(ip: ip("5.5.5.5"), port: 443, proto: .tcp), Verdict(allowed: true, reason: .allowRule(allow.id)))
        XCTAssertEqual(
            p.evaluate(ip: ip("9.9.9.1"), port: 443, proto: .tcp), Verdict(allowed: false, reason: .blockRule(block.id))
        )
        XCTAssertEqual(
            p.evaluate(ip: ip("6.6.6.6"), port: 443, proto: .tcp), Verdict(allowed: false, reason: .feed("feodo")))
        // NTP/DHCP always pass.
        XCTAssertTrue(p.evaluate(ip: ip("6.6.6.6"), port: 123, proto: .udp).allowed)
    }

    func testFailClosed() {
        var config = Config()
        config.settings.enforcement = .failClosed
        config.settings.vpnPresets = [.wireguard]
        config.settings.allowPrivateNetworks = false
        let p = PolicyInputs(config: config, temporaryAllow: [ip("8.8.8.8")]).build()
        XCTAssertEqual(
            p.evaluate(ip: ip("1.1.1.1"), port: 443, proto: .tcp), Verdict(allowed: false, reason: .defaultBlock))
        XCTAssertEqual(p.evaluate(ip: ip("1.1.1.1"), port: 51820, proto: .udp).reason, .vpnPreset)
        XCTAssertEqual(p.evaluate(ip: ip("8.8.8.8"), port: 443, proto: .tcp).reason, .temporaryAllow)
        XCTAssertFalse(p.evaluate(ip: ip("10.0.0.5"), port: 443, proto: .tcp).allowed)
        XCTAssertTrue(p.evaluate(ip: ip("fe80::1"), port: 443, proto: .tcp).allowed)
    }

    func testPanicAllowsEverything() {
        var config = Config()
        config.panic = true
        config.settings.enforcement = .failClosed
        let p = PolicyInputs(config: config).build()
        XCTAssertTrue(p.evaluate(ip: ip("1.2.3.4"), port: 1, proto: .tcp).allowed)
        let rules = PFCompiler.rules(for: p)
        XCTAssertFalse(rules.contains("block drop"))
    }

    func testPFRulesFailOpen() {
        let p = PolicyInputs(config: Config()).build()
        let rules = PFCompiler.rules(for: p)
        XCTAssertTrue(rules.contains("pass out quick to <inf_essential> no state"))
        XCTAssertTrue(rules.contains("block drop out quick to <inf_country>"))
        XCTAssertFalse(rules.contains("block drop out quick all"))
        // Essentials must come before any block.
        let essential = rules.range(of: "pass out quick to <inf_essential>")!.lowerBound
        let firstBlock = rules.range(of: "block drop")!.lowerBound
        XCTAssertLessThan(essential, firstBlock)
        XCTAssertFalse(rules.contains("keep state"))
    }

    func testPFRulesFailClosed() {
        var config = Config()
        config.settings.enforcement = .failClosed
        config.settings.vpnPresets = [.wireguard, .openvpn]
        config.settings.allowVPNInterfaces = true
        let p = PolicyInputs(config: config, vpnInterfaces: ["utun3", "en0; pass all", "UTUN1"]).build()
        let rules = PFCompiler.rules(for: p)
        XCTAssertTrue(rules.hasSuffix("block drop out quick all\n"))
        XCTAssertTrue(rules.contains("pass out quick proto udp to any port { 1194 51820 } no state"))
        XCTAssertTrue(rules.contains("pass out quick proto tcp to any port { 1194 } no state"))
        XCTAssertTrue(rules.contains("pass out quick on utun3 all no state"))
        XCTAssertFalse(rules.contains("en0; pass"))
        XCTAssertFalse(rules.contains("UTUN1"))
    }

    func testTables() {
        var config = Config()
        config.rules = [
            Rule(action: .block, target: .network(CIDR("203.0.113.0/25")!)),
            Rule(action: .block, target: .network(CIDR("203.0.113.128/25")!)),
        ]
        let t = PolicyInputs(config: config).build().tables()
        XCTAssertEqual(t[PFCompiler.Table.block]?.map(\.description), ["203.0.113.0/24"])
        XCTAssertEqual(PFCompiler.tableFile([CIDR("1.2.3.4")!, CIDR("10.0.0.0/8")!]), "1.2.3.4\n10.0.0.0/8\n")
    }

    func testInterfaceNames() {
        XCTAssertTrue(PFCompiler.isValidInterfaceName("utun12"))
        XCTAssertTrue(PFCompiler.isValidInterfaceName("en0"))
        for bad in ["utun", "0en", "en0 ", "en-0", "", "averyveryverylongname0"] {
            XCTAssertFalse(PFCompiler.isValidInterfaceName(bad), bad)
        }
    }
}
