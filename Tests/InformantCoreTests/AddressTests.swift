import InformantCore
import XCTest

final class AddressTests: XCTestCase {
    func testIPv4Parsing() {
        XCTAssertEqual(IPAddress("192.168.1.10")?.description, "192.168.1.10")
        XCTAssertEqual(IPAddress("0.0.0.0")?.description, "0.0.0.0")
        for bad in ["256.1.1.1", "1.2.3", "1.2.3.4.5", "01.2.3.4", "1.2.3.-4", "", "a.b.c.d", "1..2.3", " 1.2.3.4"] {
            XCTAssertNil(IPAddress(bad), bad)
        }
    }

    func testIPv6ParsingAndFormatting() {
        XCTAssertEqual(IPAddress("2001:db8:0:0:1:0:0:1")?.description, "2001:db8::1:0:0:1")
        XCTAssertEqual(IPAddress("::1")?.description, "::1")
        XCTAssertEqual(IPAddress("::")?.description, "::")
        XCTAssertEqual(IPAddress("fe80::1")?.description, "fe80::1")
        XCTAssertEqual(IPAddress("2001:DB8::A")?.description, "2001:db8::a")
        XCTAssertEqual(IPAddress("::ffff:1.2.3.4")?.unmapped.description, "1.2.3.4")
        XCTAssertEqual(IPAddress("1:2:3:4:5:6:7:8")?.description, "1:2:3:4:5:6:7:8")
        for bad in [
            "1:2:3:4:5:6:7:8:9", "1::2::3", "12345::", "fe80::1%en0", ":::", "1:2:3:4:5:6:7", "g::1", "1.2.3.4::",
        ] {
            XCTAssertNil(IPAddress(bad), bad)
        }
    }

    func testBytesRoundTrip() {
        let v6 = IPAddress("2606:4700:4700::1111")!
        XCTAssertEqual(IPAddress(bytes: v6.bytes), v6)
        let v4 = IPAddress("8.8.4.4")!
        XCTAssertEqual(v4.bytes, [8, 8, 4, 4])
    }

    func testCIDR() {
        let c = CIDR("10.1.2.3/8")!
        XCTAssertEqual(c.description, "10.0.0.0/8")
        XCTAssertTrue(c.contains(IPAddress("10.255.0.1")!))
        XCTAssertFalse(c.contains(IPAddress("11.0.0.1")!))
        XCTAssertFalse(c.contains(IPAddress("::1")!))
        XCTAssertEqual(CIDR("1.2.3.4")?.prefix, 32)
        XCTAssertEqual(CIDR("2001:db8::/32")?.description, "2001:db8::/32")
        XCTAssertNil(CIDR("1.2.3.4/33"))
        XCTAssertNil(CIDR("1.2.3.4/"))
        XCTAssertNil(CIDR("1.2.3.4/+8"))
        XCTAssertEqual(CIDR("0.0.0.0/0")?.contains(IPAddress("255.255.255.255")!), true)
        XCTAssertEqual(CIDR("::/0")?.contains(IPAddress("ffff::1")!), true)
    }

    func testCIDRSetMergeAndCover() {
        let s = CIDRSet(["10.0.0.0/25", "10.0.0.128/25", "10.0.1.0/24", "192.168.0.5"].compactMap(CIDR.init))
        XCTAssertEqual(s.cidrs.map(\.description), ["10.0.0.0/23", "192.168.0.5/32"])
        XCTAssertTrue(s.contains(IPAddress("10.0.1.200")!))
        XCTAssertFalse(s.contains(IPAddress("10.0.2.0")!))
        XCTAssertTrue(s.overlaps(CIDR("10.0.0.0/8")!))
        XCTAssertFalse(s.overlaps(CIDR("11.0.0.0/8")!))

        // An arbitrary range is covered by the minimal prefix list.
        let r = CIDRSet(["1.0.0.1", "1.0.0.2", "1.0.0.3", "1.0.0.4"].compactMap(CIDR.init))
        XCTAssertEqual(r.cidrs.map(\.description), ["1.0.0.1/32", "1.0.0.2/31", "1.0.0.4/32"])

        // Top of the address space must not overflow.
        let top = CIDRSet(["255.255.255.255", "255.255.255.254"].compactMap(CIDR.init))
        XCTAssertEqual(top.cidrs.map(\.description), ["255.255.255.254/31"])
        let all6 = CIDRSet([CIDR("::/1")!, CIDR("8000::/1")!])
        XCTAssertEqual(all6.cidrs.map(\.description), ["::/0"])
    }

    func testMappedAddressesMatchIPv4Sets() {
        let s = CIDRSet([CIDR("1.2.3.0/24")!])
        XCTAssertTrue(s.contains(IPAddress("::ffff:1.2.3.9")!))
    }

    func testDomains() {
        XCTAssertEqual(Domain.normalize("WWW.Example.COM."), "www.example.com")
        XCTAssertNil(Domain.normalize("exa mple.com"))
        XCTAssertNil(Domain.normalize("-bad.com"))
        XCTAssertNil(Domain.normalize("1.2.3.4"))
        XCTAssertNil(Domain.normalize("a..b"))
        XCTAssertNil(Domain.normalize("evil.com\nA 1.2.3.4"))
        XCTAssertEqual(Domain.registrable("www.bbc.co.uk"), "bbc.co.uk")
        XCTAssertEqual(Domain.registrable("a.b.example.com"), "example.com")
        XCTAssertTrue(Domain.matches(host: "x.example.com", domain: "example.com"))
        XCTAssertFalse(Domain.matches(host: "badexample.com", domain: "example.com"))
    }
}
