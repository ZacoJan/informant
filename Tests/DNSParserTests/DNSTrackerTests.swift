@testable import DNSParser
import Foundation
import InformantCore
import XCTest

/// Tests the defences against forged DNS responses: CNAME chains, UDP
/// extraction and matching responses to queries.
final class DNSTrackerTests: XCTestCase {
    private func name(_ s: String) -> [UInt8] {
        var out: [UInt8] = []
        for label in s.split(separator: ".") {
            out.append(UInt8(label.utf8.count))
            out.append(contentsOf: label.utf8)
        }
        out.append(0)
        return out
    }

    private func u16(_ v: Int) -> [UInt8] { [UInt8((v >> 8) & 0xff), UInt8(v & 0xff)] }
    private func u32(_ v: Int) -> [UInt8] { cat(u16(v >> 16), u16(v & 0xffff)) }
    private func cat(_ parts: [UInt8]...) -> [UInt8] { parts.flatMap { $0 } }

    private func header(id: Int, response: Bool, an: Int, flags: Int? = nil) -> [UInt8] {
        let f = flags ?? (response ? 0x8180 : 0x0100)
        return cat(u16(id), u16(f), u16(1), u16(an), u16(0), u16(0))
    }

    private func query(id: Int, _ q: String) -> [UInt8] {
        cat(header(id: id, response: false, an: 0), name(q), u16(1), u16(1))
    }

    private func a(_ owner: String, _ ip: [UInt8], ttl: Int = 60) -> [UInt8] {
        cat(name(owner), u16(1), u16(1), u32(ttl), u16(4), ip)
    }

    private func cname(_ owner: String, _ target: String) -> [UInt8] {
        let t = name(target)
        return cat(name(owner), u16(5), u16(1), u32(60), u16(t.count), t)
    }

    private func response(id: Int, _ q: String, _ records: [[UInt8]]) -> [UInt8] {
        var m = cat(header(id: id, response: true, an: records.count), name(q), u16(1), u16(1))
        for r in records { m += r }
        return m
    }

    private func datagram(_ payload: [UInt8], from: String, _ sport: UInt16, to: String, _ dport: UInt16) -> UDPDatagram
    {
        UDPDatagram(
            source: IPAddress(from)!, destination: IPAddress(to)!, sourcePort: sport, destinationPort: dport,
            payload: payload[...])
    }

    // MARK: CNAME chains

    func testUnrelatedRecordsInAnswerAreIgnored() {
        // An attacker-run server answering for evil.test adds an A record for
        // another name; only the chain from the question counts.
        let m = response(
            id: 7, "evil.test", [a("evil.test", [203, 0, 113, 5]), a("bank.example", [198, 51, 100, 9])])
        let answers = DNSParser.answers(m[...])
        XCTAssertEqual(answers.map(\.address), [IPAddress("203.0.113.5")!])
        XCTAssertEqual(answers.map(\.name), ["evil.test"])
    }

    func testCNAMEChainOutOfOrder() {
        let m = response(
            id: 9, "www.example.com",
            [
                a("edge.cdn.test", [192, 0, 2, 10]),
                cname("alias.cdn.test", "edge.cdn.test"),
                cname("www.example.com", "alias.cdn.test"),
                a("other.test", [192, 0, 2, 99]),
            ])
        let answers = DNSParser.answers(m[...])
        XCTAssertEqual(answers.map(\.address), [IPAddress("192.0.2.10")!])
        XCTAssertEqual(answers.first?.name, "www.example.com")
    }

    func testOwnerMatchingIsCaseInsensitive() {
        let m = response(id: 9, "Example.COM", [a("EXAMPLE.com", [192, 0, 2, 1])])
        XCTAssertEqual(DNSParser.answers(m[...]).first?.name, "example.com")
    }

    func testLabelContainingDotIsRejected() {
        // One label "apple.com" (bytes 9 a p p l e . c o m) must not read as two.
        var m = header(id: 1, response: true, an: 1)
        m += cat([9], Array("apple.com".utf8), [0], u16(1), u16(1))
        m += cat([0xc0, 0x0c], u16(1), u16(1), u32(60), u16(4), [192, 0, 2, 1])
        XCTAssertNil(DNSParser.parse(m[...]))
        XCTAssertTrue(DNSParser.answers(m[...]).isEmpty)
    }

    func testQueriesAndUnusualOpcodes() {
        let q = DNSParser.parse(query(id: 0x4242, "example.org")[...])
        XCTAssertEqual(q?.isResponse, false)
        XCTAssertEqual(q?.id, 0x4242)
        XCTAssertEqual(q?.question, "example.org")
        XCTAssertEqual(q?.questionType, 1)
        XCTAssertEqual(q?.answers, [])
        // Other opcodes, such as NOTIFY and UPDATE, are not lookups.
        var notify = response(id: 1, "example.org", [a("example.org", [192, 0, 2, 1])])
        notify[2] |= 0x20  // opcode 4
        XCTAssertNil(DNSParser.parse(notify[...]))
        // Two questions are not supported (no resolver sends them).
        var two = response(id: 1, "example.org", [a("example.org", [192, 0, 2, 1])])
        two[5] = 2
        XCTAssertNil(DNSParser.parse(two[...]))
    }

    func testEveryRecordCounts() {
        let records = (0..<200).map { i in a("many.test", [192, 0, 2, UInt8(i % 250)]) }
        let m = response(id: 3, "many.test", records)
        XCTAssertEqual(DNSParser.answers(m[...]).count, 200)
    }

    // MARK: UDP extraction

    func testUDPExtractionIPv4AndIPv6() {
        let payload: [UInt8] = [1, 2, 3, 4]
        let udp4 = cat(u16(53000), u16(53), u16(8 + payload.count), u16(0), payload)
        let ip4 = cat(
            [0x45, 0], u16(20 + udp4.count), u16(0), u16(0), [64, 17], u16(0), [192, 168, 1, 20], [1, 1, 1, 1])
        let frame4 = cat([UInt8](repeating: 0, count: 12), [0x08, 0x00], ip4, udp4)
        let d4 = PacketParser.udp(frame: frame4[...], linkHeaderLength: 14)
        XCTAssertEqual(d4?.source, IPAddress("192.168.1.20"))
        XCTAssertEqual(d4?.destination, IPAddress("1.1.1.1"))
        XCTAssertEqual(d4?.sourcePort, 53000)
        XCTAssertEqual(d4?.destinationPort, 53)
        XCTAssertEqual(d4.map { Array($0.payload) }, payload)
        // A query (destination port 53) is not a DNS response payload.
        XCTAssertNil(PacketParser.dnsPayload(frame: frame4[...], linkHeaderLength: 14))

        let udp6 = cat(u16(53), u16(61000), u16(8 + payload.count), u16(0), payload)
        let src6 = IPAddress("2606:4700:4700::1111")!.bytes, dst6 = IPAddress("2001:db8::20")!.bytes
        let ip6 = cat([0x60, 0, 0, 0], u16(udp6.count), [17, 64], src6, dst6)
        let frame6 = cat([30, 0, 0, 0], ip6, udp6)
        let d6 = PacketParser.udp(frame: frame6[...], linkHeaderLength: 4)
        XCTAssertEqual(d6?.source, IPAddress("2606:4700:4700::1111"))
        XCTAssertEqual(d6?.destination, IPAddress("2001:db8::20"))
        XCTAssertEqual(d6?.sourcePort, 53)

        // TCP, fragments, bad lengths and negative offsets are rejected.
        var tcp = frame4
        tcp[14 + 9] = 6
        XCTAssertNil(PacketParser.udp(frame: tcp[...], linkHeaderLength: 14))
        var frag = frame4
        frag[14 + 7] = 1
        XCTAssertNil(PacketParser.udp(frame: frag[...], linkHeaderLength: 14))
        var short = frame4
        short[14 + 20 + 4] = 0
        short[14 + 20 + 5] = 4
        XCTAssertNil(PacketParser.udp(frame: short[...], linkHeaderLength: 14))
        XCTAssertNil(PacketParser.udp(frame: frame4[...], linkHeaderLength: -1))
        XCTAssertNil(PacketParser.udp(frame: frame4[...], linkHeaderLength: frame4.count))
    }

    // MARK: Query tracking

    func testOnlyMatchingResponsesAreTrusted() {
        var t = DNSQueryTracker()
        let now = Date(timeIntervalSince1970: 1000)
        let resp = response(id: 0x1111, "example.com", [a("example.com", [93, 184, 216, 34])])

        // Unsolicited: nothing was asked.
        XCTAssertTrue(t.process(datagram(resp, from: "1.1.1.1", 53, to: "192.168.1.20", 50000), now: now).isEmpty)

        XCTAssertTrue(
            t.process(
                datagram(query(id: 0x1111, "example.com"), from: "192.168.1.20", 50000, to: "1.1.1.1", 53), now: now
            ).isEmpty)
        XCTAssertEqual(t.count, 1)

        // Wrong server, client port, id, question or client address.
        let wrong: [UDPDatagram] = [
            datagram(resp, from: "8.8.8.8", 53, to: "192.168.1.20", 50000),
            datagram(resp, from: "1.1.1.1", 53, to: "192.168.1.20", 50001),
            datagram(
                response(id: 0x1112, "example.com", [a("example.com", [6, 6, 6, 6])]), from: "1.1.1.1", 53,
                to: "192.168.1.20", 50000),
            datagram(
                response(id: 0x1111, "example.net", [a("example.net", [6, 6, 6, 6])]), from: "1.1.1.1", 53,
                to: "192.168.1.20", 50000),
            datagram(resp, from: "1.1.1.1", 53, to: "192.168.1.21", 50000),
            datagram(resp, from: "1.1.1.1", 5353, to: "192.168.1.20", 50000),
        ]
        for d in wrong { XCTAssertTrue(t.process(d, now: now).isEmpty, "\(d)") }

        let ok = t.process(
            datagram(resp, from: "1.1.1.1", 53, to: "192.168.1.20", 50000), now: now.addingTimeInterval(1))
        XCTAssertEqual(ok.map(\.address), [IPAddress("93.184.216.34")!])
        // A replay (or a second forged copy) of the same answer is not accepted again.
        XCTAssertTrue(t.process(datagram(resp, from: "1.1.1.1", 53, to: "192.168.1.20", 50000), now: now).isEmpty)
        XCTAssertEqual(t.count, 0)
    }

    func testLateResponsesAreIgnored() {
        var t = DNSQueryTracker(timeout: 10)
        let now = Date(timeIntervalSince1970: 1000)
        _ = t.process(datagram(query(id: 5, "slow.test"), from: "10.0.0.2", 40000, to: "10.0.0.1", 53), now: now)
        let late = t.process(
            datagram(
                response(id: 5, "slow.test", [a("slow.test", [192, 0, 2, 7])]),
                from: "10.0.0.1", 53, to: "10.0.0.2", 40000), now: now.addingTimeInterval(11))
        XCTAssertTrue(late.isEmpty)
    }

    func testAFloodOfQueriesStaysSmallAndFast() {
        var t = DNSQueryTracker()
        let now = Date(), start = Date()
        for i in 0..<30_000 {
            let d = datagram(query(id: i & 0xffff, "a.co"), from: "10.0.0.\(i % 200 + 1)", 5000, to: "8.8.8.8", 53)
            XCTAssertTrue(t.process(d, now: now).isEmpty)
        }
        XCTAssertLessThanOrEqual(t.count, t.capacity)
        XCTAssertLessThanOrEqual(t.remembered, t.capacity * 3)
        XCTAssertLessThan(Date().timeIntervalSince(start), 10)
    }

    func testExpiryAndCapacity() {
        var t = DNSQueryTracker(capacity: 100, timeout: 5)
        let start = Date(timeIntervalSince1970: 0)
        for i in 0..<1000 {
            let q = query(id: i & 0xffff, "q\(i).test")
            _ = t.process(
                datagram(q, from: "10.0.0.2", UInt16(30000 + i), to: "10.0.0.1", 53),
                now: start.addingTimeInterval(Double(i) / 1000))
        }
        XCTAssertLessThanOrEqual(t.count, 100)
        // The newest query is still matched.
        let r = response(id: 999, "q999.test", [a("q999.test", [192, 0, 2, 1])])
        XCTAssertEqual(
            t.process(datagram(r, from: "10.0.0.1", 53, to: "10.0.0.2", 30999), now: start.addingTimeInterval(1)).count,
            1)
        // After the timeout everything has expired.
        _ = t.process(
            datagram(query(id: 1, "late.test"), from: "10.0.0.2", 1, to: "10.0.0.1", 53),
            now: start.addingTimeInterval(100))
        XCTAssertEqual(t.count, 1)
    }

    func testLongRunsCompactTheirBookkeeping() {
        var t = DNSQueryTracker(capacity: 5000, timeout: 1)
        let start = Date(timeIntervalSince1970: 0)
        for i in 0..<3000 {
            _ = t.process(
                datagram(query(id: i & 0xffff, "c\(i).test"), from: "10.0.0.2", UInt16(1000 + i), to: "10.0.0.1", 53),
                now: start.addingTimeInterval(Double(i) * 0.01))
        }
        // Everything older than one second has gone; the newest still match.
        XCTAssertLessThanOrEqual(t.count, 101)
        let fresh = response(id: 2999, "c2999.test", [a("c2999.test", [192, 0, 2, 1])])
        XCTAssertEqual(
            t.process(datagram(fresh, from: "10.0.0.1", 53, to: "10.0.0.2", 3999), now: start.addingTimeInterval(30))
                .count, 1)
        let stale = response(id: 2000, "c2000.test", [a("c2000.test", [192, 0, 2, 1])])
        XCTAssertEqual(
            t.process(datagram(stale, from: "10.0.0.1", 53, to: "10.0.0.2", 3000), now: start.addingTimeInterval(30))
                .count, 0,
            "sent ten seconds earlier: expired")
    }

    func testIPv6AndMappedAddressesMatch() {
        var t = DNSQueryTracker()
        _ = t.process(datagram(query(id: 77, "v6.test"), from: "2001:db8::2", 41000, to: "2001:db8::53", 53))
        let r = response(
            id: 77, "v6.test",
            [cat(name("v6.test"), u16(28), u16(1), u32(30), u16(16), IPAddress("2001:db8::99")!.bytes)])
        XCTAssertEqual(
            t.process(datagram(r, from: "2001:db8::53", 53, to: "2001:db8::2", 41000)).map(\.address),
            [IPAddress("2001:db8::99")!])
    }

    func testRandomTrafficNeverCrashesOrMatches() {
        var t = DNSQueryTracker(capacity: 64)
        var rng = SystemRandomNumberGenerator()
        for _ in 0..<5000 {
            let len = Int.random(in: 0..<120, using: &rng)
            let junk = (0..<len).map { _ in UInt8.random(in: 0...255, using: &rng) }
            let d = UDPDatagram(
                source: IPAddress(v4: .random(in: 0...UInt32.max, using: &rng)),
                destination: IPAddress(v4: .random(in: 0...UInt32.max, using: &rng)),
                sourcePort: Bool.random(using: &rng) ? 53 : .random(in: 0...65535, using: &rng),
                destinationPort: Bool.random(using: &rng) ? 53 : .random(in: 0...65535, using: &rng),
                payload: junk[...])
            XCTAssertTrue(t.process(d).isEmpty)
            _ = PacketParser.udp(frame: junk[...], linkHeaderLength: Int.random(in: 0...14, using: &rng))
        }
    }

    func testUnusualNamesCannotHideAnAddress() {
        func learned(_ q: String, _ records: [[UInt8]]) -> [String] {
            DNSParser.answers(response(id: 1, q, records)[...]).map { "\($0.name) \($0.address)" }
        }
        let ip: [UInt8] = [45, 66, 77, 88]
        for alias in ["-x.evil.net", "a!b.evil.net", "x-.evil.net"] {
            XCTAssertEqual(
                learned("www.evil.com", [cname("www.evil.com", alias), a(alias, ip)]), ["www.evil.com 45.66.77.88"],
                alias)
        }
        XCTAssertEqual(learned("a-.evil.com", [a("a-.evil.com", ip)]), ["evil.com 45.66.77.88"])
        XCTAssertEqual(learned("-.com", [a("-.com", ip)]), [], "nothing is left of it")
        XCTAssertEqual(learned("evil.com", (0..<80).map { a("evil.com", [45, 66, 77, $0]) }).count, 80)
        // A loop ends.
        XCTAssertEqual(learned("a.com", [cname("a.com", "b.com"), cname("b.com", "a.com"), a("b.com", ip)]).count, 1)
    }

    func testAddressHintsOfHTTPSRecords() {
        let hints = cat(
            u16(1), [0], u16(1), u16(3), [2], Array("h2".utf8), u16(4), u16(8), [45, 66, 77, 88, 45, 66, 77, 89],
            u16(6),
            u16(16), [0x26, 0x06], [UInt8](repeating: 0, count: 13), [9])
        func record(_ data: [UInt8]) -> [UInt8] {
            cat(name("evil.com"), u16(65), u16(1), u32(60), u16(data.count), data)
        }
        XCTAssertEqual(
            DNSParser.answers(response(id: 1, "evil.com", [record(hints)])[...]).map(\.address.description),
            ["45.66.77.88", "45.66.77.89", "2606::9"])
        for n in 0..<hints.count {
            _ = DNSParser.answers(response(id: 1, "evil.com", [record(Array(hints[..<n]))])[...])
        }
    }

    func testUnwantedPacketsCostLittle() {
        // Many long names, as an answer to nothing.
        let long = (0..<4).map { _ in String(repeating: "a", count: 60) }.joined(separator: ".")
        var m = cat(header(id: 9, response: true, an: 110), name(long), u16(1), u16(1))
        for _ in 0..<110 { m += cat([0xc0, 0x0c], u16(5), u16(1), u32(1), u16(2), [0xc0, 0x0c]) }
        let d = UDPDatagram(
            source: IPAddress("9.9.9.9")!, destination: IPAddress("192.168.1.2")!, sourcePort: 53,
            destinationPort: 5000,
            payload: m[...])
        var t = DNSQueryTracker()
        let start = Date()
        for _ in 0..<2000 { XCTAssertTrue(t.process(d).isEmpty) }
        XCTAssertLessThan(Date().timeIntervalSince(start), 2)
    }
}
