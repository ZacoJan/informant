import DNSParser
import InformantCore
import XCTest

final class DNSParserTests: XCTestCase {
    private func name(_ s: String) -> [UInt8] {
        var out: [UInt8] = []
        for label in s.split(separator: ".") {
            out.append(UInt8(label.utf8.count))
            out.append(contentsOf: label.utf8)
        }
        out.append(0)
        return out
    }

    private func u16(_ v: Int) -> [UInt8] { [UInt8(v >> 8), UInt8(v & 0xff)] }
    private func cat(_ parts: [UInt8]...) -> [UInt8] { parts.flatMap { $0 } }
    private func u32(_ v: Int) -> [UInt8] { u16(v >> 16) + u16(v & 0xffff) }

    /// example.com → CNAME edge.example.com → A 93.184.216.34, AAAA 2606:2800::1
    private func response() -> [UInt8] {
        var m = cat(u16(0x1234), u16(0x8180), u16(1), u16(3), u16(0), u16(0))
        m += cat(name("example.com"), u16(1), u16(1))
        let cnameTarget = m.count + 12  // where the CNAME rdata will start
        m += cat([0xc0, 0x0c], u16(5), u16(1), u32(60), u16(7), [4], Array("edge".utf8), [0xc0, 0x0c])
        let ptr: [UInt8] = [0xc0 | UInt8(cnameTarget >> 8), UInt8(cnameTarget & 0xff)]
        m += cat(ptr, u16(1), u16(1), u32(300), u16(4), [93, 184, 216, 34])
        let v6: [UInt8] = [0x26, 0x06, 0x28, 0] + [UInt8](repeating: 0, count: 11) + [1]
        m += cat([0xc0, 0x0c], u16(28), u16(1), u32(120), u16(16), v6)
        return m
    }

    func testAnswersAttributedToQuestion() {
        let a = DNSParser.answers(response()[...])
        XCTAssertEqual(a.count, 2)
        XCTAssertEqual(a[0], DNSParser.Answer(name: "example.com", address: IPAddress("93.184.216.34")!, ttl: 300))
        XCTAssertEqual(a[1].address, IPAddress("2606:2800::1"))
        XCTAssertEqual(a[1].name, "example.com")
    }

    func testRejectsQueriesAndErrors() {
        var q = response()
        q[2] = 0x01  // QR bit clear: a query
        XCTAssertTrue(DNSParser.answers(q[...]).isEmpty)
        var nx = response()
        nx[3] = 0x83  // NXDOMAIN
        XCTAssertTrue(DNSParser.answers(nx[...]).isEmpty)
    }

    func testMalformedInputNeverCrashes() {
        let good = response()
        // Every truncation.
        for n in 0..<good.count { _ = DNSParser.answers(good[0..<n]) }
        // Self-referencing and forward compression pointers.
        var loop = cat(u16(1), u16(0x8180), u16(1), u16(1), u16(0), u16(0))
        loop += cat([0xc0, 0x0c], u16(1), u16(1))
        XCTAssertTrue(DNSParser.answers(loop[...]).isEmpty)
        var forward = cat(u16(1), u16(0x8180), u16(1), u16(1), u16(0), u16(0))
        forward += cat([0xc0, 0x20], u16(1), u16(1))
        XCTAssertTrue(DNSParser.answers(forward[...]).isEmpty)
        // Random bytes.
        var rng = SystemRandomNumberGenerator()
        for _ in 0..<2000 {
            var b = good
            for _ in 0..<4 { b[Int.random(in: 0..<b.count, using: &rng)] = UInt8.random(in: 0...255, using: &rng) }
            _ = DNSParser.answers(b[...])
            let junk = (0..<Int.random(in: 0..<300, using: &rng)).map { _ in UInt8.random(in: 0...255, using: &rng) }
            _ = DNSParser.answers(junk[...])
            _ = PacketParser.bpfFrames(junk[...])
            _ = PacketParser.dnsPayload(frame: junk[...], linkHeaderLength: 14)
        }
    }

    func testOverlongNameRejected() {
        var m = cat(u16(1), u16(0x8180), u16(1), u16(1), u16(0), u16(0))
        for _ in 0..<5 { m += cat([63], [UInt8](repeating: 0x61, count: 63)) }
        m += cat([0], u16(1), u16(1))
        XCTAssertTrue(DNSParser.answers(m[...]).isEmpty)
    }

    private func udpIPv4(payload: [UInt8], srcPort: Int = 53) -> [UInt8] {
        let udp = cat(u16(srcPort), u16(50000), u16(8 + payload.count), u16(0), payload)
        let ip = cat(
            [0x45, 0], u16(20 + udp.count), u16(0), u16(0x4000), [64, 17], u16(0), [8, 8, 8, 8, 192, 168, 1, 2])
        return ip + udp
    }

    func testPacketExtraction() {
        let dns = response()
        let ether: [UInt8] = [UInt8](repeating: 0, count: 12) + [0x08, 0x00]
        let frame = ether + udpIPv4(payload: dns)
        XCTAssertEqual(PacketParser.dnsPayload(frame: frame[...], linkHeaderLength: 14).map(Array.init), dns)
        XCTAssertNil(
            PacketParser.dnsPayload(frame: (ether + udpIPv4(payload: dns, srcPort: 5353))[...], linkHeaderLength: 14))

        // IPv6 over a utun (DLT_NULL, 4-byte header).
        let udp = cat(u16(53), u16(40000), u16(8 + dns.count), u16(0), dns)
        let v6 = cat([0x60, 0, 0, 0], u16(udp.count), [17, 64], [UInt8](repeating: 0x20, count: 32))
        let null: [UInt8] = [30, 0, 0, 0]
        let frame6 = cat(null, v6, udp)
        XCTAssertEqual(PacketParser.dnsPayload(frame: frame6[...], linkHeaderLength: 4).map(Array.init), dns)
    }

    func testBPFBufferSplitting() {
        func record(_ data: [UInt8]) -> [UInt8] {
            let len = UInt32(data.count)
            let lenBytes: [UInt8] = withUnsafeBytes(of: len.littleEndian) { Array($0) }
            var r = cat([UInt8](repeating: 0, count: 8), lenBytes, lenBytes, [18, 0], data)
            while r.count % 4 != 0 { r.append(0) }
            return r
        }
        let buf = record([1, 2, 3]) + record([4, 5, 6, 7, 8])
        let frames = PacketParser.bpfFrames(buf[...]).map(Array.init)
        XCTAssertEqual(frames, [[1, 2, 3], [4, 5, 6, 7, 8]])
    }
}
