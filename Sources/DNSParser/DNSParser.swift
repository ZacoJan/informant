import Foundation
import InformantCore

/// Parses captured DNS messages. Input is untrusted: every read is bounds
/// checked, and malformed packets produce nothing.
public enum DNSParser {
    public struct Answer: Equatable {
        public var name: String
        public var address: IPAddress
        public var ttl: UInt32

        public init(name: String, address: IPAddress, ttl: UInt32) {
            self.name = name
            self.address = address
            self.ttl = ttl
        }
    }

    /// A parsed message with exactly one question.
    public struct Message: Equatable {
        public var id: UInt16
        public var isResponse: Bool
        public var question: String
        public var questionType: UInt16
        /// Addresses reached from the question through CNAMEs, named after
        /// the question. Empty for queries and errors.
        public var answers: [Answer]
    }

    static let maxNameJumps = 32
    static let maxRecords = 64
    static let maxChainLength = 16

    /// Returns the address answers of a successful response (see `Message.answers`).
    public static func answers(_ msg: ArraySlice<UInt8>) -> [Answer] {
        guard let m = parse(msg), m.isResponse else { return [] }
        return m.answers
    }

    public static func parse(_ msg: ArraySlice<UInt8>) -> Message? {
        let m = Array(msg)
        guard m.count >= 12, m.count <= 65535 else { return nil }
        let id = UInt16(m[0]) << 8 | UInt16(m[1])
        let flags = UInt16(m[2]) << 8 | UInt16(m[3])
        let isResponse = flags & 0x8000 != 0
        let opcode = (flags >> 11) & 0xf
        let rcode = flags & 0x000f
        let qd = Int(UInt16(m[4]) << 8 | UInt16(m[5]))
        let an = Int(UInt16(m[6]) << 8 | UInt16(m[7]))
        guard opcode == 0, qd == 1 else { return nil }

        guard let (qname, afterQ) = readName(m, 12), afterQ + 4 <= m.count,
            let question = Domain.normalize(qname)
        else { return nil }
        let qtype = UInt16(m[afterQ]) << 8 | UInt16(m[afterQ + 1])
        var message = Message(id: id, isResponse: isResponse, question: question, questionType: qtype, answers: [])
        guard isResponse, rcode == 0, an > 0 else { return message }

        // Keep only records on the CNAME chain from the question, like a
        // resolver does. Unrelated extra records are ignored.
        struct Record {
            var owner: String
            var type: UInt16
            var ttl: UInt32
            var rdata: Range<Int>
        }
        var records = [Record]()
        var pos = afterQ + 4
        for _ in 0..<min(an, maxRecords) {
            guard let (ownerRaw, afterName) = readName(m, pos), afterName + 10 <= m.count else { break }
            let type = UInt16(m[afterName]) << 8 | UInt16(m[afterName + 1])
            let cls = UInt16(m[afterName + 2]) << 8 | UInt16(m[afterName + 3])
            let ttl =
                UInt32(m[afterName + 4]) << 24 | UInt32(m[afterName + 5]) << 16
                | UInt32(m[afterName + 6]) << 8 | UInt32(m[afterName + 7])
            let rdlen = Int(UInt16(m[afterName + 8]) << 8 | UInt16(m[afterName + 9]))
            let rdata = afterName + 10
            guard rdata + rdlen <= m.count else { break }
            if cls == 1, let owner = Domain.normalize(ownerRaw) {
                records.append(Record(owner: owner, type: type, ttl: ttl, rdata: rdata..<rdata + rdlen))
            }
            pos = rdata + rdlen
        }

        var chain: Set<String> = [question]
        for _ in 0..<maxChainLength {
            var grew = false
            for r in records where r.type == 5 && chain.contains(r.owner) {
                if let (target, _) = readName(m, r.rdata.lowerBound), let t = Domain.normalize(target),
                    chain.insert(t).inserted
                {
                    grew = true
                }
            }
            if !grew { break }
        }
        for r in records where chain.contains(r.owner) {
            if r.type == 1, r.rdata.count == 4, let ip = IPAddress(bytes: m[r.rdata]) {
                message.answers.append(Answer(name: question, address: ip, ttl: r.ttl))
            } else if r.type == 28, r.rdata.count == 16, let ip = IPAddress(bytes: m[r.rdata]) {
                message.answers.append(Answer(name: question, address: ip, ttl: r.ttl))
            }
        }
        return message
    }

    /// Reads a possibly compressed name. Returns the name and the offset after it.
    static func readName(_ m: [UInt8], _ start: Int) -> (String, Int)? {
        var labels = [String]()
        var pos = start
        var end: Int? = nil
        var jumps = 0
        var total = 0
        while true {
            guard pos >= 0, pos < m.count else { return nil }
            let len = Int(m[pos])
            if len == 0 {
                if end == nil { end = pos + 1 }
                break
            }
            switch len & 0xc0 {
            case 0xc0:
                guard pos + 1 < m.count else { return nil }
                let target = (len & 0x3f) << 8 | Int(m[pos + 1])
                if end == nil { end = pos + 2 }
                jumps += 1
                // Only backward pointers are valid. This also prevents loops.
                guard jumps <= maxNameJumps, target < pos else { return nil }
                pos = target
            case 0x00:
                guard pos + 1 + len <= m.count else { return nil }
                total += len + 1
                guard total <= 255 else { return nil }
                let bytes = m[(pos + 1)...(pos + len)]
                // A dot inside a label would make one label look like several.
                guard !bytes.contains(0x2e), let label = String(bytes: bytes, encoding: .ascii) else { return nil }
                labels.append(label)
                pos += 1 + len
            default:
                return nil
            }
        }
        guard let e = end else { return nil }
        return (labels.joined(separator: "."), e)
    }
}

/// A UDP datagram extracted from a captured link-layer frame.
public struct UDPDatagram: Equatable {
    public var source: IPAddress
    public var destination: IPAddress
    public var sourcePort: UInt16
    public var destinationPort: UInt16
    public var payload: ArraySlice<UInt8>

    public init(
        source: IPAddress, destination: IPAddress, sourcePort: UInt16, destinationPort: UInt16,
        payload: ArraySlice<UInt8>
    ) {
        self.source = source
        self.destination = destination
        self.sourcePort = sourcePort
        self.destinationPort = destinationPort
        self.payload = payload
    }
}

/// Extracts UDP payloads from link-layer frames and splits BPF read buffers.
public enum PacketParser {
    /// The UDP datagram in an unfragmented IPv4 packet, or an IPv6 packet
    /// without extension headers. Nil for anything else.
    public static func udp(frame: ArraySlice<UInt8>, linkHeaderLength: Int) -> UDPDatagram? {
        guard linkHeaderLength >= 0 else { return nil }
        let base = frame.startIndex + linkHeaderLength
        guard base < frame.endIndex else { return nil }
        let version = frame[base] >> 4
        var udp: Int
        let src: IPAddress, dst: IPAddress
        if version == 4 {
            let ihl = Int(frame[base] & 0x0f) * 4
            guard ihl >= 20, base + ihl + 8 <= frame.endIndex, frame[base + 9] == 17 else { return nil }
            let fragment = (UInt16(frame[base + 6]) << 8 | UInt16(frame[base + 7])) & 0x3fff
            guard fragment == 0,
                let s = IPAddress(bytes: frame[(base + 12)..<(base + 16)]),
                let d = IPAddress(bytes: frame[(base + 16)..<(base + 20)])
            else { return nil }
            src = s
            dst = d
            udp = base + ihl
        } else if version == 6 {
            guard base + 48 <= frame.endIndex, frame[base + 6] == 17,
                let s = IPAddress(bytes: frame[(base + 8)..<(base + 24)]),
                let d = IPAddress(bytes: frame[(base + 24)..<(base + 40)])
            else { return nil }
            src = s
            dst = d
            udp = base + 40
        } else {
            return nil
        }
        let srcPort = UInt16(frame[udp]) << 8 | UInt16(frame[udp + 1])
        let dstPort = UInt16(frame[udp + 2]) << 8 | UInt16(frame[udp + 3])
        let udpLen = Int(UInt16(frame[udp + 4]) << 8 | UInt16(frame[udp + 5]))
        guard udpLen >= 8 else { return nil }
        let payloadEnd = min(udp + udpLen, frame.endIndex)
        guard udp + 8 <= payloadEnd else { return nil }
        return UDPDatagram(
            source: src.unmapped, destination: dst.unmapped, sourcePort: srcPort,
            destinationPort: dstPort, payload: frame[(udp + 8)..<payloadEnd])
    }

    /// UDP payload of an IPv4/IPv6 packet whose source port is 53.
    public static func dnsPayload(frame: ArraySlice<UInt8>, linkHeaderLength: Int) -> ArraySlice<UInt8>? {
        guard let d = udp(frame: frame, linkHeaderLength: linkHeaderLength), d.sourcePort == 53 else { return nil }
        return d.payload
    }

    /// Splits a BPF read buffer into frames (macOS `struct bpf_hdr` layout,
    /// 4-byte aligned).
    public static func bpfFrames(_ buf: ArraySlice<UInt8>) -> [ArraySlice<UInt8>] {
        var out = [ArraySlice<UInt8>]()
        var pos = buf.startIndex
        while pos + 18 <= buf.endIndex {
            func u32(_ o: Int) -> Int {
                Int(UInt32(buf[o]) | UInt32(buf[o + 1]) << 8 | UInt32(buf[o + 2]) << 16 | UInt32(buf[o + 3]) << 24)
            }
            let caplen = u32(pos + 8)
            let hdrlen = Int(UInt16(buf[pos + 16]) | UInt16(buf[pos + 17]) << 8)
            guard hdrlen >= 18, caplen >= 0 else { break }
            let start = pos + hdrlen
            let end = start + caplen
            guard end <= buf.endIndex else { break }
            out.append(buf[start..<end])
            let next = pos + ((hdrlen + caplen + 3) & ~3)
            guard next > pos else { break }
            pos = next
        }
        return out
    }
}

/// Remembers DNS queries this Mac sent, and accepts only responses that
/// match one: same server, client address and port, transaction id and
/// question, within `timeout` seconds. This stops forged responses from
/// planting hostnames or adding addresses to domain rules.
public struct DNSQueryTracker {
    struct Key: Hashable {
        var client: IPAddress
        var clientPort: UInt16
        var server: IPAddress
        var id: UInt16
        var question: String
    }

    public let capacity: Int
    public let timeout: TimeInterval
    private var pending: [Key: Date] = [:]
    private var order: [(Key, Date)] = []
    private var head = 0

    public init(capacity: Int = 4096, timeout: TimeInterval = 15) {
        self.capacity = capacity
        self.timeout = timeout
    }

    public var count: Int { pending.count }

    /// Processes one captured datagram. Returns the trusted answers if it is
    /// a response to an outstanding query.
    public mutating func process(_ d: UDPDatagram, now: Date = Date()) -> [DNSParser.Answer] {
        guard let m = DNSParser.parse(d.payload) else { return [] }
        if !m.isResponse {
            guard d.destinationPort == 53 else { return [] }
            insert(
                Key(client: d.source, clientPort: d.sourcePort, server: d.destination, id: m.id, question: m.question),
                now: now)
            return []
        }
        guard d.sourcePort == 53 else { return [] }
        let key = Key(
            client: d.destination, clientPort: d.destinationPort, server: d.source, id: m.id, question: m.question)
        guard let sent = pending.removeValue(forKey: key), now.timeIntervalSince(sent) <= timeout else { return [] }
        return m.answers
    }

    private mutating func insert(_ key: Key, now: Date) {
        expire(now: now)
        if pending.count >= capacity, let oldest = pending.min(by: { $0.value < $1.value }) {
            pending.removeValue(forKey: oldest.key)
        }
        pending[key] = now
        order.append((key, now))
    }

    private mutating func expire(now: Date) {
        while head < order.count, now.timeIntervalSince(order[head].1) > timeout {
            let (k, t) = order[head]
            if pending[k] == t { pending.removeValue(forKey: k) }
            head += 1
        }
        if head > 1024, head * 2 > order.count {
            order.removeFirst(head)
            head = 0
        }
    }
}
