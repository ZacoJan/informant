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
    static let maxChainLength = 16

    /// A name as bytes: each label with its length in front, in lower case. DNS allows any bytes
    /// in a name, so names are compared like this, and text is made only of what is shown.
    typealias Name = [UInt8]

    /// The start of a message, which is all that is read before it is known to be wanted.
    struct Head {
        var id: UInt16
        var isResponse: Bool
        var question: Name
        var questionType: UInt16
        fileprivate var bytes: [UInt8]
        fileprivate var records: Int
        fileprivate var firstRecord: Int
    }

    static func head(_ msg: ArraySlice<UInt8>) -> Head? {
        guard msg.count >= 12, msg.count <= 65535 else { return nil }
        let m = Array(msg)
        let flags = u16(m, 2)
        let opcode = (flags >> 11) & 0xf
        guard opcode == 0, u16(m, 4) == 1, let (question, end) = readName(m, 12), end + 4 <= m.count,
            !question.isEmpty
        else { return nil }
        return Head(
            id: u16(m, 0), isResponse: flags & 0x8000 != 0, question: question, questionType: u16(m, end), bytes: m,
            records: flags & 0x000f == 0 ? Int(u16(m, 6)) : 0, firstRecord: end + 4)
    }

    public static func parse(_ msg: ArraySlice<UInt8>) -> Message? {
        guard let h = head(msg), let question = hostname(h.question) else { return nil }
        return Message(
            id: h.id, isResponse: h.isResponse, question: question, questionType: h.questionType, answers: answers(h))
    }

    /// Follows the CNAME chain from the question, like a resolver does. Unrelated extra records
    /// are ignored.
    static func answers(_ h: Head) -> [Answer] {
        guard h.isResponse, h.records > 0, let question = hostname(h.question) else { return [] }
        struct Record {
            var owner: Name
            var type: UInt16
            var ttl: UInt32
            var data: Range<Int>
        }
        let m = h.bytes
        var records = [Record]()
        var aliases: [Name: [Name]] = [:]
        var pos = h.firstRecord
        for _ in 0..<h.records {
            guard let (owner, end) = readName(m, pos), end + 10 <= m.count else { break }
            let type = u16(m, end)
            let data = end + 10
            let next = data + Int(u16(m, end + 8))
            guard next <= m.count else { break }
            if u16(m, end + 2) == 1 {
                let ttl = UInt32(u16(m, end + 4)) << 16 | UInt32(u16(m, end + 6))
                if type == 5 {
                    if let (target, _) = readName(m, data) { aliases[owner, default: []].append(target) }
                } else if [1, 28, 65].contains(type) {
                    records.append(Record(owner: owner, type: type, ttl: ttl, data: data..<next))
                }
            }
            pos = next
        }

        var chain: Set<Name> = [h.question]
        var newest = [h.question]
        for _ in 0..<maxChainLength where !newest.isEmpty {
            newest = newest.flatMap { aliases[$0] ?? [] }.filter { chain.insert($0).inserted }
        }
        var out = [Answer]()
        func add(_ address: Range<Int>, _ ttl: UInt32) {
            if let ip = IPAddress(bytes: m[address]) { out.append(Answer(name: question, address: ip, ttl: ttl)) }
        }
        for r in records where chain.contains(r.owner) {
            switch r.type {
            case 1 where r.data.count == 4, 28 where r.data.count == 16: add(r.data, r.ttl)
            case 65: for hint in addressHints(m, r.data) { add(hint, r.ttl) }
            default: break
            }
        }
        return out
    }

    /// Where the addresses in an HTTPS record (RFC 9460) are. Browsers may connect to them
    /// without asking for the address itself.
    private static func addressHints(_ m: [UInt8], _ data: Range<Int>) -> [Range<Int>] {
        guard data.count > 2, let (_, end) = readName(m, data.lowerBound + 2) else { return [] }
        var out = [Range<Int>]()
        var pos = end
        while pos + 4 <= data.upperBound {
            let key = u16(m, pos)
            let value = pos + 4
            let next = value + Int(u16(m, pos + 2))
            guard next <= data.upperBound else { break }
            if let size = key == 4 ? 4 : key == 6 ? 16 : nil, (next - value) % size == 0 {
                out += stride(from: value, to: next, by: size).map { $0..<$0 + size }
            }
            pos = next
        }
        return out
    }

    private static func u16(_ m: [UInt8], _ i: Int) -> UInt16 { UInt16(m[i]) << 8 | UInt16(m[i + 1]) }

    /// The name as text. If some label is not valid in a hostname, the part after it: whoever
    /// runs a domain can put anything in front of it, and must not escape a rule that way.
    static func hostname(_ name: Name) -> String? {
        var labels = [ArraySlice<UInt8>]()
        var i = 0
        while i < name.count {
            labels.append(name[(i + 1)...(i + Int(name[i]))])
            i += 1 + Int(name[i])
        }
        for start in labels.indices {
            // A dot inside a label would make one label look like several.
            guard !labels[start...].contains(where: { $0.contains(0x2e) }) else { continue }
            let text = labels[start...].map { String(decoding: $0, as: UTF8.self) }.joined(separator: ".")
            if let host = Domain.normalize(text) { return start > 0 && labels.count - start < 2 ? nil : host }
        }
        return nil
    }

    /// Reads a possibly compressed name. Returns it and the offset after it.
    static func readName(_ m: [UInt8], _ start: Int) -> (Name, Int)? {
        var out = Name()
        var pos = start
        var end: Int? = nil
        var jumps = 0
        while true {
            guard pos >= 0, pos < m.count else { return nil }
            let len = Int(m[pos])
            if len == 0 { return (out, end ?? pos + 1) }
            switch len & 0xc0 {
            case 0xc0:
                guard pos + 1 < m.count else { return nil }
                let target = (len & 0x3f) << 8 | Int(m[pos + 1])
                if end == nil { end = pos + 2 }
                jumps += 1
                // Only backward pointers are valid. The limit on jumps stops loops.
                guard jumps <= maxNameJumps, target < pos else { return nil }
                pos = target
            case 0x00:
                guard pos + 1 + len <= m.count, out.count + len + 1 <= 255 else { return nil }
                out.append(UInt8(len))
                for c in m[(pos + 1)...(pos + len)] { out.append((0x41...0x5a).contains(c) ? c + 32 : c) }
                pos += 1 + len
            default:
                return nil
            }
        }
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

/// Remembers the DNS queries it sees, and accepts only responses that match
/// one: same server, client address and port, transaction id and question,
/// within `timeout` seconds. A forged response alone does nothing. Someone on
/// the same network could still forge the query too.
public struct DNSQueryTracker {
    struct Key: Hashable {
        var client: IPAddress
        var clientPort: UInt16
        var server: IPAddress
        var id: UInt16
        var question: DNSParser.Name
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
    var remembered: Int { order.count }

    /// Processes one captured datagram. Returns the trusted answers if it is
    /// a response to an outstanding query.
    public mutating func process(_ d: UDPDatagram, now: Date = Date()) -> [DNSParser.Answer] {
        // Anyone can send packets here, so do little work for those that are not wanted.
        guard d.destinationPort == 53 || d.sourcePort == 53, let m = DNSParser.head(d.payload) else { return [] }
        if !m.isResponse {
            // A query to oneself only comes from someone who also forges the answer.
            guard d.destinationPort == 53, d.source != d.destination else { return [] }
            insert(
                Key(client: d.source, clientPort: d.sourcePort, server: d.destination, id: m.id, question: m.question),
                now: now)
            return []
        }
        guard d.sourcePort == 53 else { return [] }
        let key = Key(
            client: d.destination, clientPort: d.destinationPort, server: d.source, id: m.id, question: m.question)
        guard let sent = pending.removeValue(forKey: key), now.timeIntervalSince(sent) <= timeout else { return [] }
        return DNSParser.answers(m)
    }

    private mutating func insert(_ key: Key, now: Date) {
        // Anyone on the network can send queries, so a flood of them must stay cheap.
        while head < order.count, order.count - head >= capacity || now.timeIntervalSince(order[head].1) > timeout {
            forgetOldest()
        }
        pending[key] = now
        order.append((key, now))
    }

    private mutating func forgetOldest() {
        let (k, t) = order[head]
        if pending[k] == t { pending.removeValue(forKey: k) }
        head += 1
        if head > 1024, head * 2 > order.count {
            order.removeFirst(head)
            head = 0
        }
    }
}
