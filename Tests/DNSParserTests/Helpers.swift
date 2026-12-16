import DNSParser

extension DNSParser {
    /// The addresses in a response; empty for anything else.
    static func answers(_ msg: ArraySlice<UInt8>) -> [Answer] {
        guard let m = parse(msg), m.isResponse else { return [] }
        return m.answers
    }
}

extension PacketParser {
    /// The payload of a UDP packet sent from port 53.
    static func dnsPayload(frame: ArraySlice<UInt8>, linkHeaderLength: Int) -> ArraySlice<UInt8>? {
        guard let d = udp(frame: frame, linkHeaderLength: linkHeaderLength), d.sourcePort == 53 else { return nil }
        return d.payload
    }
}
