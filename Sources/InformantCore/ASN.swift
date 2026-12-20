import Foundation

/// Autonomous system numbers: each one is the network of a single provider.
public enum ASN {
    /// Parses "AS64500" or "64500". Private and reserved numbers are refused.
    public static func parse(_ text: String) -> UInt32? {
        guard let n = number(text[...]), isPublic(n) else { return nil }
        return n
    }

    /// The same, but only with the "AS" in front, so that other numbers in a
    /// list are not mistaken for networks.
    static func parsePrefixed(_ text: Substring) -> UInt32? {
        guard text.lowercased().hasPrefix("as") else { return nil }
        return parse(String(text))
    }

    private static func number(_ text: Substring) -> UInt32? {
        let digits = text.lowercased().hasPrefix("as") ? text.dropFirst(2) : text
        guard (1...10).contains(digits.utf8.count), digits.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }) else {
            return nil
        }
        return UInt32(digits)
    }

    public static func isPublic(_ n: UInt32) -> Bool {
        n > 0 && n != 23456 && !(64496...131071).contains(n) && n < 4_200_000_000
    }

    /// Networks that a large part of the internet runs on. A list can never
    /// block them, only the user by hand.
    public static let shared: [UInt32: String] = [
        714: "Apple", 6185: "Apple", 15169: "Google", 396982: "Google Cloud", 8075: "Microsoft",
        19527: "Google", 36040: "Google", 43515: "Google", 8068: "Microsoft", 8069: "Microsoft", 8074: "Microsoft",
        12076: "Microsoft", 63293: "Meta",
        16509: "Amazon", 14618: "Amazon", 13335: "Cloudflare", 209242: "Cloudflare", 54113: "Fastly",
        20940: "Akamai", 16625: "Akamai", 32934: "Meta", 36459: "GitHub", 2906: "Netflix",
    ]
}

/// The addresses of one network, from the public routing table.
public struct ASNetwork: Equatable, Sendable {
    public var name: String
    public var cidrs: [CIDR]

    public init(name: String, cidrs: [CIDR]) {
        self.name = name
        self.cidrs = cidrs
    }
}

/// Reads the iptoasn.com table (start, end, number, country, name, separated by
/// tabs) in pieces and keeps only the wanted networks.
public struct ASNTableScanner {
    private var networks: [UInt32: ASNetwork]
    private var partial: [UInt8] = []
    public private(set) var rows = 0
    private var ranges = 0
    /// Far more than any network has. A crafted table could need all memory.
    static let maxRanges = 400_000

    /// Longer than any real line.
    static let maxLine = 1024

    public init(wanted: Set<UInt32>) {
        networks = Dictionary(uniqueKeysWithValues: wanted.map { ($0, ASNetwork(name: "", cidrs: [])) })
    }

    public mutating func consume(_ bytes: UnsafeBufferPointer<UInt8>) {
        var start = 0
        while start < bytes.count {
            guard let end = bytes[start...].firstIndex(of: 0x0a) else {
                if partial.count + bytes.count - start <= ASNTableScanner.maxLine {
                    partial.append(contentsOf: bytes[start...])
                }
                return
            }
            if partial.isEmpty {
                line(UnsafeBufferPointer(rebasing: bytes[start..<end]))
            } else {
                partial.append(contentsOf: bytes[start..<end])
                let whole = partial
                partial.removeAll(keepingCapacity: true)
                whole.withUnsafeBufferPointer { line($0) }
            }
            start = end + 1
        }
    }

    /// All wanted networks. One that has no addresses at the moment is empty.
    public mutating func finish() -> [UInt32: ASNetwork] {
        let last = partial
        partial = []
        last.withUnsafeBufferPointer { line($0) }
        return networks
    }

    private mutating func line(_ l: UnsafeBufferPointer<UInt8>) {
        guard l.count <= ASNTableScanner.maxLine else { return }
        // Most lines are for other networks: look at the number first.
        var tabs = 0
        var i = 0
        while i < l.count, tabs < 2 {
            if l[i] == 0x09 { tabs += 1 }
            i += 1
        }
        guard tabs == 2 else { return }
        rows += 1
        var n: UInt64 = 0
        while i < l.count, l[i] != 0x09 {
            guard l[i] >= 0x30, l[i] <= 0x39, n <= UInt64(UInt32.max) else { return }
            n = n * 10 + UInt64(l[i] - 0x30)
            i += 1
        }
        guard let number = UInt32(exactly: n), networks[number] != nil else { return }
        let f = String(decoding: l, as: UTF8.self).split(separator: "\t", omittingEmptySubsequences: false)
        guard f.count >= 5, let a = IPAddress(String(f[0])), let b = IPAddress(String(f[1])) else { return }
        guard ranges < ASNTableScanner.maxRanges else { return }
        let new = CIDR.covering(a, b)
        ranges += new.count
        networks[number]!.cidrs += new
        if networks[number]!.name.isEmpty { networks[number]!.name = ASNRanges.cleanName(f[4]) }
    }
}

/// The text format for resolved networks, from the helper and on disk: an
/// "AS<number> <name>" line for each, followed by its prefixes.
public enum ASNRanges {
    public static let maxEntries = 100_000

    static func cleanName(_ s: some StringProtocol) -> String {
        AppInfo.cleanName(String(s.trimmingCharacters(in: .whitespaces)), limit: 64)
    }

    /// Reserved and overly broad ranges are left out, as in every list.
    public static func text(_ networks: [UInt32: ASNetwork]) -> String {
        var left = maxEntries
        var out = ""
        for (n, net) in networks.sorted(by: { $0.key < $1.key }) {
            out += "AS\(n) \(net.name)\n"
            // Merging can join neighbours into a range too broad to read back, so split those.
            for merged in CIDRSet(net.cidrs.filter(FeedParser.isUsable)).cidrs {
                for c in ASNRanges.split(merged) where left > 0 {
                    out += "\(c)\n"
                    left -= 1
                }
            }
        }
        return out
    }

    /// The range as pieces no broader than a list may hold (/8 for IPv4, /16 for IPv6).
    static func split(_ c: CIDR) -> [CIDR] {
        let widest = c.family == .v4 ? 8 : 16
        guard c.prefix < widest else { return [c] }
        let count = 1 << (widest - c.prefix)
        let step = U128.one << (c.family.bitWidth - widest)
        var out = [CIDR]()
        var value = c.network.value
        for _ in 0..<count {
            if let piece = CIDR(address: IPAddress(family: c.family, value: value), prefix: widest) {
                out.append(piece)
            }
            value = value &+ step
        }
        return out
    }

    /// Nil if any line is malformed, or names a network that was not asked for.
    public static func parse(_ text: String, wanted: Set<UInt32>? = nil) -> [UInt32: ASNetwork]? {
        var out = [UInt32: ASNetwork]()
        var current: UInt32?
        var net = ASNetwork(name: "", cidrs: [])
        var total = 0
        for line in text.split(separator: "\n") where !line.hasPrefix("#") {
            if line.hasPrefix("AS") {
                // By byte: an accent after the space would make both one character.
                let space = line.utf8.firstIndex(of: 0x20)
                guard let n = ASN.parsePrefixed(line[..<(space ?? line.endIndex)]), wanted?.contains(n) ?? true,
                    out[n] == nil, n != current
                else { return nil }
                if let c = current { out[c] = net }
                current = n
                net = ASNetwork(name: space.map { cleanName(line[line.utf8.index(after: $0)...]) } ?? "", cidrs: [])
            } else {
                guard current != nil, let c = CIDR(String(line)), FeedParser.isUsable(c) else { return nil }
                total += 1
                guard total <= maxEntries else { return nil }
                net.cidrs.append(c)
            }
        }
        if let c = current { out[c] = net }
        return out
    }
}
