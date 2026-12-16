import Foundation

/// Finds addresses, ranges and network numbers in lists. The input may come
/// from anyone, so this works on raw bytes in a single pass: time grows with
/// size alone, and nothing is copied but the short piece being looked at.
public enum FeedParser {
    public static let maxNetworks = 2000

    static func isUsable(_ c: CIDR) -> Bool {
        !SpecialRanges.isTooBroad(c) && !SpecialRanges.reserved.overlaps(c)
    }

    /// Parses a plain-text list: one address, prefix, "first-last" range or
    /// "AS" number per line, with `#` or `;` comments. Reserved, private and
    /// overly broad entries are dropped.
    public static func parse(_ text: String, maxEntries: Int = FeedCatalog.maxEntries) -> FeedParseResult {
        withBytes(text) { parse($0, maxEntries: maxEntries) }
    }

    /// Reads a plain list strictly, and anything else, including a web page,
    /// by looking for entries in it.
    public static func read(_ text: String, maxEntries: Int = FeedCatalog.maxEntries) -> FeedParseResult {
        withBytes(text) { read($0, maxEntries: maxEntries) }
    }

    public static func read(_ data: Data, maxEntries: Int = FeedCatalog.maxEntries) -> FeedParseResult {
        data.withUnsafeBytes { read($0.bindMemory(to: UInt8.self), maxEntries: maxEntries) }
    }

    typealias Bytes = UnsafeBufferPointer<UInt8>

    private static func withBytes(_ text: String, _ body: (Bytes) -> FeedParseResult) -> FeedParseResult {
        var text = text
        return text.withUTF8(body)
    }

    private static func read(_ b: Bytes, maxEntries: Int) -> FeedParseResult {
        if b.count >= 2, (b[0] == 0xff && b[1] == 0xfe) || (b[0] == 0xfe && b[1] == 0xff) {
            // UTF-16, as some Windows programs save it. Everything that matters is ASCII.
            return b.filter { $0 != 0 && $0 < 0x80 }.withUnsafeBufferPointer { read($0, maxEntries: maxEntries) }
        }
        if isPage(b) { return pageText(b).withUnsafeBufferPointer { extract($0, maxEntries: maxEntries) } }
        let plain = parse(b, maxEntries: maxEntries)
        return plain.count > 0 ? plain : extract(b, maxEntries: maxEntries)
    }

    // MARK: Collecting

    private struct Collector {
        var result = FeedParseResult()
        var seen = Set<CIDR>()
        var networks = Set<UInt32>()
        let maxEntries: Int

        var isFull: Bool { result.entries.count >= maxEntries }

        /// Returns false if the entry may not be used by a list.
        mutating func add(_ cidrs: [CIDR]) -> Bool {
            guard !cidrs.isEmpty, cidrs.allSatisfy(isUsable) else { return false }
            for c in cidrs where !isFull && seen.insert(c).inserted { result.entries.append(c) }
            return true
        }

        mutating func add(_ asn: UInt32) -> Bool {
            guard ASN.shared[asn] == nil else { return false }
            if networks.count < maxNetworks, networks.insert(asn).inserted { result.asns.append(asn) }
            return true
        }
    }

    /// Longer than any entry: two full IPv6 addresses and a dash.
    private static let maxToken = 96

    private static func isNewline(_ c: UInt8) -> Bool { (0x0a...0x0d).contains(c) }

    /// Whether a piece of text could be an address at all. Most are not, and
    /// this is much cheaper than trying.
    private static func looksLikeAddress(_ t: some Collection<UInt8>) -> Bool {
        var separator = false
        for c in t {
            switch c {
            case 0x30...0x39, 0x41...0x46, 0x61...0x66, 0x2f, 0x2d: break
            case 0x2e, 0x3a: separator = true
            default: return false
            }
        }
        return separator
    }

    private static func looksLikeNumber(_ t: some BidirectionalCollection<UInt8>) -> Bool {
        guard let first = t.first, let last = t.last else { return false }
        return (0x30...0x39).contains(last) && (first == 0x41 || first == 0x61)
    }

    // MARK: Plain lists

    private static func parse(_ b: Bytes, maxEntries: Int) -> FeedParseResult {
        var out = Collector(maxEntries: maxEntries)
        var i = b.starts(with: [0xef, 0xbb, 0xbf]) ? 3 : 0
        func isGap(_ c: UInt8) -> Bool { c == 0x20 || c == 0x09 || c == 0x2c }
        while i < b.count, !out.isFull {
            // The first word of the line, up to a comment.
            while i < b.count, isGap(b[i]) || isNewline(b[i]) { i += 1 }
            let start = i
            while i < b.count, !isGap(b[i]), !isNewline(b[i]), b[i] != 0x23, b[i] != 0x3b { i += 1 }
            let word = b[start..<i]
            while i < b.count, !isNewline(b[i]) { i += 1 }
            guard !word.isEmpty else { continue }
            var used = false
            if word.count <= maxToken {
                if looksLikeAddress(word) {
                    if let c = addresses(String(decoding: word, as: UTF8.self)) { used = out.add(c) }
                } else if looksLikeNumber(word), let n = ASN.parsePrefixed(Substring(decoding: word, as: UTF8.self)) {
                    used = out.add(n)
                }
            }
            if !used { out.result.rejected += 1 }
        }
        return out.result
    }

    // MARK: Everything else

    private static func isTokenByte(_ c: UInt8) -> Bool {
        switch c {
        case 0x30...0x39, 0x41...0x5a, 0x61...0x7a, 0x2e, 0x3a, 0x2f, 0x2d, 0x5f: return true
        default: return false
        }
    }

    /// Finds the addresses and network numbers in any common format: JSON,
    /// quoted CSV, STIX, or defanged text such as 1.2.3[.]4. Domains and file
    /// hashes are not used.
    private static func extract(_ b: Bytes, maxEntries: Int) -> FeedParseResult {
        var out = Collector(maxEntries: maxEntries)
        var token = [UInt8]()
        token.reserveCapacity(maxToken + 1)
        var i = 0
        var lineStart = true
        var afterASNKey = false
        while i < b.count, !out.isFull {
            let c = b[i]
            if isNewline(c) {
                lineStart = true
                afterASNKey = false
                i += 1
                continue
            }
            if lineStart, c == 0x23 || c == 0x3b {
                while i < b.count, !isNewline(b[i]) { i += 1 }
                continue
            }
            if c != 0x20, c != 0x09 { lineStart = false }

            token.removeAll(keepingCapacity: true)
            var tooLong = false
            var inURL = false
            var pastHost = false
            while i < b.count {
                var c = b[i]
                // "[.]" and "[:]" are how reports write addresses so nobody clicks them.
                if c == 0x5b, i + 2 < b.count, b[i + 2] == 0x5d, b[i + 1] == 0x2e || b[i + 1] == 0x3a {
                    c = b[i + 1]
                    i += 2
                } else if !isTokenByte(c) {
                    break
                }
                i += 1
                if c == 0x2f {
                    if inURL { pastHost = true }
                    if !inURL, token.count >= 2, token.suffix(2) == [0x3a, 0x2f] {
                        // Only the host of a link is of interest.
                        inURL = true
                        tooLong = false
                        token.removeAll(keepingCapacity: true)
                        continue
                    }
                }
                if pastHost { continue }
                if token.count < maxToken {
                    token.append(c)
                } else {
                    tooLong = true
                }
            }
            if token.isEmpty {
                if i < b.count, !isTokenByte(b[i]), !isNewline(b[i]) { i += 1 }
                continue
            }
            guard !tooLong else { continue }
            let word = trimmed(token)
            guard !word.isEmpty else { continue }
            if looksLikeAddress(word) {
                if let c = addresses(String(decoding: word, as: UTF8.self)), !out.add(c) { out.result.rejected += 1 }
                afterASNKey = false
            } else if looksLikeNumber(word) || afterASNKey {
                let s = String(decoding: word, as: UTF8.self)
                if let n = afterASNKey ? ASN.parse(s) : ASN.parsePrefixed(s[...]), !out.add(n) {
                    out.result.rejected += 1
                }
                afterASNKey = false
            } else if word.count == 3 || word.count == 9 {
                let key = String(decoding: word, as: UTF8.self).lowercased()
                afterASNKey = key == "asn" || key == "as_number" || key == "as-number"
            }
        }
        return out.result
    }

    /// Without punctuation around it, but keeping "::" at either end.
    private static func trimmed(_ t: [UInt8]) -> ArraySlice<UInt8> {
        func isEdge(_ c: UInt8) -> Bool { c == 0x3a || c == 0x2f || c == 0x2d || c == 0x2e }
        var s = t[...]
        while let c = s.first, isEdge(c), !s.starts(with: [0x3a, 0x3a]) { s.removeFirst() }
        while let c = s.last, isEdge(c), s.suffix(2) != [0x3a, 0x3a] { s.removeLast() }
        return s
    }

    /// An address, prefix, "first-last" range or IPv4 "address:port".
    private static func addresses(_ token: String) -> [CIDR]? {
        if let c = CIDR(token) { return [c] }
        let ends = token.split(separator: "-", omittingEmptySubsequences: false)
        if ends.count == 2, let a = IPAddress(String(ends[0])), let b = IPAddress(String(ends[1])) {
            // Nothing that touches a reserved address can be used, so don't split it up first.
            guard !SpecialRanges.reserved.contains(a), !SpecialRanges.reserved.contains(b) else { return [] }
            return CIDR.covering(a, b)
        }
        let parts = token.split(separator: ":", omittingEmptySubsequences: false)
        if parts.count == 2, UInt16(parts[1]) != nil, let ip = IPAddress(String(parts[0])), ip.family == .v4 {
            return [CIDR(host: ip)]
        }
        return nil
    }

    // MARK: Web pages

    private static func lower(_ c: UInt8) -> UInt8 { (0x41...0x5a).contains(c) ? c + 32 : c }

    private static func matches(_ s: StaticString, _ b: Bytes, at i: Int) -> Bool {
        guard i + s.utf8CodeUnitCount <= b.count else { return false }
        return s.withUTF8Buffer { u in u.indices.allSatisfy { lower(b[i + $0]) == u[$0] } }
    }

    private static func isPage(_ b: Bytes) -> Bool {
        (0..<min(b.count, 1000)).contains { matches("<html", b, at: $0) || matches("<!doctype html", b, at: $0) }
    }

    /// The visible text of a web page. Scripts, styles and tags are left out:
    /// they are full of version numbers and coordinates that look like addresses.
    private static func pageText(_ b: Bytes) -> [UInt8] {
        var out = [UInt8]()
        func skip(past s: StaticString, from i: Int) -> Int {
            var i = i
            while i < b.count, !matches(s, b, at: i) { i += 1 }
            return min(i + s.utf8CodeUnitCount, b.count)
        }
        var i = 0
        while i < b.count {
            guard b[i] == 0x3c else {
                out.append(b[i])
                i += 1
                continue
            }
            if matches("<!--", b, at: i) {
                i = skip(past: "-->", from: i)
            } else if matches("<script", b, at: i) {
                i = skip(past: "</script>", from: i)
            } else if matches("<style", b, at: i) {
                i = skip(past: "</style>", from: i)
            } else if matches("<svg", b, at: i) {
                i = skip(past: "</svg>", from: i)
            } else {
                i = skip(past: ">", from: i)
            }
            out.append(0x20)
        }
        return out
    }
}
