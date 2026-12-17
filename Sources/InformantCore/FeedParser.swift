import Foundation

/// Finds addresses, ranges, network numbers and domains in lists. The input may come
/// from anyone, so this works on raw bytes, and the time it takes grows only
/// in step with the size.
public enum FeedParser {
    public static let maxNetworks = 2000

    static func isUsable(_ c: CIDR) -> Bool {
        !SpecialRanges.isTooBroad(c) && !SpecialRanges.reserved.overlaps(c)
    }

    /// Parses a plain-text list: one address, prefix, "first-last" range, "AS"
    /// number or domain per line, with `#` or `;` comments. Hosts files work too.
    /// What follows "#" after an entry is kept as its note. Reserved, private
    /// and overly broad entries are dropped.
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
        if !plain.entries.isEmpty || !plain.asns.isEmpty { return plain }
        var found = extract(b, maxEntries: maxEntries)
        // A list of domains, rather than a text with a few of them on lines of
        // their own. Addresses may still be in another column.
        if plain.domains.count > plain.rejected {
            var out = Collector(maxEntries: maxEntries, found)
            for d in plain.domains where !out.isFull { _ = out.add(domain: d) }
            found = out.result
            found.rejected = plain.rejected
            found.notes = plain.notes
        }
        return found
    }

    // MARK: Collecting

    private struct Collector {
        var result = FeedParseResult()
        var seen = Set<CIDR>()
        var networks = Set<UInt32>()
        var domains = Set<String>()
        let maxEntries: Int
        /// The note on the current line.
        var note: EntryNote?

        init(maxEntries: Int, _ start: FeedParseResult = FeedParseResult()) {
            self.maxEntries = maxEntries
            result = start
            domains = Set(start.domains)
        }

        var isFull: Bool { result.entries.count + result.domains.count >= maxEntries }

        /// Returns false if the entry may not be used by a list.
        mutating func add(_ cidrs: [CIDR]) -> Bool {
            guard !cidrs.isEmpty, cidrs.allSatisfy(isUsable) else { return false }
            for c in cidrs {
                if !isFull, seen.insert(c).inserted { result.entries.append(c) }
                if let n = note, seen.contains(c) { result.notes[FeedParseResult.text(of: c)] = n }
            }
            return true
        }

        mutating func add(_ asn: UInt32) -> Bool {
            guard ASN.shared[asn] == nil else { return false }
            if networks.count < maxNetworks, networks.insert(asn).inserted { result.asns.append(asn) }
            if let n = note, networks.contains(asn) { result.notes["AS\(asn)"] = n }
            return true
        }

        mutating func add(domain raw: String) -> Bool {
            guard let d = Domain.normalize(raw), Domain.isListable(d) else { return false }
            if !isFull, domains.insert(d).inserted { result.domains.append(d) }
            if let n = note, domains.contains(d) { result.notes[d] = n }
            return true
        }
    }

    /// The longest entry is a domain.
    private static let maxToken = 253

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
            let rest = i
            while i < b.count, !isNewline(b[i]) { i += 1 }
            guard !word.isEmpty else { continue }
            out.note = b[rest..<i].firstIndex(of: 0x23).flatMap {
                EntryNote(note: String(decoding: b[($0 + 1)..<min(i, $0 + 1000)], as: UTF8.self))
            }
            var used = false
            if word.count <= maxToken {
                if looksLikeAddress(word) {
                    if let c = addresses(String(decoding: word, as: UTF8.self)) { used = out.add(c) }
                } else if looksLikeNumber(word), let n = ASN.parsePrefixed(Substring(decoding: word, as: UTF8.self)) {
                    used = out.add(n)
                }
                if !used { used = domains(word, rest: b[rest..<i], into: &out) }
            }
            if !used { out.result.rejected += 1 }
        }
        return out.result
    }

    /// Reads a line that starts with a domain, or a line of a hosts file.
    private static func domains(_ word: Slice<Bytes>, rest: Slice<Bytes>, into out: inout Collector) -> Bool {
        if ["0.0.0.0", "127.0.0.1", "::", "::1"].contains(where: { word.elementsEqual($0.utf8) }) {
            var used = false
            for name in rest.prefix(while: { $0 != 0x23 }).split(whereSeparator: { $0 == 0x20 || $0 == 0x09 })
            where name.count <= maxToken {
                if out.add(domain: String(decoding: name, as: UTF8.self)) { used = true }
            }
            return used
        }
        // "Example.com is a website" is a sentence, not an entry.
        if let next = rest.first(where: { $0 != 0x20 }), ![0x09, 0x2c, 0x23, 0x3b].contains(next) { return false }
        guard let d = domain(in: String(decoding: word, as: UTF8.self)) else { return false }
        return out.add(domain: d)
    }

    /// The domain in one entry: alone, quoted, as *.evil.example, in the form
    /// ad blockers use, with a port, or as a link. A link to one page counts only
    /// if it is defanged: otherwise the whole site would be blocked for it.
    private static func domain(in entry: String) -> String? {
        var s = entry[...]
        if s.count > 2, let q = s.first, q == "\"" || q == "'", s.last == q { s = s.dropFirst().dropLast() }
        if s.hasPrefix("||"), s.hasSuffix("^") { s = s.dropFirst(2).dropLast() }
        let defanged = s.contains("[.]") || s.lowercased().hasPrefix("hxxp")
        if defanged { s = s.replacingOccurrences(of: "[.]", with: ".").replacingOccurrences(of: "[:]", with: ":")[...] }
        if let scheme = s.range(of: "://") {
            s = s[scheme.upperBound...]
            if let slash = s.firstIndex(of: "/") {
                guard defanged || s.index(after: slash) == s.endIndex else { return nil }
                s = s[..<slash]
            }
        }
        if s.hasPrefix("*.") { s = s.dropFirst(2) } else if s.hasPrefix(".") { s = s.dropFirst() }
        if let colon = s.firstIndex(of: ":") {
            guard UInt16(s[s.index(after: colon)...]) != nil else { return nil }
            s = s[..<colon]
        }
        return String(s)
    }

    // MARK: Everything else

    private static func isTokenByte(_ c: UInt8) -> Bool {
        switch c {
        case 0x30...0x39, 0x41...0x5a, 0x61...0x7a, 0x2e, 0x3a, 0x2f, 0x2d, 0x5f: return true
        default: return false
        }
    }

    /// Finds the addresses and network numbers in any common format: JSON,
    /// quoted CSV, STIX, or defanged text such as 1.2.3[.]4. File hashes are not
    /// used. Texts are full of harmless domains, so one counts only if it is
    /// written as evil[.]example or hxxp://, or marked as a domain in its record.
    private static func extract(_ b: Bytes, maxEntries: Int) -> FeedParseResult {
        var out = Collector(maxEntries: maxEntries)
        var token = [UInt8]()
        token.reserveCapacity(maxToken + 1)
        var i = 0
        var lineStart = true
        var afterASNKey = false
        var afterDomainKey = false
        // What was found in the current CSV line or JSON object.
        var record = (name: String?.none, isDomain: false)
        let isJSON = b.first { $0 > 0x20 && $0 < 0x80 }.map { $0 == 0x7b || $0 == 0x5b } ?? false
        var depth = 0
        func endRecord() {
            if record.isDomain, let d = record.name, !out.add(domain: d) { out.result.rejected += 1 }
            record = (nil, false)
        }
        /// The last character before the current one that is not a space.
        var before: UInt8 = 0x0a
        while i < b.count, !out.isFull {
            let c = b[i]
            if isNewline(c) {
                if depth == 0 { endRecord() }
                before = c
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
            var defanged = false
            while i < b.count {
                var c = b[i]
                // "[.]" and "[:]" are how reports write addresses so nobody clicks them.
                if c == 0x5b, i + 2 < b.count, b[i + 2] == 0x5d, b[i + 1] == 0x2e || b[i + 1] == 0x3a {
                    c = b[i + 1]
                    if c == 0x2e { defanged = true }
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
                        if token.starts(with: [0x68, 0x78, 0x78, 0x70]) { defanged = true }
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
                if i < b.count, !isTokenByte(b[i]), !isNewline(b[i]) {
                    if isJSON, b[i] == 0x7b || b[i] == 0x7d {
                        endRecord()
                        depth = max(0, depth + (b[i] == 0x7b ? 1 : -1))
                    }
                    if b[i] != 0x20 { before = b[i] }
                    i += 1
                }
                continue
            }
            let previous = before
            before = token.last!
            guard !tooLong else { continue }
            let word = trimmed(token)
            guard !word.isEmpty else { continue }
            let follows = afterDomainKey
            afterDomainKey = false
            if looksLikeAddress(word) {
                if let c = addresses(String(decoding: word, as: UTF8.self)) {
                    if !out.add(c) { out.result.rejected += 1 }
                    afterASNKey = false
                    continue
                }
            }
            // An "@" before it makes it somebody's mail address.
            if word.contains(0x2e), previous != 0x40 {
                if defanged || (follows && !inURL) {
                    let host = word.prefix { $0 != 0x3a && $0 != 0x2f }
                    if !out.add(domain: String(decoding: host, as: UTF8.self)) { out.result.rejected += 1 }
                } else if record.name == nil, !inURL, isField(after: previous, b, i) {
                    let name = String(decoding: word, as: UTF8.self)
                    if Domain.normalize(name).map(Domain.isListable) == true { record.name = name }
                }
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
            if (4...17).contains(word.count) {
                switch String(decoding: word, as: UTF8.self).lowercased() {
                case "domain-name:value": afterDomainKey = true
                case "domain", "hostname", "fqdn", "domain-name":
                    if isField(after: previous, b, i) { record.isDomain = true }
                default: break
                }
            }
        }
        endRecord()
        return out.result
    }

    /// Whether the word that ends at `end` is a whole CSV field or JSON value, not a key.
    private static func isField(after previous: UInt8, _ b: Bytes, _ end: Int) -> Bool {
        func isQuote(_ c: UInt8) -> Bool { c == 0x22 || c == 0x27 }
        guard isQuote(previous) || isNewline(previous) || previous == 0x2c || previous == 0x09 else { return false }
        var i = end
        if isQuote(previous) {
            guard i < b.count, isQuote(b[i]) else { return false }
            i += 1
        }
        while i < b.count, b[i] == 0x20 { i += 1 }
        return i == b.count || isNewline(b[i]) || [0x2c, 0x09, 0x5d, 0x7d].contains(b[i])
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
            // Nor can a range wider than any list may name.
            guard a.family == b.family, a.value <= b.value,
                b.value &- a.value <= U128.lowMask(a.family == .v4 ? 24 : 112)
            else { return [] }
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
