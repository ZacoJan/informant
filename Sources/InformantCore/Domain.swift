/// Hostname validation and matching.
public enum Domain {
    /// Lowercases, removes a trailing dot and checks the syntax (underscores
    /// are allowed, as in real DNS). Returns nil if invalid.
    public static func normalize(_ raw: String) -> String? {
        var s = raw.lowercased()
        if s.hasSuffix(".") { s.removeLast() }
        guard !s.isEmpty, s.utf8.count <= 253 else { return nil }
        let labels = s.split(separator: ".", omittingEmptySubsequences: false)
        for label in labels {
            guard !label.isEmpty, label.utf8.count <= 63 else { return nil }
            for u in label.utf8 {
                let ok = (u >= 0x61 && u <= 0x7a) || (u >= 0x30 && u <= 0x39) || u == 0x2d || u == 0x5f
                if !ok { return nil }
            }
            if label.first == "-" || label.last == "-" { return nil }
        }
        // A bare IP literal is not a domain.
        if IPAddress(s) != nil { return nil }
        return s
    }

    /// True if `host` equals `domain` or is a subdomain of it.
    public static func matches(host: String, domain: String) -> Bool {
        host == domain || host.hasSuffix("." + domain)
    }

    private static let multiPartSuffixes: Set<String> = [
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp",
        "ne.jp", "or.jp", "com.br", "com.cn", "com.hk", "com.sg", "com.tw", "co.kr", "co.in",
        "co.za", "com.mx", "com.tr", "com.ru", "com.ar", "com.ua", "co.il",
    ]

    /// Best guess at the registrable domain ("www.bbc.co.uk" gives "bbc.co.uk").
    /// A simple rule, not a full public suffix list.
    public static func registrable(_ host: String) -> String {
        let labels = host.split(separator: ".")
        guard labels.count > 2 else { return host }
        let lastTwo = labels.suffix(2).joined(separator: ".")
        let take = multiPartSuffixes.contains(lastTwo) ? 3 : 2
        return labels.suffix(take).joined(separator: ".")
    }
}
