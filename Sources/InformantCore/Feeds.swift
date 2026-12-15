import Foundation

public enum FeedCatalog {
    public static let builtIn: [FeedSource] = [
        FeedSource(
            id: "feodo", name: "abuse.ch Feodo Tracker",
            url: "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
            info: "Botnet command-and-control servers. CC0."),
        FeedSource(
            id: "spamhaus-drop", name: "Spamhaus DROP (IPv4)",
            url: "https://www.spamhaus.org/drop/drop.txt",
            info: "Hijacked and criminal-operated netblocks."),
        FeedSource(
            id: "spamhaus-dropv6", name: "Spamhaus DROP (IPv6)",
            url: "https://www.spamhaus.org/drop/dropv6.txt",
            info: "Hijacked and criminal-operated IPv6 netblocks."),
        FeedSource(
            id: "et-compromised", name: "Emerging Threats compromised hosts",
            url: "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
            info: "Hosts observed attacking or compromised (Proofpoint ET Open)."),
        FeedSource(
            id: "firehol-level1", name: "FireHOL level 1",
            url: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
            info: "Aggregate of several low-false-positive lists. Reserved ranges are stripped."),
    ]

    public static let maxDownloadBytes = 5 * 1024 * 1024
    public static let maxEntries = 100_000
    public static let refreshInterval: TimeInterval = 12 * 3600
}

public struct FeedParseResult: Equatable {
    public var entries: [CIDR]
    public var rejected: Int
}

public enum FeedParser {
    /// Parses a plain-text IP list: one address or prefix per line, with `#`
    /// or `;` comments. Reserved, private and overly broad entries are dropped.
    public static func parse(_ text: String, maxEntries: Int = FeedCatalog.maxEntries) -> FeedParseResult {
        var seen = Set<CIDR>()
        var out = [CIDR]()
        var rejected = 0
        for rawLine in text.split(whereSeparator: { $0 == "\n" || $0 == "\r" }) {
            var line = Substring(rawLine)
            if let i = line.firstIndex(where: { $0 == "#" || $0 == ";" }) { line = line[..<i] }
            guard let token = line.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "," }).first else {
                continue
            }
            guard token.utf8.count <= 64, let c = CIDR(String(token)) else { rejected += 1; continue }
            if SpecialRanges.isTooBroad(c) || SpecialRanges.reserved.overlaps(c) { rejected += 1; continue }
            if seen.insert(c).inserted {
                out.append(c)
                if out.count >= maxEntries { break }
            }
        }
        return FeedParseResult(entries: out, rejected: rejected)
    }
}

public enum FeedSanity {
    public enum Outcome: Equatable {
        case accept
        case reject(String)
    }

    /// Decides whether a new download may replace the previous list.
    public static func check(newCount: Int, previousCount: Int?, maxEntries: Int = FeedCatalog.maxEntries) -> Outcome {
        if newCount == 0 { return .reject("feed contained no usable entries") }
        if newCount >= maxEntries { return .reject("feed exceeds \(maxEntries) entries") }
        if let prev = previousCount, prev >= 50, newCount > prev * 5 {
            return .reject("feed grew from \(prev) to \(newCount) entries at once")
        }
        return .accept
    }
}

public struct FeedStatus: Hashable, Codable, Sendable {
    public var id: String
    public var lastUpdated: Date?
    public var entries: Int
    public var error: String?

    public init(id: String, lastUpdated: Date?, entries: Int, error: String?) {
        self.id = id
        self.lastUpdated = lastUpdated
        self.entries = entries
        self.error = error
    }
}
