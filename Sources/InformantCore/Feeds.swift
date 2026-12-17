import Foundation

public enum FeedCatalog {
    public static let builtIn: [FeedSource] = [
        FeedSource(
            id: "c2intel", name: "C2IntelFeeds command servers",
            url: "https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/IPC2s-30day.csv",
            info:
                "Servers attackers use to control infected computers (Cobalt Strike and others), seen in the last 30 days."
        ),
        FeedSource(
            id: "c2intel-domains", name: "C2IntelFeeds command domains",
            url:
                "https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/domainC2s-30day-filter-abused.csv",
            info: "Domain names used to control infected computers, seen in the last 30 days."),
        FeedSource(
            id: "feodo", name: "abuse.ch Feodo Tracker",
            url: "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
            info: "Botnet command-and-control servers. CC0. Often nearly empty, because few of these botnets are left."),
        FeedSource(
            id: "spamhaus-drop", name: "Spamhaus DROP (IPv4)",
            url: "https://www.spamhaus.org/drop/drop.txt",
            info: "Hijacked and criminal-operated netblocks."),
        FeedSource(
            id: "spamhaus-dropv6", name: "Spamhaus DROP (IPv6)",
            url: "https://www.spamhaus.org/drop/dropv6.txt",
            info: "Hijacked and criminal-operated IPv6 netblocks."),
        FeedSource(
            id: "spamhaus-asndrop", name: "Spamhaus ASN-DROP",
            url: "https://www.spamhaus.org/drop/asndrop.json",
            info: "Whole networks (ASNs) run by or for criminals."),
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

    /// Which network owns which addresses, for the whole internet. Public domain.
    public static let networkTableURL = "https://iptoasn.com/data/ip2asn-combined.tsv.gz"
    public static let maxTableDownloadBytes = 40 * 1024 * 1024
    public static let maxTableBytes = 400 * 1024 * 1024
    /// Fewer rows than this means a broken or truncated table.
    public static let minTableRows = 100_000
    public static let networkRefreshInterval: TimeInterval = 7 * 86400
}

public struct FeedParseResult: Equatable, Sendable {
    public var entries: [CIDR]
    /// Whole networks, by number. Their addresses are looked up separately.
    public var asns: [UInt32]
    /// Each one covers its subdomains too.
    public var domains: [String]
    /// Notes and expiry dates, by entry as written in the saved list.
    public var notes: [String: EntryNote] = [:]
    /// Lines, or for mixed text entries, that could not be used.
    public var rejected: Int

    public init(entries: [CIDR] = [], asns: [UInt32] = [], domains: [String] = [], rejected: Int = 0) {
        self.entries = entries
        self.asns = asns
        self.domains = domains
        self.rejected = rejected
    }

    public var count: Int { entries.count + asns.count + domains.count }

    /// The same list without what a list must not block.
    public func forBlocking() -> FeedParseResult {
        var r = withoutSharedRanges()
        r.domains = domains.filter { !Domain.isShared($0) }
        r.rejected += domains.count - r.domains.count
        if !notes.isEmpty, r.domains.count != domains.count {
            for d in Set(domains).subtracting(r.domains) { r.notes[d] = nil }
        }
        return r
    }

    /// How many addresses a list may block in `SpecialRanges.sharedNetworks` through ranges of up to 256.
    static let maxSharedAddresses = 4096

    private func withoutSharedRanges() -> FeedParseResult {
        func addressBits(_ c: CIDR) -> Int { c.family.bitWidth - c.prefix }
        let shared = entries.filter { addressBits($0) > 0 && SpecialRanges.sharedNetworks.overlaps($0) }
        guard !shared.isEmpty else { return self }
        let small = shared.filter { addressBits($0) <= 8 }
        let fits = small.reduce(0) { $0 + 1 << addressBits($1) } <= FeedParseResult.maxSharedAddresses
        let bad = Set(fits ? shared.filter { addressBits($0) > 8 } : shared)
        var r = self
        r.entries = entries.filter { !bad.contains($0) }
        r.rejected += entries.count - r.entries.count
        if !notes.isEmpty { for c in bad { for e in FeedParseResult(entries: [c]).entryTexts { r.notes[e] = nil } } }
        return r
    }

    /// The plain format `FeedParser.parse` reads.
    public var text: String {
        guard notes.isEmpty else {
            return entryTexts.map { e in notes[e].map { "\(e) # \($0.comment)\n" } ?? e + "\n" }.joined()
        }
        return (entries.isEmpty ? "" : PFCompiler.tableFile(entries)) + asns.map { "AS\($0)\n" }.joined()
            + domains.map { $0 + "\n" }.joined()
    }
}

public enum FeedSanity {
    public enum Outcome: Equatable {
        case accept
        case reject(String)
    }

    /// A list covering more IPv4 addresses than this (1.5 % of the internet)
    /// would cut off ordinary websites. Real lists stay well below.
    public static let maxAddresses = 1 << 26
    /// The same for IPv6, in /32 blocks, the size one provider usually gets.
    public static let maxV6Blocks = Double(1 << 14)

    public static func coversTooMuch(_ set: CIDRSet) -> Bool {
        set.v4Count > maxAddresses || set.v6Blocks > maxV6Blocks
    }

    /// What a list may really block: if it covers many servers of networks that much of the
    /// internet runs on, whether one by one or by network number, none of those.
    public static func withoutShared(_ set: CIDRSet) -> CIDRSet {
        let (shared, rest) = set.split(by: SpecialRanges.sharedNetworks)
        return shared.v4Count > 1 << 15 || shared.v6Blocks > 1024 * 0x1p-96 ? rest : set
    }

    /// Networks the user blocks by number may be larger than lists, but no provider has more.
    public static func isTooLargeForANetwork(_ set: CIDRSet) -> Bool {
        set.v4Count > 1 << 28 || set.v6Blocks > 0x1p17
    }

    /// Decides whether a new download may replace the previous list.
    public static func check(
        newCount: Int, previousCount: Int?, set: CIDRSet = CIDRSet(), maxEntries: Int = FeedCatalog.maxEntries
    ) -> Outcome {
        if coversTooMuch(set) { return .reject("the list covers too much of the internet") }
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
    /// How many of the entries are whole networks (ASNs).
    public var networks: Int?
    /// How many of them are domains.
    public var domains: Int?
    /// Entries left out because their last day is over.
    public var expired: Int?
    /// For a network blocked by number: its name in the routing table.
    public var name: String?

    public init(
        id: String, lastUpdated: Date?, entries: Int, error: String?, networks: Int? = nil, domains: Int? = nil,
        expired: Int? = nil, name: String? = nil
    ) {
        self.id = id
        self.lastUpdated = lastUpdated
        self.entries = entries
        self.error = error
        self.networks = networks
        self.domains = domains
        self.expired = expired
        self.name = name
    }
}
