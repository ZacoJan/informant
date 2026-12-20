import Foundation

/// Messages between Informant.app and informantd, sent as JSON over XPC so
/// each one decodes into a typed, validated value.
public enum IPC {
    public static let machServiceName = "com.informant.daemon"
    public static let maxMessageSize = 8 * 1024 * 1024
    public static let authorizationRight = "com.informant.daemon.modify"
    /// Reply to an answer for a prompt that expired or was already settled.
    public static let promptNotPending = "prompt no longer pending"

    public static func encode<T: Encodable>(_ value: T) throws -> Data {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .secondsSince1970
        return try e.encode(value)
    }

    public static func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        guard data.count <= maxMessageSize else { throw ValidationError("message too large") }
        let d = JSONDecoder()
        d.dateDecodingStrategy = .secondsSince1970
        return try d.decode(type, from: data)
    }

    /// For data from outside. JSONDecoder can crash on a malformed key, so a
    /// parser that reports every error checks the text first. Both parsers recurse
    /// for each level, so text nested deeper than any real message is refused before.
    public static func decodeUntrusted<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        guard data.count <= maxMessageSize else { throw ValidationError("message too large") }
        guard nesting(data) <= maxNesting else { throw ValidationError("message nested too deeply") }
        _ = try JSONSerialization.jsonObject(with: data)
        return try decode(type, from: data)
    }

    static let maxNesting = 64

    /// The deepest level of brackets and braces outside strings.
    static func nesting(_ data: Data) -> Int {
        var depth = 0, deepest = 0, inString = false, escaped = false
        for b in data {
            if inString {
                if escaped {
                    escaped = false
                } else if b == 0x5c {
                    escaped = true
                } else if b == 0x22 {
                    inString = false
                }
                continue
            }
            switch b {
            case 0x22: inString = true
            case 0x5b, 0x7b:
                depth += 1
                deepest = max(deepest, depth)
            case 0x5d, 0x7d: depth -= 1
            default: break
            }
        }
        return deepest
    }
}

public enum DaemonRequest: Codable, Sendable {
    case snapshot(flowLimit: Int)
    case answerPrompt(id: UUID, decision: PromptDecision)
    /// Asks about an ignored destination again, by `PromptRequest.coalescingKey`.
    case stopIgnoring(String)
    case addRule(Rule)
    case removeRule(UUID)
    /// Replaces the rule with the same id in one step.
    case replaceRule(Rule)
    case updateSettings(Settings)
    case confirmFailClosed
    case revertFailClosed
    /// Promiscuous mode.
    case setPanic(Bool)
    case setParanoid(Bool)
    case refreshFeeds
    /// Adds a list from a file or pasted text and turns it on.
    case importList(name: String, text: String, use: ListUse)
    /// Adds more entries to a list that came from a file or text.
    case extendList(id: String, text: String)
    /// The entries of such a list, with their notes.
    case listText(id: String)
    case changeEntries(id: String, entries: [String], change: EntryChange)
    /// Which lists have these servers on them?
    case matchLists([SeenAddress])
    /// The saved settings or rules, with the entries of lists from files.
    case exportBackup(settings: Bool, rules: Bool)
    case importBackup(Backup, replaceRules: Bool)
    /// Traffic totals for the last `hours` hours.
    case statistics(hours: Int)
    case clearStatistics
    /// Running totals by address, for the live map.
    case liveTraffic

    /// Requests that weaken protection, change settings or delete data need admin
    /// approval. Answers to the daemon's own questions do not.
    public var requiresAuthorization: Bool {
        switch self {
        case .removeRule, .replaceRule, .updateSettings, .setPanic, .setParanoid, .clearStatistics, .importList,
            .extendList,
            .changeEntries, .importBackup:
            return true
        // A rule with an end time can take the place of one without, so it counts as weakening.
        case .addRule(let r): return r.action == .allow || r.expires != nil
        case .snapshot, .answerPrompt, .stopIgnoring, .confirmFailClosed, .revertFailClosed, .refreshFeeds, .statistics,
            .liveTraffic,
            .exportBackup, .listText, .matchLists:
            return false
        }
    }
}

public enum DaemonResponse: Codable, Sendable {
    case ok
    case error(String)
    case snapshot(DaemonSnapshot)
    case statistics(StatsSummary)
    case liveTraffic([String: PlaceTraffic])
    case backup(Backup)
    case listText(String)
    /// By list, the positions of the servers on it.
    case listMatches([String: [Int]])
}

public struct DaemonStatus: Hashable, Codable, Sendable {
    public var version: String
    public var monitor: String
    public var pfActive: Bool
    public var pfError: String?
    public var failClosedRevertDeadline: Date?
    public var dnsHelperRunning: Bool
    public var droppedEvents: UInt64
    public var countryEntries: Int
    public var feedEntries: Int
    /// Addresses with a name learned from a DNS response that matched a query.
    public var dnsNames: Int
    public var dnsHelperRestarts: Int
    /// How often pf or the anchor had to be restored.
    public var pfRepairs: Int
    public var trackedFlows: Int

    public init(
        version: String, monitor: String, pfActive: Bool, pfError: String?, failClosedRevertDeadline: Date?,
        dnsHelperRunning: Bool, droppedEvents: UInt64, countryEntries: Int, feedEntries: Int,
        dnsNames: Int = 0, dnsHelperRestarts: Int = 0, pfRepairs: Int = 0, trackedFlows: Int = 0
    ) {
        self.version = version
        self.monitor = monitor
        self.pfActive = pfActive
        self.pfError = pfError
        self.failClosedRevertDeadline = failClosedRevertDeadline
        self.dnsHelperRunning = dnsHelperRunning
        self.droppedEvents = droppedEvents
        self.countryEntries = countryEntries
        self.feedEntries = feedEntries
        self.dnsNames = dnsNames
        self.dnsHelperRestarts = dnsHelperRestarts
        self.pfRepairs = pfRepairs
        self.trackedFlows = trackedFlows
    }
}

public struct DaemonSnapshot: Codable, Sendable {
    public var status: DaemonStatus
    public var config: Config
    public var prompts: [PromptRequest]
    public var flows: [FlowEvent]
    public var feeds: [FeedStatus]

    public init(status: DaemonStatus, config: Config, prompts: [PromptRequest], flows: [FlowEvent], feeds: [FeedStatus])
    {
        self.status = status
        self.config = config
        self.prompts = prompts
        self.flows = flows
        self.feeds = feeds
    }
}

public enum DaemonEvent: Codable, Sendable {
    case flows([FlowEvent])
    case prompt(PromptRequest)
    case promptResolved(UUID)
    case status(DaemonStatus)
    case config(Config)
    case feeds([FeedStatus])
}

/// An address that a name was just found to have.
public struct DNSRecord: Equatable, Sendable {
    public var ip: IPAddress
    public var ttl: UInt32
    public var name: String
    /// The DNS server that said so.
    public var server: IPAddress?

    public init(ip: IPAddress, ttl: UInt32 = 0, name: String, server: IPAddress? = nil) {
        self.server = server
        self.ip = ip
        self.ttl = ttl
        self.name = name
    }
}

/// Line format the helpers send to the daemon. The daemon checks every field again.
public enum HelperProtocol {
    public static let maxLineLength = 600

    /// "A <ip> <ttl> <DNS server> <hostname>"
    public static func dnsLine(ip: IPAddress, ttl: UInt32, server: IPAddress, name: String) -> String {
        "A \(ip) \(ttl) \(server) \(name)\n"
    }

    public static func parseDNSLine(_ line: Substring) -> DNSRecord? {
        guard line.utf8.count <= maxLineLength else { return nil }
        let parts = line.split(separator: " ", omittingEmptySubsequences: false)
        guard parts.count == 5, parts[0] == "A",
            let ip = IPAddress(String(parts[1])),
            parts[2].utf8.count <= 10, let ttl = UInt32(parts[2]),
            let server = IPAddress(String(parts[3])),
            let name = Domain.normalize(String(parts[4]))
        else { return nil }
        return DNSRecord(ip: ip.unmapped, ttl: ttl, name: name, server: server.unmapped)
    }
}
