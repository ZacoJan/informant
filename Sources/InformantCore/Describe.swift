import Foundation

/// Plain-language descriptions of addresses, ranges and rules for the UI.
extension CIDR {
    /// The last address in the range.
    public var lastAddress: IPAddress { IPAddress(family: family, value: last) }

    /// True for a single address.
    public var isHost: Bool { prefix == family.bitWidth }

    /// "1.2.3.0 – 1.2.3.255", or the address alone for a single host.
    public var rangeText: String {
        isHost ? network.description : "\(network) – \(lastAddress)"
    }

    /// "256 addresses", "65,536 addresses", or "a whole IPv6 network" for big IPv6 ranges.
    public var sizeText: String {
        let hostBits = family.bitWidth - prefix
        if hostBits == 0 { return "1 address" }
        if hostBits > 40 { return family == .v6 ? "a whole IPv6 network" : "a very large range" }
        let n = 1 << hostBits
        let f = NumberFormatter()
        f.numberStyle = .decimal
        f.locale = Locale(identifier: "en_US")
        return "\(f.string(from: NSNumber(value: n)) ?? String(n)) addresses"
    }
}

extension RuleTarget {
    /// A short title and a detail line, written for non-technical users.
    public var friendly: (title: String, detail: String) {
        switch self {
        case .domain(let d):
            return (d, "This website and its subdomains, on every server it uses")
        case .network(let c) where c.isHost:
            return (c.network.description, "This address only")
        case .network(let c):
            return (c.rangeText, "\(c.sizeText) · \(c.description)")
        case .any:
            return ("Everything", "Every connection without a more specific rule")
        }
    }
}

/// One entry of a prompt's "Applies to" menu.
public struct PromptChoice: Hashable, Sendable {
    public let scope: PromptScope
    public let title: String
    public let detail: String
    public let blockOnly: Bool
}

extension PromptRequest {
    /// The "Applies to" options, broadest last. Duplicates are left out: when
    /// the hostname already is the registrable domain, "domain" is not offered.
    public func choices(countryName: String?) -> [PromptChoice] {
        var out = [PromptChoice]()
        let ip = remote.unmapped
        if let host = hostname {
            let domain = Domain.registrable(host)
            if host == domain {
                out.append(
                    PromptChoice(
                        scope: .host, title: "\(host) and its subdomains",
                        detail: "Every server this website uses, now and later.", blockOnly: false))
            } else {
                out.append(
                    PromptChoice(
                        scope: .host, title: "This website: \(host)",
                        detail: "Every server this website uses, now and later.", blockOnly: false))
                out.append(
                    PromptChoice(
                        scope: .domain, title: "All of \(domain)",
                        detail: "\(host) and every other address ending in .\(domain).", blockOnly: false))
            }
        }
        out.append(
            PromptChoice(
                scope: .ip, title: "Only this address: \(ip)",
                detail: hostname == nil
                    ? "Just this one server."
                    : "Just this one server. The website may use others too.",
                blockOnly: false))
        for scope in [PromptScope.nearby, .wide] {
            guard case .network(let c)? = target(for: scope) else { continue }
            let title = scope == .nearby ? "Nearby addresses" : "Wider network"
            let note =
                scope == .nearby
                ? "Usually servers of the same company."
                : "May include other companies' servers."
            out.append(
                PromptChoice(
                    scope: scope, title: "\(title): \(c.rangeText)",
                    detail: "\(c.sizeText) (\(c.description)). \(note)", blockOnly: false))
        }
        if let code = country {
            out.append(
                PromptChoice(
                    scope: .country, title: "All of \(countryName ?? code)",
                    detail: "Every address in this country. Blocking only.", blockOnly: true))
        }
        // A rule for one app only makes sense for a program that could be identified.
        guard app.isIdentified else { return out }
        out.append(
            PromptChoice(
                scope: .everything, title: "Everything \(app.displayName) connects to",
                detail: "Only affects \(app.displayName). Rules for specific destinations still apply.",
                blockOnly: false))
        return out
    }
}

/// How long an answer to a prompt lasts.
public enum AnswerTime: String, Codable, Hashable, CaseIterable, Sendable {
    case once, hour, day, week, custom, always

    public var title: String {
        switch self {
        case .once: return "Once"
        case .hour: return "1 hour"
        case .day: return "1 day"
        case .week: return "1 week"
        case .custom: return "Custom"
        case .always: return "Always"
        }
    }

    public var seconds: TimeInterval? {
        switch self {
        case .hour: return 3600
        case .day: return 86400
        case .week: return 7 * 86400
        default: return nil
        }
    }

    /// The unit of a custom time.
    public enum Unit: String, Codable, Hashable, CaseIterable, Sendable {
        case minutes, hours, days, weeks

        public var title: String {
            switch self {
            case .minutes: return "minutes"
            case .hours: return "hours"
            case .days: return "days"
            case .weeks: return "weeks"
            }
        }

        public var seconds: TimeInterval {
            switch self {
            case .minutes: return 60
            case .hours: return 3600
            case .days: return 86400
            case .weeks: return 7 * 86400
            }
        }
    }

    /// The end time for a timed answer, between a minute and a year from now.
    public func until(custom count: Int, _ unit: Unit, from now: Date = Date()) -> Date? {
        guard let s = self == .custom ? Double(max(1, count)) * unit.seconds : seconds else { return nil }
        return now.addingTimeInterval(min(max(s, PromptDecision.shortest), PromptDecision.longest))
    }
}

/// What a prompt starts with, chosen in Settings. The prompt shows every choice and they can
/// still be changed before answering.
public struct PromptDefaults: Codable, Equatable, Sendable {
    /// What an answer applies to. Never a country: a country cannot be allowed, and only
    /// blocked for good, so the buttons would not match the choice.
    public var scope: PromptScope = .host
    /// Whether a block covers only the app that asked.
    public var onlyThisApp = false
    public var time: AnswerTime = .always
    public var customCount = 2
    public var customUnit: AnswerTime.Unit = .hours

    public static let scopes: [PromptScope] = [.host, .domain, .ip, .nearby, .wide, .everything]

    public init() {}

    /// Anything missing or unknown keeps its default, so settings from an older or newer
    /// version still load.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        func read<T: Decodable>(_ key: CodingKeys) -> T? { (try? c.decodeIfPresent(T.self, forKey: key)) ?? nil }
        if let s: PromptScope = read(.scope), PromptDefaults.scopes.contains(s) { scope = s }
        if let v: Bool = read(.onlyThisApp) { onlyThisApp = v }
        if let v: AnswerTime = read(.time) { time = v }
        if let v: Int = read(.customCount) { customCount = min(max(v, 1), 999) }
        if let v: AnswerTime.Unit = read(.customUnit) { customUnit = v }
    }

    /// The default scope if this prompt offers it, or the nearest one it does: a website
    /// without its own domain falls back to the website, and one without a name to its address.
    public func scope(in choices: [PromptChoice]) -> PromptScope {
        let offered = Set(choices.map(\.scope)).subtracting([.country])
        let fallbacks: [PromptScope]
        switch scope {
        case .domain: fallbacks = [.domain, .host, .ip]
        case .everything: fallbacks = [.everything, .host, .ip]
        default: fallbacks = [scope, .ip]
        }
        return fallbacks.first(where: offered.contains) ?? choices.first?.scope ?? .ip
    }
}

extension PromptScope {
    /// The name of a scope in Settings, where there is no connection to describe.
    public var defaultTitle: String {
        switch self {
        case .host: return "The website (or the address, if it has no name)"
        case .domain: return "The whole domain, such as all of example.com"
        case .ip: return "Only that address"
        case .nearby: return "Nearby addresses (256 IPv4, or an IPv6 /64)"
        case .wide: return "Wider network (65,536 IPv4, or an IPv6 /48)"
        case .country: return "The whole country"
        case .everything: return "Everything the app connects to"
        }
    }
}

/// The three buttons of a prompt.
public enum PromptAnswer: Hashable, Sendable {
    case ignore, allow, block
}

extension PromptRequest {
    /// The decision a button sends, or nil if it cannot be used with these choices: allowing a
    /// whole country, or blocking a country for a while.
    public func decision(
        _ answer: PromptAnswer, for time: AnswerTime, scope: PromptScope, onlyThisApp: Bool, until: Date?
    ) -> PromptDecision? {
        let appOnly = scope == .everything || (onlyThisApp && scope != .country)
        switch (answer, time) {
        // Ignoring for good would quietly decide, so with Always it ignores once.
        case (.ignore, .once), (.ignore, .always): return .ignoreOnce
        case (.ignore, _): return until.map { .ignoreUntil($0) }
        case (.allow, .once): return .allowOnce
        case (.allow, _) where scope == .country: return nil
        case (.allow, .always): return .allowAlways(scope)
        case (.allow, _): return until.map { .allowUntil(scope, $0) }
        case (.block, .once): return .blockOnce
        case (.block, .always): return appOnly ? .blockForApp(scope) : .block(scope)
        case (.block, _) where scope == .country: return nil
        case (.block, _): return until.map { .blockUntil(scope, appOnly: appOnly, $0) }
        }
    }
}
