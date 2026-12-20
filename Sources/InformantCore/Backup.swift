import Foundation

/// An exported file: settings, rules, or both, as JSON. It may come from
/// anyone, so nothing in it is used before `checked()` has passed.
public struct Backup: Codable, Equatable, Sendable {
    public static let currentFormat = "informant-backup"
    public static let currentVersion = 1
    /// Leaves room for the message to the daemon, which has a limit of its own.
    public static let maxFileBytes = 6 * 1024 * 1024
    public static let maxListBytes = 5 * 1024 * 1024

    /// The entries of a list that came from a file. Other lists are downloaded.
    public struct SavedList: Codable, Equatable, Sendable {
        public var id: String
        public var text: String

        public init(id: String, text: String) {
            self.id = id
            self.text = text
        }
    }

    /// How the app looks. The user's location is left out on purpose.
    public struct Look: Codable, Equatable, Sendable {
        public var theme: AppTheme
        public var mapColors: MapColors
        /// Live traffic is always on now. Kept so older versions can read the backup.
        public var liveTraffic = true

        public init(theme: AppTheme, mapColors: MapColors) {
            self.theme = theme
            self.mapColors = mapColors
        }
    }

    public var format = Backup.currentFormat
    public var version = Backup.currentVersion
    public var settings: Settings?
    public var lists: [SavedList]?
    public var look: Look?
    public var rules: [Rule]?

    public init() {}

    // MARK: Files

    public func fileData() throws -> Data {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .secondsSince1970
        e.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let data = try e.encode(self)
        guard data.count <= Backup.maxFileBytes else { throw ValidationError("This is too large to export.") }
        return data
    }

    /// Reads and checks a file.
    public static func read(_ data: Data) throws -> Backup {
        guard data.count <= maxFileBytes else { throw ValidationError("That file is too large.") }
        struct Header: Decodable {
            let format: String
            let version: Int
        }
        guard let h = try? IPC.decodeUntrusted(Header.self, from: data), h.format == currentFormat else {
            throw ValidationError("That is not a file exported by Informant.")
        }
        guard h.version == currentVersion else {
            throw ValidationError("That file was made by a different version of Informant.")
        }
        guard let b = try? IPC.decode(Backup.self, from: data) else {
            throw ValidationError("That file is damaged or was changed in a way Informant can't read.")
        }
        return try b.checked()
    }

    // MARK: Checks

    /// The same backup, cleaned. Throws if any part of it cannot be used, so
    /// a file is taken whole or not at all.
    public func checked() throws -> Backup {
        guard format == Backup.currentFormat, version == Backup.currentVersion else {
            throw ValidationError("not an Informant backup")
        }
        guard settings != nil || rules != nil else { throw ValidationError("There is nothing to import in that file.") }
        var b = self
        if let s = settings {
            b.settings = try s.validated()
            try checkLists(of: s)
        } else {
            b.lists = nil
            b.look = nil
        }
        if let l = look {
            guard l.mapColors.countries.count <= 300,
                l.mapColors.countries.keys.allSatisfy({
                    $0.utf8.count == 2 && $0.utf8.allSatisfy { (0x41...0x5a).contains($0) }
                })
            else { throw ValidationError("invalid map colours") }
        }
        if let r = rules {
            guard r.count <= Config.maxRules else { throw ValidationError("too many rules") }
            b.rules = try r.map(Backup.checked)
        }
        return b
    }

    /// Every list from a file comes with its entries, and no others do.
    private func checkLists(of s: Settings) throws {
        let saved = lists ?? []
        let expected = Set(s.customFeeds.filter(\.isImported).map(\.id))
        guard saved.count == expected.count, Set(saved.map(\.id)) == expected else {
            throw ValidationError("a list in that file is missing its addresses")
        }
        guard saved.reduce(0, { $0 + $1.text.utf8.count }) <= Backup.maxListBytes else {
            throw ValidationError("the lists in that file are too large")
        }
    }

    private static func checked(_ rule: Rule) throws -> Rule {
        var r = try rule.validated()
        if let app = r.appIdentity, !AppInfo.isValidIdentity(app) {
            throw ValidationError("invalid app in a rule")
        }
        // Ids from a file could clash with each other or with existing rules.
        r.id = UUID()
        let t = r.created.timeIntervalSince1970
        r.created = Date(timeIntervalSince1970: t.isFinite ? min(max(t, 0), Date().timeIntervalSince1970) : 0)
        return r
    }

    /// Gives the user's lists new ids, so none picks up the saved entries of a
    /// list that had the same id on this Mac.
    public func withFreshListIDs() -> Backup {
        guard var s = settings else { return self }
        var new = [String: String]()
        for i in s.customFeeds.indices {
            let id = FeedSource.newID(s.customFeeds[i].isImported ? "import" : "link")
            new[s.customFeeds[i].id] = id
            s.customFeeds[i].id = id
        }
        s.enabledFeeds = s.enabledFeeds.map { new[$0] ?? $0 }
        s.flagOnly = s.flagOnly.map { new[$0] ?? $0 }
        var b = self
        b.settings = s
        b.lists = lists?.map { SavedList(id: new[$0.id] ?? $0.id, text: $0.text) }
        return b
    }

    // MARK: Summary

    /// What importing would change, for the user to check first.
    public var summary: [String] {
        var out = [String]()
        if let s = settings {
            out.append(
                "Settings: " + (s.mode == .ask ? "ask about new connections" : "monitor only") + ", "
                    + (s.enforcement == .failOpen ? "fail-open" : "fail-closed") + ".")
            out.append(
                "Blocked countries: \(s.blockedCountries.count). Blocked networks: \(s.blockedASNs.count). Lists turned on: \(s.enabledFeeds.count)."
            )
        }
        if let r = rules {
            let allow = r.filter { $0.action == .allow }.count
            out.append("Rules: \(allow) allow, \(r.count - allow) block.")
        }
        return out
    }

    /// The parts that let more through than now, contact a website or could cut off the network.
    public func warnings(current: Settings? = nil) -> [String] {
        var out = [String]()
        if let s = settings {
            if let old = current {
                let countries = Set(old.blockedCountries).subtracting(s.blockedCountries).count
                let networks = Set(old.blockedASNs).subtracting(s.blockedASNs).count
                let lists = Set(old.enabledFeeds.filter { old.use(of: $0) == .block })
                    .subtracting(s.enabledFeeds.filter { s.use(of: $0) == .block }).count
                if countries + networks + lists > 0 {
                    out.append(
                        "Stops blocking \(countries) countries, \(networks) networks and \(lists) lists that are blocked now."
                    )
                }
                if old.enforcement == .failClosed, s.enforcement == .failOpen { out.append("Turns off fail-closed.") }
                if old.mode == .ask, s.mode != .ask { out.append("Stops asking about new connections.") }
            }
            if !s.vpnPresets.isEmpty, s.enforcement == .failClosed {
                out.append("Lets every app reach any server on the ports of \(s.vpnPresets.count) VPN presets.")
            }
            for f in s.customFeeds where f.isAllowList && s.enabledFeeds.contains(f.id) {
                out.append("Opens every address on the list \"\(f.name)\" for all apps.")
            }
            for f in s.allFeeds where s.enabledFeeds.contains(f.id) && s.flagOnly.contains(f.id) {
                out.append("Only flags what is on the list \"\(f.name)\" and doesn't block it.")
            }
            let hosts = Set(
                s.customFeeds.filter { s.enabledFeeds.contains($0.id) }.compactMap { URL(string: $0.url)?.host })
            if !hosts.isEmpty {
                out.append("Downloads lists from: " + hosts.sorted().joined(separator: ", ") + ".")
            }
            if s.allowVPNInterfaces { out.append("Lets everything inside VPN tunnels through.") }
            if s.enforcement == .failClosed {
                out.append("Turns on fail-closed. It switches back after 60 seconds unless you confirm.")
            }
        }
        let wide = (rules ?? []).filter { r in
            guard r.action == .allow else { return false }
            switch r.target {
            case .any: return true
            case .network(let c): return c.family == .v4 ? c.prefix <= 8 : c.prefix <= 20
            case .domain(let d): return !Domain.isListable(d)
            }
        }
        for r in wide.prefix(5) {
            let id = AppInfo.cleanName(r.appIdentity ?? "", limit: 200)
            let name = r.appName ?? AppInfo.shortName(identity: id)
            // Anyone can write any name into a file, so show the program it really means too.
            out.append("Allows \(r.isAppOnly ? "\(name) (\(id))" : "every app") to reach \(r.target).")
        }
        if wide.count > 5 { out.append("And \(wide.count - 5) more rules that allow very large ranges.") }
        let allowed = (rules ?? []).compactMap { r -> CIDR? in
            if r.action == .allow, case .network(let c) = r.target { return c }
            return nil
        }
        if FeedSanity.coversTooMuch(CIDRSet(allowed)) {
            out.append("Together, its rules allow a large part of the internet.")
        }
        return out
    }
}

extension Config {
    /// Adds many rules at once. The last rule for the same thing wins.
    public mutating func addRules(_ new: [Rule], replacingAll: Bool) throws {
        struct Key: Hashable {
            let target: RuleTarget
            let app: String?
            let appOnly: Bool
        }
        var seen = Set<Key>()
        let kept = ((replacingAll ? [] : rules) + new).reversed().filter {
            seen.insert(Key(target: $0.target, app: $0.appIdentity, appOnly: $0.isAppOnly)).inserted
        }
        guard kept.count <= Config.maxRules else { throw ValidationError("rule limit reached") }
        rules = kept.reversed()
    }
}
