import Foundation

/// Bounded IP-to-hostname cache filled from DNS answers. When full, the
/// oldest entry is dropped.
public struct DNSCache {
    private var map: [IPAddress: String] = [:]
    private var order: [IPAddress] = []
    private var head = 0
    public let capacity: Int

    public init(capacity: Int) { self.capacity = max(1, capacity) }

    public mutating func insert(ip: IPAddress, name: String) {
        if map[ip] == nil {
            if order.count < capacity {
                order.append(ip)
            } else {
                map[order[head]] = nil
                order[head] = ip
                head = (head + 1) % capacity
            }
        }
        map[ip] = name
    }

    public func name(for ip: IPAddress) -> String? { map[ip] }

    public var count: Int { map.count }

    public var entries: [(IPAddress, String)] { map.map { ($0.key, $0.value) } }
}

/// Keeps the last result of slow work and repeats the work only for new
/// input. Comparing unchanged arrays is instant, because they share storage.
public struct Memo<Input: Equatable, Output> {
    private var last: (input: Input, output: Output)?

    public init() {}

    public mutating func value(for input: Input, _ make: () -> Output) -> Output {
        if let l = last, l.input == input { return l.output }
        let o = make()
        last = (input, o)
        return o
    }
}

/// The addresses each domain in a rule has resolved to. Kept apart from
/// `DNSCache`, which knows one name per address: on shared hosting another
/// website with the same address must not lift a block.
public struct DomainAddresses {
    private var seen: [String: [IPAddress: Date]] = [:]
    /// How long an address counts after it was last in a DNS answer.
    public let lifetime: TimeInterval
    public let maxPerDomain: Int

    public init(lifetime: TimeInterval = 24 * 3600, maxPerDomain: Int = 4096) {
        self.lifetime = lifetime
        self.maxPerDomain = max(1, maxPerDomain)
    }

    /// Follows the domains that have rules. New ones start with what `known` has.
    public mutating func track(
        _ domains: Set<String>, known: @autoclosure () -> [(IPAddress, String)], now: Date = Date()
    ) {
        seen = seen.filter { domains.contains($0.key) }
        guard domains.contains(where: { seen[$0] == nil }) else { return }
        let known = known()
        for d in domains where seen[d] == nil {
            seen[d] = [:]
            for (ip, name) in known where Domain.matches(host: name, domain: d) { add(ip, to: d, now: now) }
        }
    }

    /// Records a DNS answer. Returns true if it adds an address to a domain.
    public mutating func learn(ip: IPAddress, name: String, now: Date = Date()) -> Bool {
        var new = false
        for d in seen.keys where Domain.matches(host: name, domain: d) {
            if seen[d]![ip] == nil { new = true }
            add(ip, to: d, now: now)
        }
        return new
    }

    private mutating func add(_ ip: IPAddress, to domain: String, now: Date) {
        if seen[domain]![ip] == nil, seen[domain]!.count >= maxPerDomain,
            let oldest = seen[domain]!.min(by: { $0.value < $1.value })
        {
            seen[domain]![oldest.key] = nil
        }
        seen[domain]![ip] = now
    }

    /// Forgets addresses not seen for `lifetime`. Returns true if any were.
    public mutating func prune(now: Date = Date()) -> Bool {
        var changed = false
        for d in seen.keys {
            let kept = seen[d]!.filter { now.timeIntervalSince($0.value) <= lifetime }
            if kept.count != seen[d]!.count {
                seen[d] = kept
                changed = true
            }
        }
        return changed
    }

    /// Every known address with the domain it belongs to.
    public var resolutions: [(IPAddress, String)] {
        seen.flatMap { domain, ips in ips.keys.map { ($0, domain) } }
    }
}

/// The addresses that domains on lists have resolved to. Lists can hold
/// 100,000 domains, so only those this Mac looks up take up space.
public struct ListedNames {
    private struct Seen {
        var name: String
        /// Whose name it is, so that nobody can push out the addresses of others.
        var domain: String
        var last: Date
        var until: Date
    }
    private var lists: [String: DomainSet] = [:]
    private var seen: [String: [IPAddress: Seen]] = [:]
    /// How long an address counts after it was last in a DNS answer, or longer, up
    /// to a day, if the answer says so. Shorter than for a rule: lists name many sites on shared servers, where
    /// a blocked address can belong to other sites too.
    public let lifetime: TimeInterval
    public let maxPerList: Int
    public let maxPerDomain: Int

    public init(lifetime: TimeInterval = 3600, maxPerList: Int = 4096, maxPerDomain: Int = 256) {
        self.lifetime = lifetime
        self.maxPerDomain = max(1, maxPerDomain)
        self.maxPerList = max(1, maxPerList)
    }

    /// Replaces the lists, and forgets addresses of domains no longer on them.
    public mutating func setLists(_ new: [String: DomainSet]) {
        lists = new.filter { !$0.value.isEmpty }
        for (id, ips) in seen {
            let kept = ips.filter { lists[id]?.covers($0.value.name) == true }
            seen[id] = kept.isEmpty ? nil : kept
        }
    }

    /// Records that `name` is at `ip`. Returns the lists for which that is new.
    /// Whoever runs a listed domain chooses its address, so one on the local
    /// network or this Mac is ignored.
    public mutating func learn(ip: IPAddress, name: String, ttl: UInt32 = 0, now: Date = Date()) -> [String] {
        var new = [String]()
        lazy var domain = Domain.registrable(name)
        for (id, domains) in lists where domains.covers(name) {
            guard !SpecialRanges.reserved.contains(ip) else { return [] }
            if seen[id]?[ip] == nil {
                new.append(id)
                makeRoom(in: id, for: domain)
            }
            let until = now.addingTimeInterval(min(max(lifetime, Double(ttl)), 86400))
            seen[id, default: [:]][ip] = Seen(name: name, domain: domain, last: now, until: until)
        }
        return new
    }

    /// Forgets the address seen longest ago: of this domain if it has many, else of the one with
    /// the most if the list is full.
    private mutating func makeRoom(in id: String, for domain: String) {
        guard let ips = seen[id], ips.count >= min(maxPerDomain, maxPerList) else { return }
        var counts = [domain: 1]
        for s in ips.values { counts[s.domain, default: 0] += 1 }
        var from = domain
        if counts[domain]! <= maxPerDomain {
            guard ips.count >= maxPerList else { return }
            if let most = counts.max(by: { $0.value < $1.value }), most.value > counts[domain]! { from = most.key }
        }
        if counts[from]! == 1, from == domain { from = counts.keys.first { $0 != domain } ?? domain }
        let oldest = ips.filter { $0.value.domain == from }.min { $0.value.last < $1.value.last }
        if let o = oldest { seen[id]![o.key] = nil }
    }

    /// Returns true if any address was forgotten.
    public mutating func prune(now: Date = Date()) -> Bool {
        var changed = false
        for (id, ips) in seen {
            let kept = ips.filter { $0.value.until > now }
            guard kept.count != ips.count else { continue }
            changed = true
            seen[id] = kept.isEmpty ? nil : kept
        }
        return changed
    }

    public var sets: [String: CIDRSet] { seen.mapValues { CIDRSet($0.keys.map { CIDR(host: $0) }) } }
}

/// Connections seen before their DNS answer was read. A name is only given to
/// recent ones: later, the same address may belong to another website.
public struct UnnamedFlows {
    public struct Entry: Equatable, Sendable {
        public let key: String
        public let id: UInt64
        let time: Date
    }

    private var entries: [IPAddress: [Entry]] = [:]
    /// The oldest entry's time: pruning before it is too old frees nothing.
    private var oldest: Date?
    public let window: TimeInterval

    public init(window: TimeInterval = 5) { self.window = window }

    public var isEmpty: Bool { entries.isEmpty }

    public mutating func add(ip: IPAddress, key: String, id: UInt64, now: Date = Date()) {
        // Full, a flood would make every add rebuild the table for nothing.
        if entries.count >= 1000, let o = oldest, now.timeIntervalSince(o) > window { prune(now: now) }
        guard entries.count < 1000 || entries[ip] != nil, entries[ip, default: []].count < 100 else { return }
        entries[ip, default: []].append(Entry(key: key, id: id, time: now))
        if oldest == nil { oldest = now }
    }

    /// Removes and returns the recent connections to `ip`.
    public mutating func take(ip: IPAddress, now: Date = Date()) -> [Entry] {
        (entries.removeValue(forKey: ip) ?? []).filter { now.timeIntervalSince($0.time) <= window }
    }

    public mutating func prune(now: Date = Date()) {
        entries = entries.compactMapValues { list in
            let kept = list.filter { now.timeIntervalSince($0.time) <= window }
            return kept.isEmpty ? nil : kept
        }
        oldest = entries.values.lazy.flatMap { $0 }.map(\.time).min()
    }
}

/// Fixed-size ring buffer. `elements` is ordered oldest first.
public struct Ring<T> {
    private var items: [T] = []
    private var head = 0
    public let capacity: Int

    public init(capacity: Int) { self.capacity = max(1, capacity) }

    public mutating func append(_ x: T) {
        if items.count < capacity {
            items.append(x)
        } else {
            items[head] = x
            head = (head + 1) % capacity
        }
    }

    public var count: Int { items.count }

    /// The oldest element, which the next `append` replaces when full.
    public var oldest: T? { items.isEmpty ? nil : items[items.count < capacity ? 0 : head] }

    public var elements: [T] { Array(items[head...] + items[..<head]) }
}

/// Remembers the most recent `capacity` keys.
public struct RecentKeys {
    private var set = Set<String>()
    private var ring: Ring<String>
    public let capacity: Int

    public init(capacity: Int) {
        self.capacity = max(1, capacity)
        ring = Ring(capacity: self.capacity)
    }

    /// Adds `key`. Returns false if it was already present.
    public mutating func insert(_ key: String) -> Bool {
        guard !set.contains(key) else { return false }
        if ring.count == capacity, let oldest = ring.oldest { set.remove(oldest) }
        ring.append(key)
        set.insert(key)
        return true
    }

    public func contains(_ key: String) -> Bool { set.contains(key) }
}

/// Counts the bytes on their way to a reader that may have stopped reading.
public struct SendBacklog {
    public private(set) var bytes = 0
    public let limit: Int

    public init(limit: Int) { self.limit = limit }

    /// False if this does not fit any more. A message on its own always fits.
    public mutating func add(_ n: Int) -> Bool {
        guard bytes == 0 || n <= limit - bytes else { return false }
        bytes += n
        return true
    }

    public mutating func sent(_ n: Int) { bytes = max(0, bytes - n) }
}
