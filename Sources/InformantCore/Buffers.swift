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

/// Connections seen before their DNS answer was read. A name is only given to
/// recent ones: later, the same address may belong to another website.
public struct UnnamedFlows {
    public struct Entry: Equatable, Sendable {
        public let key: String
        public let id: UInt64
        let time: Date
    }

    private var entries: [IPAddress: [Entry]] = [:]
    public let window: TimeInterval

    public init(window: TimeInterval = 5) { self.window = window }

    public var isEmpty: Bool { entries.isEmpty }

    public mutating func add(ip: IPAddress, key: String, id: UInt64, now: Date = Date()) {
        if entries.count >= 1000 { prune(now: now) }
        guard entries.count < 1000, entries[ip, default: []].count < 100 else { return }
        entries[ip, default: []].append(Entry(key: key, id: id, time: now))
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
