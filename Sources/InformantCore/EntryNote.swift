import Foundation

/// What the user wrote about one entry of a list, and the last day it counts.
/// Saved as a comment after the entry: "5.5.5.1 # until 2027-01-31 ssh attacks".
public struct EntryNote: Hashable, Codable, Sendable {
    public static let maxLength = 200

    public private(set) var note: String
    /// "2027-01-31", on this Mac's calendar. Dates in this form sort by time.
    public private(set) var until: String?

    /// Nil if nothing is left to keep. A note that starts with "until" and a
    /// date sets the expiry date, because that is how it would be read back.
    public init?(note: String = "", until: String? = nil) {
        func cleaned(_ s: String, _ limit: Int) -> String {
            AppInfo.cleanName(s, limit: limit).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        var text = cleaned(note, EntryNote.maxLength + 17)
        self.until = until.flatMap { EntryNote.isDay(Array($0.utf8)) ? $0 : nil }
        let u = Array(text.utf8)
        if self.until == nil, u.starts(with: "until ".utf8), u.count == 16 || (u.count > 16 && u[16] == 0x20),
            EntryNote.isDay(Array(u[6..<16]))
        {
            self.until = String(decoding: u[6..<16], as: UTF8.self)
            text = String(decoding: u[16...], as: UTF8.self)
        }
        self.note = cleaned(text.trimmingCharacters(in: .whitespacesAndNewlines), EntryNote.maxLength)
        if self.note.isEmpty && self.until == nil { return nil }
    }

    /// The same checks for a note sent by the app: it must fit on one line.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        guard
            let n = EntryNote(
                note: try c.decode(String.self, forKey: .note),
                until: try c.decodeIfPresent(String.self, forKey: .until)
            )
        else { throw ValidationError("empty note") }
        self = n
    }

    var comment: String {
        [until.map { "until " + $0 }, note].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " ")
    }

    public func isExpired(on today: String) -> Bool { until.map { $0 < today } ?? false }

    /// The day `days` after `date`, in the form used here.
    public static func day(_ days: Int = 0, after date: Date = Date()) -> String {
        var c = Calendar(identifier: .gregorian)
        c.timeZone = .current
        let d = c.dateComponents([.year, .month, .day], from: c.date(byAdding: .day, value: days, to: date) ?? date)
        return String(format: "%04d-%02d-%02d", d.year ?? 0, d.month ?? 0, d.day ?? 0)
    }

    private static func isDay(_ u: [UInt8]) -> Bool {
        guard u.count == 10, u[4] == 0x2d, u[7] == 0x2d,
            u.indices.allSatisfy({ $0 == 4 || $0 == 7 || (0x30...0x39).contains(u[$0]) })
        else { return false }
        func number(_ r: Range<Int>) -> Int { u[r].reduce(0) { $0 * 10 + Int($1 - 0x30) } }
        let (year, month, day) = (number(0..<4), number(5..<7), number(8..<10))
        guard (2000...2999).contains(year), (1...12).contains(month) else { return false }
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
        let length = month == 2 ? (leap ? 29 : 28) : [4, 6, 9, 11].contains(month) ? 30 : 31
        return (1...length).contains(day)
    }
}

/// A change to entries of one of the user's own lists.
public enum EntryChange: Codable, Sendable {
    case remove
    /// Nil removes the note and the expiry date.
    case annotate(EntryNote?)
}

extension FeedParseResult {
    static func text(of c: CIDR) -> String { c.isHost ? c.network.description : c.description }

    /// Every entry as it is written in the saved list.
    public var entryTexts: [String] { entries.map(FeedParseResult.text) + asns.map { "AS\($0)" } + domains }

    private func keeping(_ keep: (String) -> Bool) -> FeedParseResult {
        var r = self
        r.entries = entries.filter { keep(FeedParseResult.text(of: $0)) }
        r.asns = asns.filter { keep("AS\($0)") }
        r.domains = domains.filter(keep)
        r.notes = notes.filter { keep($0.key) }
        return r
    }

    /// Without the entries whose last day is over.
    public func current(on today: String = EntryNote.day()) -> FeedParseResult {
        guard notes.values.contains(where: { $0.isExpired(on: today) }) else { return self }
        return keeping { notes[$0]?.isExpired(on: today) != true }
    }

    /// The earliest last day of any entry. That entry stops counting the day after.
    public var firstExpiry: String? { notes.values.compactMap(\.until).min() }

    /// Gives a note and an expiry date to entries that have none of their own.
    public func annotated(note: String, until: String?) -> FeedParseResult {
        var r = self
        for e in entryTexts {
            let own = notes[e]
            r.notes[e] = EntryNote(
                note: own.map(\.note).flatMap { $0.isEmpty ? nil : $0 } ?? note, until: own?.until ?? until)
        }
        return r
    }

    public func changed(_ which: Set<String>, _ change: EntryChange) -> FeedParseResult {
        switch change {
        case .remove: return keeping { !which.contains($0) }
        case .annotate(let n):
            var r = self
            for e in entryTexts where which.contains(e) { r.notes[e] = n }
            return r
        }
    }

    /// Adds another list. An entry in both keeps its note unless the new one
    /// has one, and counts again if it had expired.
    public func adding(_ new: FeedParseResult, today: String = EntryNote.day()) -> FeedParseResult {
        var r = FeedParser.parse(text + new.text)
        for e in new.entryTexts where new.notes[e] == nil {
            guard let old = r.notes[e], old.isExpired(on: today) else { continue }
            r.notes[e] = EntryNote(note: old.note)
        }
        return r
    }
}
