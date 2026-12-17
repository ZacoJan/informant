import Foundation

/// One connection in an exported log.
public struct LogEntry: Codable, Equatable, Sendable {
    public var time: String
    /// Nil while the connection was open. The byte counts are then from its start.
    public var ended: String?
    public var app: String
    /// The app's signing identity, or its path if it is not signed.
    public var app_id: String
    public var remote_ip: String
    public var remote_port: Int
    public var `protocol`: String
    public var host: String?
    public var country: String?
    /// "allowed" or "blocked".
    public var action: String
    public var reason: String
    /// The threat list the destination is on.
    public var list: String?
    /// On a list that only flags.
    public var flagged: Bool
    public var bytes_in: Int64
    public var bytes_out: Int64

    public init(
        time: Date, ended: Date?, app: String, appID: String, ip: String, port: Int, proto: String, host: String?,
        country: String?, allowed: Bool, reason: String, list: String?, flagged: Bool, bytesIn: Int64, bytesOut: Int64
    ) {
        self.time = LogFormat.stamp(time)
        self.ended = ended.map(LogFormat.stamp)
        self.app = app
        app_id = appID
        remote_ip = ip
        remote_port = port
        self.protocol = proto
        self.host = host
        self.country = country
        action = allowed ? "allowed" : "blocked"
        self.reason = reason
        self.list = list
        self.flagged = flagged
        bytes_in = bytesIn
        bytes_out = bytesOut
    }
}

public enum LogFormat: String, CaseIterable, Sendable {
    /// One JSON object per line, as Splunk and Elastic read it.
    case json
    case csv

    /// UTC, so that logs of several Macs line up.
    static func stamp(_ d: Date) -> String { formatter.string(from: d) }

    private static let formatter: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()
    private static let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return e
    }()

    public var header: String {
        self == .json
            ? ""
            : "time,ended,app,app_id,remote_ip,remote_port,protocol,host,country,action,reason,list,flagged,bytes_in,bytes_out\r\n"
    }

    public func line(_ e: LogEntry) -> String {
        switch self {
        case .json:
            return (try? LogFormat.encoder.encode(e)).map { String(decoding: $0, as: UTF8.self) + "\n" } ?? ""
        case .csv:
            let fields = [
                e.time, e.ended ?? "", e.app, e.app_id, e.remote_ip, String(e.remote_port), e.protocol, e.host ?? "",
                e.country ?? "", e.action, e.reason, e.list ?? "", String(e.flagged), String(e.bytes_in),
                String(e.bytes_out),
            ]
            return fields.map(LogFormat.field).joined(separator: ",") + "\r\n"
        }
    }

    /// Programs and lists choose their own names. A spreadsheet runs a field
    /// that starts like a formula, so those get an apostrophe in front. So does what follows a
    /// semicolon, tab or line break, where some spreadsheets start a new field.
    static func field(_ raw: String) -> String {
        var out = String.UnicodeScalarView()
        var atStart = true
        for c in raw.unicodeScalars {
            if atStart, "=+-@\t\r".unicodeScalars.contains(c) { out.append("'") }
            atStart = ";\t\r\n".unicodeScalars.contains(c)
            out.append(c)
        }
        let s = String(out)
        // By scalar: Swift sees "\r\n" as one character.
        guard s.unicodeScalars.contains(where: { ",\"\r\n".unicodeScalars.contains($0) }) else { return s }
        return "\"" + s.replacingOccurrences(of: "\"", with: "\"\"") + "\""
    }
}
