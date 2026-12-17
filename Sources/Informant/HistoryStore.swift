#if os(macOS)
    import Foundation
    import InformantCore
    import SQLite3

    /// Local connection history, stored per user in
    /// ~/Library/Application Support/Informant/history.sqlite and pruned by age.
    final class HistoryStore {
        private var db: OpaquePointer?
        private let queue = DispatchQueue(label: "informant.history")
        private let retentionDays = 7
        /// Flows already stored, with a hash of how they were then. A flow is reported on every
        /// state change, and again when the user approves or blocks it.
        private var recorded = [UInt64: Int]()
        private var pruneTimer: DispatchSourceTimer?
        /// When the user last cleared the history. The daemon still knows older connections.
        private var clearedAt = Date.distantPast
        /// Any program of this user can change the file, for example so that reading it never
        /// ends. SQLite stops work that runs past this time.
        private var deadline = Date.distantFuture

        /// Opens the saved history for reading only, for the command line.
        init(readingOnly: Void) {
            let path = HistoryStore.directory.appendingPathComponent("history.sqlite").path
            guard sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, nil) == SQLITE_OK else {
                sqlite3_close(db)
                db = nil
                return
            }
            sqlite3_busy_timeout(db, 5000)
            stopAtDeadline()
        }

        private func stopAtDeadline() {
            exec("PRAGMA trusted_schema=OFF")
            sqlite3_progress_handler(
                db, 100_000,
                { store in
                    Unmanaged<HistoryStore>.fromOpaque(store!).takeUnretainedValue().deadline < Date() ? 1 : 0
                }, Unmanaged.passUnretained(self).toOpaque())
        }

        /// Work on `queue` keeps the store alive, so nothing uses the database any more.
        deinit {
            pruneTimer?.cancel()
            sqlite3_close(db)
        }

        private static var directory: URL {
            FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
                .appendingPathComponent("Informant", isDirectory: true)
        }

        /// With `inMemory`, nothing is read from or written to disk.
        init(inMemory: Bool = false) {
            let dir = HistoryStore.directory
            let path = inMemory ? ":memory:" : dir.appendingPathComponent("history.sqlite").path
            if !inMemory {
                try? FileManager.default.createDirectory(
                    at: dir, withIntermediateDirectories: true,
                    attributes: [.posixPermissions: 0o700])
            }
            guard
                sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nil)
                    == SQLITE_OK
            else { db = nil; return }
            if !inMemory { chmod(path, 0o600) }
            stopAtDeadline()
            deadline = Date().addingTimeInterval(20)
            exec("PRAGMA journal_mode=WAL")
            // Does nothing to the table of that name.
            exec("DROP VIEW IF EXISTS flows")
            exec(
                """
                CREATE TABLE IF NOT EXISTS flows (
                    id INTEGER, time REAL, app TEXT, app_name TEXT, remote TEXT, port INTEGER, proto TEXT,
                    host TEXT, country TEXT, allowed INTEGER, reason TEXT, bytes_in INTEGER, bytes_out INTEGER)
                """)
            // Added later; this does nothing if they are there already.
            for column in ["list TEXT", "flagged INTEGER", "ended REAL"] {
                exec("ALTER TABLE flows ADD COLUMN \(column)")
            }
            exec("CREATE INDEX IF NOT EXISTS flows_time ON flows(time)")
            exec("CREATE INDEX IF NOT EXISTS flows_id ON flows(id)")
            clearedAt = Date(timeIntervalSince1970: Double(number("PRAGMA user_version")) * 60)
            let t = DispatchSource.makeTimerSource(queue: queue)
            t.schedule(deadline: .now(), repeating: .seconds(3600), leeway: .seconds(60))
            t.setEventHandler { [weak self] in self?.prune() }
            t.resume()
            pruneTimer = t
        }

        /// `lists` has the name of each threat list by id.
        func record(_ flows: [FlowEvent], lists: [String: String]) {
            guard !flows.isEmpty else { return }
            queue.async { [weak self] in
                guard let self = self, let db = self.db else { return }
                let flows = flows.filter { $0.time >= self.clearedAt }
                guard !flows.isEmpty else { return }
                self.deadline = Date().addingTimeInterval(20)
                if self.recorded.count > 20_000 { self.recorded.removeAll() }
                var insert: OpaquePointer?
                var update: OpaquePointer?
                defer {
                    sqlite3_finalize(insert)
                    sqlite3_finalize(update)
                }
                // The daemon sends recent connections again whenever the app starts.
                let new =
                    "INSERT INTO flows (id,time,app,app_name,remote,port,proto,host,country,allowed,reason,bytes_in,bytes_out,list,flagged,ended) SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16 WHERE NOT EXISTS (SELECT 1 FROM flows WHERE id = ?1)"
                let change =
                    "UPDATE flows SET host = ?8, allowed = ?10, reason = ?11, bytes_in = ?12, bytes_out = ?13, list = ?14, flagged = ?15, ended = ?16 WHERE id = ?1"
                guard sqlite3_prepare_v2(db, new, -1, &insert, nil) == SQLITE_OK,
                    sqlite3_prepare_v2(db, change, -1, &update, nil) == SQLITE_OK
                else { return }
                self.exec("BEGIN")
                for f in flows {
                    let reason = f.verdict.reason.text(lists: lists)
                    // Everything about a connection that can change later.
                    let state = "\(f.state == .closed)|\(reason)|\(f.hostname ?? "")|\(f.verdict.flaggedBy ?? "")"
                        .hashValue
                    let before = self.recorded.updateValue(state, forKey: f.id)
                    guard before != state else { continue }
                    if before == nil {
                        self.write(f, reason, lists, with: insert)
                        // Saved by an earlier run of the app: bring it up to date.
                        guard sqlite3_changes(db) == 0 else { continue }
                    }
                    self.write(f, reason, lists, with: update)
                }
                self.exec("COMMIT")
            }
        }

        private func write(
            _ f: FlowEvent, _ reason: String, _ lists: [String: String], with stmt: OpaquePointer?
        ) {
            func text(_ i: Int32, _ s: String?) {
                guard let s = s else {
                    sqlite3_bind_null(stmt, i)
                    return
                }
                sqlite3_bind_text(stmt, i, s, -1, unsafeBitCast(-1, to: sqlite3_destructor_type.self))
            }
            sqlite3_reset(stmt)
            sqlite3_clear_bindings(stmt)
            sqlite3_bind_int64(stmt, 1, Int64(bitPattern: f.id))
            sqlite3_bind_double(stmt, 2, f.time.timeIntervalSince1970)
            text(3, f.app.identity)
            text(4, f.app.displayName)
            text(5, f.remote.description)
            sqlite3_bind_int(stmt, 6, Int32(f.remotePort))
            text(7, f.proto.rawValue)
            text(8, f.hostname)
            text(9, f.country)
            sqlite3_bind_int(stmt, 10, f.verdict.allowed ? 1 : 0)
            text(11, reason)
            sqlite3_bind_int64(stmt, 12, Int64(clamping: f.bytesIn))
            sqlite3_bind_int64(stmt, 13, Int64(clamping: f.bytesOut))
            text(14, f.verdict.threatList.map { lists[$0] ?? $0 })
            sqlite3_bind_int(stmt, 15, f.verdict.flaggedBy == nil ? 0 : 1)
            if f.state == .closed {
                sqlite3_bind_double(stmt, 16, f.time.timeIntervalSince1970)
            } else {
                sqlite3_bind_null(stmt, 16)
            }
            sqlite3_step(stmt)
        }

        // MARK: Export

        enum LogScope: String, CaseIterable {
            case all = "Every connection"
            case threats = "Only connections to threat lists"
        }

        /// Writes the connections of the last `hours` to `file`, oldest first, and
        /// returns how many. Goes row by row, so a long history needs little memory.
        func exportLog(hours: Double, scope: LogScope, format: LogFormat, to file: FileHandle) throws -> Int {
            try queue.sync {
                guard let db = db else { throw ValidationError("The connection history could not be opened.") }
                deadline = Date().addingTimeInterval(300)
                var stmt: OpaquePointer?
                defer { sqlite3_finalize(stmt) }
                let sql =
                    "SELECT time,ended,app_name,app,remote,port,proto,host,country,allowed,reason,list,flagged,bytes_in,bytes_out FROM flows WHERE time > ?"
                    + (scope == .threats ? " AND list IS NOT NULL" : "") + " ORDER BY time"
                guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
                    throw ValidationError("There is no connection history yet.")
                }
                sqlite3_bind_double(stmt, 1, Date().timeIntervalSince1970 - hours * 3600)
                func text(_ i: Int32) -> String? { sqlite3_column_text(stmt, i).map { String(cString: $0) } }
                var count = 0
                var chunk = format.header
                while true {
                    let step = sqlite3_step(stmt)
                    if step == SQLITE_DONE { break }
                    guard step == SQLITE_ROW else { throw ValidationError("The connection history could not be read.") }
                    chunk += format.line(
                        LogEntry(
                            time: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 0)),
                            ended: sqlite3_column_type(stmt, 1) == SQLITE_NULL
                                ? nil : Date(timeIntervalSince1970: sqlite3_column_double(stmt, 1)),
                            app: text(2) ?? "", appID: text(3) ?? "", ip: text(4) ?? "",
                            port: Int(sqlite3_column_int(stmt, 5)), proto: text(6) ?? "", host: text(7),
                            country: text(8), allowed: sqlite3_column_int(stmt, 9) == 1, reason: text(10) ?? "",
                            list: text(11), flagged: sqlite3_column_int(stmt, 12) == 1,
                            bytesIn: sqlite3_column_int64(stmt, 13), bytesOut: sqlite3_column_int64(stmt, 14)))
                    count += 1
                    if chunk.utf8.count > 1 << 16 {
                        try file.write(contentsOf: Data(chunk.utf8))
                        chunk = ""
                    }
                }
                try file.write(contentsOf: Data(chunk.utf8))
                return count
            }
        }

        /// Connections over the last `hours`, by place on the map and who decided.
        func placeCounts(hours: Double, geo: GeoNames, completion: @escaping ([MapPlace: DecisionCounts]) -> Void) {
            queue.async { [weak self] in
                var out: [MapPlace: DecisionCounts] = [:]
                guard let db = self?.db else { return onMainRunLoop { completion(out) } }
                self?.deadline = Date().addingTimeInterval(30)
                var stmt: OpaquePointer?
                let sql =
                    "SELECT remote, country, allowed, reason, COUNT(*) FROM flows WHERE time > ? AND country IS NOT NULL GROUP BY remote, country, allowed, reason"
                if sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK {
                    sqlite3_bind_double(stmt, 1, Date().timeIntervalSince1970 - hours * 3600)
                    func text(_ i: Int32) -> String { sqlite3_column_text(stmt, i).map { String(cString: $0) } ?? "" }
                    while sqlite3_step(stmt) == SQLITE_ROW {
                        guard let ip = IPAddress(text(0)), let place = geo.locate(ip, country: text(1)) else {
                            continue
                        }
                        let d = Decision(allowed: sqlite3_column_int(stmt, 2) == 1, label: text(3))
                        out[place, default: DecisionCounts()][d] += Int(sqlite3_column_int64(stmt, 4))
                    }
                }
                sqlite3_finalize(stmt)
                onMainRunLoop { completion(out) }
            }
        }

        /// What apps were connected to in the last 7 days, apart from connections
        /// that a threat list already caught. Latest first. Any program of this
        /// user can change the file, and this goes to the daemon, so check it.
        func contacts(completion: @escaping ([PastContact]) -> Void) {
            queue.async { [weak self] in
                var out = [PastContact]()
                var stmt: OpaquePointer?
                self?.deadline = Date().addingTimeInterval(30)
                let sql =
                    "SELECT app_name, app, remote, host, MAX(time), COUNT(*) FROM flows WHERE time > ? AND allowed = 1 AND list IS NULL GROUP BY app, remote, host ORDER BY MAX(time) DESC LIMIT 100000"
                if let db = self?.db, sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK {
                    sqlite3_bind_double(stmt, 1, Date().timeIntervalSince1970 - 7 * 86400)
                    func text(_ i: Int32) -> String? { sqlite3_column_text(stmt, i).map { String(cString: $0) } }
                    while sqlite3_step(stmt) == SQLITE_ROW {
                        guard let ip = text(2).flatMap({ IPAddress($0) }) else { continue }
                        out.append(
                            PastContact(
                                app: AppInfo.cleanName(text(0) ?? "", limit: 64),
                                appID: AppInfo.cleanName(text(1) ?? "", limit: 1024),
                                address: SeenAddress(ip: ip, host: text(3).flatMap(Domain.normalize)),
                                last: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 4)),
                                count: Int(sqlite3_column_int64(stmt, 5))))
                    }
                }
                sqlite3_finalize(stmt)
                let contacts = out
                DispatchQueue.main.async { completion(contacts) }
            }
        }

        /// Deletes what is too old. Runs on `queue`, from the hourly timer.
        private func prune() {
            guard let db = db else { return }
            deadline = Date().addingTimeInterval(60)
            var stmt: OpaquePointer?
            if sqlite3_prepare_v2(db, "DELETE FROM flows WHERE time < ?", -1, &stmt, nil) == SQLITE_OK {
                sqlite3_bind_double(stmt, 1, Date().timeIntervalSince1970 - Double(retentionDays) * 86400)
                sqlite3_step(stmt)
            }
            sqlite3_finalize(stmt)
        }

        func clear() {
            queue.async { [weak self] in
                guard let self = self else { return }
                self.clearedAt = Date()
                self.deadline = Date().addingTimeInterval(300)
                self.exec("DELETE FROM flows")
                // In minutes: the number has 32 bits.
                self.exec("PRAGMA user_version=\(Int(self.clearedAt.timeIntervalSince1970 / 60) + 1)")
                // Otherwise the old rows stay in the file until they are overwritten.
                self.exec("VACUUM")
                self.exec("PRAGMA wal_checkpoint(TRUNCATE)")
            }
        }

        private func number(_ sql: String) -> Int64 {
            var stmt: OpaquePointer?
            defer { sqlite3_finalize(stmt) }
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, sqlite3_step(stmt) == SQLITE_ROW else {
                return 0
            }
            return sqlite3_column_int64(stmt, 0)
        }

        private func exec(_ sql: String) {
            guard let db = db else { return }
            sqlite3_exec(db, sql, nil, nil, nil)
        }
    }
#endif
