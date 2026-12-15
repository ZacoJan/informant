#if os(macOS)
    import Foundation
    import InformantCore
    import SQLite3

    /// Local connection history, stored per user in
    /// ~/Library/Application Support/Informant/history.sqlite and pruned by age.
    final class HistoryStore {
        private var db: OpaquePointer?
        private let queue = DispatchQueue(label: "informant.history")
        var retentionDays = 7
        /// Flow ids already stored, since a flow is reported on every state change.
        private var recorded = Set<UInt64>()
        private var pruneTimer: DispatchSourceTimer?

        init() {
            let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
                .appendingPathComponent("Informant", isDirectory: true)
            try? FileManager.default.createDirectory(
                at: dir, withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700])
            let path = dir.appendingPathComponent("history.sqlite").path
            guard
                sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nil)
                    == SQLITE_OK
            else { db = nil; return }
            chmod(path, 0o600)
            exec("PRAGMA journal_mode=WAL")
            exec(
                """
                CREATE TABLE IF NOT EXISTS flows (
                    id INTEGER, time REAL, app TEXT, app_name TEXT, remote TEXT, port INTEGER, proto TEXT,
                    host TEXT, country TEXT, allowed INTEGER, reason TEXT, bytes_in INTEGER, bytes_out INTEGER)
                """)
            exec("CREATE INDEX IF NOT EXISTS flows_time ON flows(time)")
            let t = DispatchSource.makeTimerSource(queue: queue)
            t.schedule(deadline: .now(), repeating: .seconds(3600), leeway: .seconds(60))
            t.setEventHandler { [weak self] in self?.prune() }
            t.resume()
            pruneTimer = t
        }

        func record(_ flows: [FlowEvent]) {
            let candidates = flows.filter { $0.state != .closed }
            guard !candidates.isEmpty else { return }
            queue.async { [weak self] in
                guard let self = self, let db = self.db else { return }
                // Flow ids restart with the daemon, so a bounded set is enough.
                if self.recorded.count > 100_000 { self.recorded.removeAll() }
                let new = candidates.filter { self.recorded.insert($0.id).inserted }
                guard !new.isEmpty else { return }
                var stmt: OpaquePointer?
                let sql = "INSERT INTO flows VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)"
                guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return }
                defer { sqlite3_finalize(stmt) }
                self.exec("BEGIN")
                let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
                for f in new {
                    sqlite3_reset(stmt)
                    sqlite3_bind_int64(stmt, 1, Int64(bitPattern: f.id))
                    sqlite3_bind_double(stmt, 2, f.time.timeIntervalSince1970)
                    sqlite3_bind_text(stmt, 3, f.app.identity, -1, transient)
                    sqlite3_bind_text(stmt, 4, f.app.displayName, -1, transient)
                    sqlite3_bind_text(stmt, 5, f.remote.description, -1, transient)
                    sqlite3_bind_int(stmt, 6, Int32(f.remotePort))
                    sqlite3_bind_text(stmt, 7, f.proto.rawValue, -1, transient)
                    if let h = f.hostname {
                        sqlite3_bind_text(stmt, 8, h, -1, transient)
                    } else {
                        sqlite3_bind_null(stmt, 8)
                    }
                    if let c = f.country {
                        sqlite3_bind_text(stmt, 9, c, -1, transient)
                    } else {
                        sqlite3_bind_null(stmt, 9)
                    }
                    sqlite3_bind_int(stmt, 10, f.verdict.allowed ? 1 : 0)
                    sqlite3_bind_text(stmt, 11, f.verdict.reason.label, -1, transient)
                    sqlite3_bind_int64(stmt, 12, Int64(clamping: f.bytesIn))
                    sqlite3_bind_int64(stmt, 13, Int64(clamping: f.bytesOut))
                    sqlite3_step(stmt)
                }
                self.exec("COMMIT")
            }
        }

        /// Connection counts per destination country over the last `hours`.
        func countryCounts(hours: Double, completion: @escaping ([String: (allowed: Int, blocked: Int)]) -> Void) {
            queue.async { [weak self] in
                var out: [String: (allowed: Int, blocked: Int)] = [:]
                guard let db = self?.db else { return DispatchQueue.main.async { completion(out) } }
                var stmt: OpaquePointer?
                let sql =
                    "SELECT country, allowed, COUNT(*) FROM flows WHERE time > ? AND country IS NOT NULL GROUP BY country, allowed"
                if sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK {
                    sqlite3_bind_double(stmt, 1, Date().timeIntervalSince1970 - hours * 3600)
                    while sqlite3_step(stmt) == SQLITE_ROW {
                        guard let c = sqlite3_column_text(stmt, 0) else { continue }
                        let code = String(cString: c)
                        let n = Int(sqlite3_column_int64(stmt, 2))
                        var e = out[code] ?? (0, 0)
                        if sqlite3_column_int(stmt, 1) == 1 { e.allowed += n } else { e.blocked += n }
                        out[code] = e
                    }
                }
                sqlite3_finalize(stmt)
                DispatchQueue.main.async { completion(out) }
            }
        }

        /// Runs on `queue`, from the hourly timer.
        private func prune() {
            guard let db = db else { return }
            var stmt: OpaquePointer?
            if sqlite3_prepare_v2(db, "DELETE FROM flows WHERE time < ?", -1, &stmt, nil) == SQLITE_OK {
                sqlite3_bind_double(stmt, 1, Date().timeIntervalSince1970 - Double(retentionDays) * 86400)
                sqlite3_step(stmt)
            }
            sqlite3_finalize(stmt)
        }

        func clear() {
            queue.async { [weak self] in
                self?.exec("DELETE FROM flows")
                self?.recorded.removeAll()
            }
        }

        private func exec(_ sql: String) {
            guard let db = db else { return }
            sqlite3_exec(db, sql, nil, nil, nil)
        }
    }
#endif
