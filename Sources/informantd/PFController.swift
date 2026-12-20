#if os(macOS)
    import Foundation
    import InformantCore
    import os.log

    /// Manages the `com.apple/informant` anchor. /etc/pf.conf is never edited:
    /// it already loads `com.apple/*` anchors.
    final class PFController {
        private let log = OSLog(subsystem: "com.informant.daemon", category: "pf")
        private(set) var active = false
        var lastError: String? {
            let all = [error, appError].compactMap { $0 }
            return all.isEmpty ? nil : all.joined(separator: "; ")
        }
        private var error: String?
        private var appError: String?
        /// pf did not take the last change, so `verify` tries again.
        private var needsRetry = false
        /// How often pf or the anchor had to be restored.
        private(set) var repairs = 0
        private var token: String?
        private var loadedRules: String?
        private var loadedTables: [String: Int] = [:]
        /// What the table files hold, which pf may not have loaded.
        private var writtenTables: [String: Int] = [:]
        private var lastPolicy: PolicySnapshot?
        private struct TableFile {
            var path: String
            var hash: Int
            var empty: Bool
        }
        /// The files written for lists, countries and networks, and what they were made from.
        private var savedLists: (lists: PolicySnapshot.Lists, files: [String: TableFile], dropped: Int)?
        /// Rules for single connections; nil until first loaded.
        private var loadedAppRules: String?

        private static let replaced =
            "pf main ruleset was replaced by other software and does not evaluate anchor \"com.apple/*\"; "
            + "blocking is unavailable (monitoring still works)"

        func start() {
            releaseStaleToken()
            enable()
            guard ensureMainRulesetHasAppleAnchor() else {
                fail(PFController.replaced)
                return
            }
            active = true
            error = nil
        }

        /// Loads rules and tables, changing only what differs. Rules and tables
        /// load together, so new rules never run with empty tables.
        func apply(_ policy: PolicySnapshot) {
            lastPolicy = policy
            guard active else { return }
            needsRetry = false
            if policy.panic {
                // Removing everything needs no room in pf and no files, so little can go wrong.
                guard flushAnchor() else { return failedLoad("removing the rules failed") }
                error = nil
                return
            }
            var errors = [String]()
            var files: [String: TableFile] = [:]
            func write(_ tables: [String: [CIDR]]) -> Bool {
                var ok = true
                for (name, cidrs) in tables {
                    let text = PFCompiler.tableFile(cidrs)
                    let path = Paths.tables + "/\(name).txt"
                    let hash = text.hashValue
                    if writtenTables[name] != hash || !FileManager.default.fileExists(atPath: path) {
                        writtenTables[name] = nil
                        do { try FileSecurity.writeAtomically(Data(text.utf8), to: path) } catch {
                            errors.append("writing table \(name) failed: \(error)")
                            needsRetry = true
                            ok = false
                            continue
                        }
                        writtenTables[name] = hash
                    }
                    files[name] = TableFile(path: path, hash: hash, empty: cidrs.isEmpty)
                }
                return ok
            }
            let small = policy.ruleTables()
            _ = write(small)

            // The tables of lists, countries and networks can hold up to 180,000 entries. Reuse their files
            // unless the lists changed. Room for rules is set aside in steps, so
            // that one more rule does not change how many entries fit.
            let used = small.values.reduce(0) { $0 + $1.count }
            let limit = max(0, PFCompiler.maxTableEntries - (used / 8192 + 1) * 8192)
            let lists = policy.lists(limit: limit)
            let dropped: Int
            if let saved = savedLists, saved.lists == lists,
                saved.files.values.allSatisfy({ FileManager.default.fileExists(atPath: $0.path) })
            {
                files.merge(saved.files) { a, _ in a }
                dropped = saved.dropped
            } else {
                let (tables, n) = policy.listTables(limit: limit)
                dropped = n
                let ok = write(tables)
                savedLists = ok ? (lists, files.filter { tables[$0.key] != nil }, n) : nil
            }
            if dropped > 0 {
                errors.append(
                    "\(dropped) country/feed ranges not loaded: pf table limit of \(PFCompiler.maxTableEntries) entries reached"
                )
            }

            let rules = PFCompiler.rules(for: policy, tableDirectory: Paths.tables)
            if rules != loadedRules {
                let r = load(rules, failOpen: policy.enforcement == .failOpen)
                guard r.status == 0 else {
                    return failedLoad(
                        "loading anchor failed: \(String(decoding: r.output.prefix(400), as: UTF8.self))")
                }
                loadedRules = rules
                loadedTables = files.mapValues(\.hash)
                // Make sure the app rules are still there under the new rules.
                if let apps = loadedAppRules, !apps.isEmpty {
                    let r = pfctl(["-a", PFCompiler.appAnchor, "-f", "-"], input: Data(apps.utf8))
                    if r.status != 0 { loadedAppRules = nil }
                }
            } else {
                for (name, f) in files where loadedTables[name] != f.hash {
                    let replace = ["-a", PFCompiler.anchor, "-t", name, "-T", "replace", "-f", f.path]
                    var r = f.empty ? flushTable(name) : pfctl(replace)
                    if r.status != 0, !f.empty {
                        // pf adds the new entries before it removes the old ones, and may lack room for both.
                        flushTable(name)
                        r = pfctl(replace)
                    }
                    if r.status == 0 {
                        loadedTables[name] = f.hash
                    } else {
                        needsRetry = true
                        errors.append(
                            "updating table \(name) failed: \(String(decoding: r.output.prefix(300), as: UTF8.self))")
                    }
                }
            }
            if errors.isEmpty { error = nil } else { fail(errors.joined(separator: "; ")) }
        }

        /// Loads the rules with their tables. pf keeps the old tables until the new ones are complete.
        /// If it lacks room for both, the long lists are emptied first, and for fail-open the old
        /// rules are removed if need be: they may be the ones that block everything.
        private func load(_ rules: String, failOpen: Bool) -> Subprocess.Result {
            func attempt() -> Subprocess.Result {
                pfctl(["-a", PFCompiler.anchor, "-f", "-"], input: Data(rules.utf8))
            }
            var r = attempt()
            guard r.status != 0 else { return r }
            for name in PFCompiler.Table.long { flushTable(name) }
            r = attempt()
            if r.status != 0, failOpen, loadedRules.map(PFCompiler.blocksByDefault) ?? true, flushAnchor() {
                r = attempt()
            }
            return r
        }

        @discardableResult
        private func flushTable(_ name: String) -> Subprocess.Result {
            loadedTables[name] = nil
            return pfctl(["-a", PFCompiler.anchor, "-t", name, "-T", "flush"])
        }

        /// Removes the rules and tables. The rules for single connections stay.
        private func flushAnchor() -> Bool {
            let r = pfctl(["-a", PFCompiler.anchor, "-F", "all"])
            // An anchor that never held rules cannot be flushed; that is fine.
            guard r.status == 0 || !anchorIsLoaded() else { return false }
            loadedRules = nil
            loadedTables = [:]
            return true
        }

        private func anchorIsLoaded() -> Bool {
            let rules = pfctl(["-a", PFCompiler.anchor, "-s", "rules"])
            // Any rule counts: paranoid mode names no table.
            return String(decoding: rules.output, as: UTF8.self).split(separator: "\n").contains {
                $0.hasPrefix("pass") || $0.hasPrefix("block") || $0.hasPrefix("anchor")
            }
        }

        private func failedLoad(_ message: String) {
            needsRetry = true
            fail(message)
        }

        /// Loads the rules for single connections. Returns false if pf refused them.
        @discardableResult
        func applyOverrides(_ overrides: [AppOverride]) -> Bool {
            guard active else { return false }
            let (kept, dropped) = PFCompiler.fitting(overrides)
            let text = PFCompiler.appRules(kept)
            let tooMany =
                dropped.isEmpty
                ? nil
                : "too many connections to apply every app rule: "
                    + dropped.map { "\($0.value) of \($0.key) are not covered" }.sorted().prefix(3)
                    .joined(separator: ", ")
            guard text != loadedAppRules else {
                appError = tooMany
                return true
            }
            let r =
                text.isEmpty
                ? pfctl(["-a", PFCompiler.appAnchor, "-F", "rules"])
                : pfctl(["-a", PFCompiler.appAnchor, "-f", "-"], input: Data(text.utf8))
            // An anchor that never held rules cannot be flushed; that is fine.
            guard r.status == 0 || text.isEmpty else {
                appError = "loading app rules failed: \(String(decoding: r.output.prefix(400), as: UTF8.self))"
                os_log("%{public}@", log: log, type: .error, appError ?? "")
                return false
            }
            appError = tooMany
            loadedAppRules = text
            return true
        }

        /// Checks that pf is on and the anchor is loaded, and restores them if not.
        func verify() {
            guard active else {
                // The main ruleset may have come back since start().
                if ensureMainRulesetHasAppleAnchor(allowLoad: false) {
                    active = true
                    error = nil
                    loadedRules = nil
                    loadedAppRules = nil
                    if let p = lastPolicy { apply(p) }
                }
                return
            }
            guard ensureMainRulesetHasAppleAnchor() else {
                active = false
                fail(PFController.replaced)
                return
            }
            let info = String(decoding: pfctl(["-s", "info"]).output, as: UTF8.self)
            if !info.contains("Status: Enabled") {
                os_log("pf was disabled by something else; re-enabling", log: log, type: .error)
                repairs += 1
                if let t = token { _ = pfctl(["-X", t]) }
                token = nil
                enable()
            }
            if needsRetry, let p = lastPolicy { apply(p) }
            // In promiscuous mode the anchor is empty on purpose.
            guard loadedRules != nil, lastPolicy?.panic == false else { return }
            if !anchorIsLoaded() {
                os_log("Informant anchor was flushed by something else; reloading", log: log, type: .error)
                repairs += 1
                loadedRules = nil
                loadedTables = [:]
                if let p = lastPolicy { apply(p) }
            }
            guard let apps = loadedAppRules, !apps.isEmpty else { return }
            let loaded = pfctl(["-a", PFCompiler.appAnchor, "-s", "rules"])
            if loaded.status != 0 || !String(decoding: loaded.output, as: UTF8.self).contains("port = ") {
                os_log("App rules were flushed by something else; reloading", log: log, type: .error)
                repairs += 1
                let r = pfctl(["-a", PFCompiler.appAnchor, "-f", "-"], input: Data(apps.utf8))
                // If that failed, the next `applyOverrides` tries again.
                loadedAppRules = r.status == 0 ? apps : nil
            }
        }

        /// Adds addresses to a table without a full reload. The next `apply`
        /// replaces the whole table.
        func addToTable(_ name: String, _ ips: [IPAddress]) {
            guard active, !ips.isEmpty else { return }
            _ = pfctl(["-a", PFCompiler.anchor, "-t", name, "-T", "add"] + ips.map(\.description))
            loadedTables[name] = nil
        }

        /// Drops existing pf states for `ip` so a new block applies at once.
        func killStates(to ip: IPAddress) {
            guard active else { return }
            let any = ip.family == .v4 ? "0.0.0.0/0" : "::/0"
            _ = pfctl(["-k", any, "-k", ip.description])
        }

        /// Removes all Informant rules (clean shutdown in fail-open mode).
        func flush() {
            _ = pfctl(["-a", PFCompiler.appAnchor, "-F", "rules"])
            loadedAppRules = nil
            _ = flushAnchor()
        }

        func releaseToken() {
            if let t = token {
                _ = pfctl(["-X", t])
                token = nil
                unlink(Paths.pfToken)
            }
        }

        private func enable() {
            let r = pfctl(["-E"])
            let text = String(decoding: r.output, as: UTF8.self)
            guard let range = text.range(of: #"Token\s*:\s*\d+"#, options: .regularExpression),
                let t = text[range].split(separator: ":").last?.trimmingCharacters(in: .whitespaces)
            else {
                fail("could not enable pf: \(text.prefix(200))")
                return
            }
            token = t
            // Tokens last until reboot, so record the boot time with it.
            try? FileSecurity.writeAtomically(Data("\(t) \(PFController.bootTime())\n".utf8), to: Paths.pfToken)
        }

        /// Releases a pf token left by an earlier daemon process since boot.
        /// A token from a previous boot is discarded without releasing it.
        private func releaseStaleToken() {
            defer { unlink(Paths.pfToken) }
            guard let data = FileManager.default.contents(atPath: Paths.pfToken) else { return }
            let parts = String(decoding: data, as: UTF8.self).split(whereSeparator: \.isWhitespace)
            guard parts.count == 2, parts[0].allSatisfy(\.isNumber), parts[0].count <= 20,
                Int(parts[1]) == PFController.bootTime()
            else { return }
            _ = pfctl(["-X", String(parts[0])])
        }

        static func bootTime() -> Int {
            var tv = timeval()
            var size = MemoryLayout<timeval>.size
            guard sysctlbyname("kern.boottime", &tv, &size, nil, 0) == 0 else { return 0 }
            return tv.tv_sec
        }

        /// Loads /etc/pf.conf if no main ruleset is loaded. A main ruleset from
        /// another program (some VPN kill switches) is left alone.
        private func ensureMainRulesetHasAppleAnchor(allowLoad: Bool = true) -> Bool {
            func mainRules() -> [Substring] {
                String(decoding: pfctl(["-s", "rules"]).output, as: UTF8.self).split(separator: "\n").filter { line in
                    let first = line.split(separator: " ").first ?? ""
                    return ["pass", "block", "anchor", "scrub", "nat", "rdr", "binat", "match", "load"].contains(
                        String(first))
                }
            }
            var rules = mainRules()
            if rules.contains(where: { $0.contains("anchor \"com.apple/*\"") }) { return true }
            guard allowLoad, rules.isEmpty else { return false }
            os_log("no main pf ruleset loaded; loading the unmodified /etc/pf.conf", log: log, type: .info)
            _ = pfctl(["-f", "/etc/pf.conf"])
            rules = mainRules()
            return rules.contains(where: { $0.contains("anchor \"com.apple/*\"") })
        }

        private func fail(_ message: String) {
            error = message
            os_log("%{public}@", log: log, type: .error, message)
        }

        private func pfctl(_ args: [String], input: Data? = nil) -> Subprocess.Result {
            Subprocess.run(Paths.pfctl, args, input: input, maxOutput: 256 * 1024, timeout: 30)
        }
    }
#endif
