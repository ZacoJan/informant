#if os(macOS)
    import CInformant
    import Foundation
    import InformantCore
    import Security

    /// Looks up a process's code-signing identity. Results are cached by pid and
    /// start time, so a reused pid never gets another process's identity.
    final class ProcIdentity {
        private var cache: [Int32: (start: UInt64, info: AppInfo)] = [:]
        /// Apple's own programs.
        private let appleAnchor = ProcIdentity.requirement("anchor apple")
        /// Anything signed with a certificate that Apple issued.
        private let appleIssued = ProcIdentity.requirement("anchor apple generic")

        private static func requirement(_ text: String) -> SecRequirement? {
            var r: SecRequirement?
            return SecRequirementCreateWithString(text as CFString, [], &r) == errSecSuccess ? r : nil
        }

        /// `fallbackName` is used if the process exited before it could be checked.
        func info(pid: Int32, fallbackName: String = "") -> AppInfo {
            let start = inf_proc_start_usec(pid)
            if let c = cache[pid] {
                // The process is gone. Its last known identity is the best answer.
                if start == 0 { return c.info }
                // A process keeps its pid and start time when it runs another
                // program in its place, so compare the program too.
                if c.start == start, c.info.path == ProcIdentity.path(pid: pid) { return c.info }
            }
            if start == 0, !fallbackName.isEmpty {
                let name = AppInfo.cleanName(fallbackName)
                return AppInfo(
                    identity: "exited:\(name)", displayName: name + " (exited)", path: "", teamID: nil,
                    signed: false, pid: pid)
            }
            let info = resolve(pid: pid)
            if cache.count > 4096 { cache.removeAll(keepingCapacity: true) }
            cache[pid] = (start, info)
            return info
        }

        private func resolve(pid: Int32) -> AppInfo {
            let path = ProcIdentity.path(pid: pid)
            let name = ProcIdentity.displayName(path: path, pid: pid)

            var code: SecCode?
            let attrs = [kSecGuestAttributePid: pid] as CFDictionary
            guard !path.isEmpty, SecCodeCopyGuestWithAttributes(nil, attrs, [], &code) == errSecSuccess, let code = code
            else {
                return AppInfo(
                    identity: path.isEmpty ? "pid:\(pid)" : "path:\(path)", displayName: name, path: path,
                    teamID: nil, signed: false, pid: pid)
            }
            // Check the kernel's validity flag only. Hashing every binary is too slow.
            let valid = SecCodeCheckValidity(code, [], nil) == errSecSuccess
            var staticCode: SecStaticCode?
            var signingID: String?, teamID: String?
            if SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let sc = staticCode {
                var dict: CFDictionary?
                if SecCodeCopySigningInformation(sc, SecCSFlags(rawValue: kSecCSSigningInformation), &dict)
                    == errSecSuccess,
                    let d = dict as? [String: Any]
                {
                    signingID = d[kSecCodeInfoIdentifier as String] as? String
                    teamID = d[kSecCodeInfoTeamIdentifier as String] as? String
                }
            }
            func meets(_ r: SecRequirement?) -> Bool {
                r.map { SecCodeCheckValidity(code, [], $0) == errSecSuccess } ?? false
            }
            // Anyone can write any team or identifier into a signature, so both
            // count only if Apple issued the certificate. Otherwise use the path.
            let identity: String
            if valid, let id = signingID, let team = teamID, meets(appleIssued) {
                identity = "\(team):\(id)"
            } else if valid, let id = signingID, meets(appleAnchor) {
                identity = "apple:\(id)"
                teamID = nil
            } else {
                return AppInfo(
                    identity: "path:\(path)", displayName: name, path: path, teamID: nil, signed: false, pid: pid)
            }
            return AppInfo(
                identity: identity, displayName: name, path: path, teamID: teamID, signed: true, pid: pid)
        }

        private static func path(pid: Int32) -> String {
            var buf = [CChar](repeating: 0, count: 4096)
            return inf_proc_path(pid, &buf, UInt32(buf.count)) > 0 ? String(cString: buf) : ""
        }

        static func displayName(path: String, pid: Int32) -> String {
            guard !path.isEmpty else { return "pid \(pid)" }
            // Use the outermost .app name, so helper processes show their app's name.
            let comps = path.split(separator: "/")
            func named(_ s: String) -> String {
                let name = AppInfo.cleanName(s, limit: 64)
                return name.allSatisfy(\.isWhitespace) ? "(no name)" : name
            }
            if let app = comps.first(where: { $0.hasSuffix(".app") }) {
                return named(String(app.dropLast(4)))
            }
            return named(String(comps.last ?? Substring(path)))
        }
    }
#endif
