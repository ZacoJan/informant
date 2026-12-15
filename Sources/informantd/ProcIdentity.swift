#if os(macOS)
    import CInformant
    import Foundation
    import InformantCore
    import Security

    /// Looks up a process's code-signing identity. Results are cached by pid and
    /// start time, so a reused pid never gets another process's identity.
    final class ProcIdentity {
        private var cache: [Int32: (start: UInt64, info: AppInfo)] = [:]
        private let appleAnchor: SecRequirement? = {
            var r: SecRequirement?
            return SecRequirementCreateWithString("anchor apple" as CFString, [], &r) == errSecSuccess ? r : nil
        }()

        /// `fallbackName` is used if the process exited before it could be checked.
        func info(pid: Int32, fallbackName: String = "") -> AppInfo {
            let start = inf_proc_start_usec(pid)
            if let c = cache[pid] {
                // The process is gone. Its last known identity is the best answer.
                if (c.start == start && start != 0) || start == 0 { return c.info }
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
            var buf = [CChar](repeating: 0, count: 4096)
            let n = inf_proc_path(pid, &buf, UInt32(buf.count))
            let path = n > 0 ? String(cString: buf) : ""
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
            let identity: String
            if valid, let id = signingID, let team = teamID {
                identity = "\(team):\(id)"
            } else if valid, let id = signingID, let req = appleAnchor,
                SecCodeCheckValidity(code, [], req) == errSecSuccess
            {
                identity = "apple:\(id)"
            } else {
                // Ad-hoc signers choose their own identifier, so use the path.
                identity = "path:\(path)"
            }
            return AppInfo(
                identity: identity, displayName: name, path: path, teamID: valid ? teamID : nil,
                signed: valid && signingID != nil, pid: pid)
        }

        static func displayName(path: String, pid: Int32) -> String {
            guard !path.isEmpty else { return "pid \(pid)" }
            // Use the outermost .app name, so helper processes show their app's name.
            let comps = path.split(separator: "/")
            if let app = comps.first(where: { $0.hasSuffix(".app") }) {
                return AppInfo.cleanName(String(app.dropLast(4)), limit: 64)
            }
            return AppInfo.cleanName(String(comps.last ?? Substring(path)), limit: 64)
        }
    }
#endif
