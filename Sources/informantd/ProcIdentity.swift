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

        /// The process that made a socket: its unique id, and its program's UUID at the time.
        /// Zero when NetworkStatistics does not say.
        struct Creator: Equatable {
            var upid: UInt64 = 0
            var uuid: [UInt8] = []
        }

        /// `fallbackName` is used if the process exited before it could be checked. With
        /// `creator`, the identity is only that of the program that made the socket: a socket
        /// handed on before its process ran another program, or kept by a pid that is now
        /// another process's, gets none that a rule can match.
        func info(pid: Int32, fallbackName: String = "", creator: Creator = Creator()) -> AppInfo {
            let start = inf_proc_start_usec(pid)
            var upid: UInt64 = 0
            var uuid = [UInt8](repeating: 0, count: 16)
            let alive = start != 0 && inf_proc_unique(pid, &upid, &uuid) != 0
            let owner = SocketOwner.check(
                creatorID: creator.upid, creatorProgram: creator.uuid, nowID: start == 0 ? nil : (alive ? upid : 0),
                nowProgram: alive ? uuid : [])
            if owner != .same {
                let name = AppInfo.cleanName(fallbackName.isEmpty ? "pid \(pid)" : fallbackName)
                let changed = owner == .changedProgram
                return AppInfo(
                    identity: (changed ? "changed:" : "exited:") + name,
                    displayName: name + (changed ? " (changed program)" : " (exited)"), path: "", teamID: nil,
                    signed: false, pid: pid)
            }
            if let c = cache[pid] {
                // A process keeps its pid and start time when it runs another
                // program in its place, so compare the program too.
                if c.start == start, c.info.path == ProcIdentity.path(pid: pid) { return c.info }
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
            // The team must also be the one in the certificate, not only written in the signature.
            // App Store apps carry Apple's certificate, which Apple gives only the team's own apps.
            if valid, let id = signingID, let team = teamID, meets(appleIssued),
                team.count == 10, team.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }),
                meets(
                    ProcIdentity.requirement(
                        "anchor apple generic and (certificate leaf[subject.OU] = \"\(team)\""
                            + " or certificate leaf[field.1.2.840.113635.100.6.1.9] exists)"))
            {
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
