#if os(macOS)
    import Foundation

    enum Paths {
        static let support = "/Library/Application Support/Informant"
        static let config = support + "/config.json"
        static let feeds = support + "/feeds"
        /// Address ranges of the networks that the user or a list names. Not a valid feed id, so no list can use this name.
        static let networks = feeds + "/_networks.txt"
        /// Table files that pf loads with the anchor rules.
        static let tables = support + "/tables"
        /// Hourly traffic totals, one file per day.
        static let statistics = support + "/statistics"
        static let geoIP = support + "/dbip-country-lite.mmdb"
        /// Code hashes of the app builds allowed to connect (written by the installer).
        static let trustedClients = support + "/trusted-clients.json"
        static let pfToken = support + "/pf.token"
        static let helpers = "/Library/PrivilegedHelperTools"
        static let dnsHelper = helpers + "/informant-dns"
        static let feedsHelper = helpers + "/informant-feeds"
        static let pfctl = "/sbin/pfctl"
        static let appPath = "/Applications/Informant.app"
    }

    enum FileSecurity {
        /// True if `path` and all its parent directories are owned by root and
        /// writable only by root.
        static func isRootOwned(_ path: String) -> Bool {
            var p = (path as NSString).standardizingPath
            while true {
                var st = stat()
                guard lstat(p, &st) == 0 else { return false }
                if st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH)) != 0 {
                    // Shared directories like /tmp are not safe either.
                    return false
                }
                if p == "/" { return true }
                p = (p as NSString).deletingLastPathComponent
                if p.isEmpty { return true }
            }
        }

        static func writeAtomically(_ data: Data, to path: String) throws {
            let dir = (path as NSString).deletingLastPathComponent
            try FileManager.default.createDirectory(
                atPath: dir, withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o755])
            let tmp = path + ".tmp-\(getpid())"
            let fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0o600)
            guard fd >= 0 else { throw POSIXError(.init(rawValue: errno) ?? .EIO) }
            let ok = data.withUnsafeBytes { raw -> Bool in
                var off = 0
                while off < raw.count {
                    let n = write(fd, raw.baseAddress! + off, raw.count - off)
                    if n <= 0 { return false }
                    off += n
                }
                return fsync(fd) == 0
            }
            close(fd)
            guard ok, rename(tmp, path) == 0 else {
                unlink(tmp)
                throw POSIXError(.EIO)
            }
        }
    }
#endif
