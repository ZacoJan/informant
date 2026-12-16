import Foundation

/// Where lists may come from. A link must lead to a public website, never to
/// this Mac or the local network, however the address is written.
public enum ListSource {
    public static func checkedURL(_ text: String) throws -> URL {
        guard text.utf8.count <= 512, let u = URL(string: text), u.scheme?.lowercased() == "https",
            var host = u.host?.lowercased(), !host.isEmpty, u.user == nil, u.password == nil
        else { throw ValidationError("the link must be a plain https:// address") }
        guard u.port == nil || u.port == 443 else { throw ValidationError("the link must use the standard port") }
        if host.hasPrefix("["), host.hasSuffix("]") { host = String(host.dropFirst().dropLast()) }
        if host.hasSuffix(".") { host.removeLast() }
        let notPublic = ValidationError("the link must point to a public host")
        if let ip = IPAddress(host) {
            guard isPublic(ip) else { throw notPublic }
            return u
        }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        // A last part that starts with a digit is an address in disguise:
        // 2130706433, 127.1 and 0x7f.0.0.1 all mean this Mac.
        guard labels.count >= 2, let top = labels.last, let first = top.utf8.first, (0x61...0x7a).contains(first),
            labels.allSatisfy({ l in
                !l.isEmpty
                    && l.utf8.allSatisfy {
                        (0x61...0x7a).contains($0) || (0x30...0x39).contains($0) || $0 == 0x2d || $0 == 0x5f
                    }
            }),
            !["localhost", "local", "internal", "lan", "home", "intranet", "private", "corp", "arpa"].contains(top)
        else { throw notPublic }
        return u
    }

    /// Whether a website may live at this address. NAT64 networks show every
    /// website inside 64:ff9b::/96, so there the embedded address counts.
    public static func isPublic(_ ip: IPAddress) -> Bool {
        let ip = ip.unmapped
        if ip.family == .v6, CIDR("64:ff9b::/96")!.contains(ip), let v4 = IPAddress(bytes: ip.bytes.suffix(4)) {
            return isPublic(v4)
        }
        return !SpecialRanges.reserved.contains(ip)
    }

    /// Reads a list file. Only ordinary files, and never more than the limit,
    /// even if the file grows while it is being read.
    public static func readFile(_ path: String, limit: Int = FeedCatalog.maxDownloadBytes) throws -> Data {
        // Not blocking, or opening a named pipe would wait forever.
        let fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw ValidationError("That file could not be read.") }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else {
            throw ValidationError("That is not an ordinary file.")
        }
        var out = Data()
        var buffer = [UInt8](repeating: 0, count: 65536)
        while true {
            let n = read(fd, &buffer, buffer.count)
            if n < 0 && errno == EINTR { continue }
            guard n >= 0 else { throw ValidationError("That file could not be read.") }
            if n == 0 { return out }
            guard out.count + n <= limit else { throw ValidationError("That file is larger than \(limit >> 20) MB.") }
            out.append(contentsOf: buffer[0..<n])
        }
    }
}
