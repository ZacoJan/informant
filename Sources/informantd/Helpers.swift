#if os(macOS)
    import CInformant
    import Foundation
    import InformantCore
    import os.log

    private let log = OSLog(subsystem: "com.informant.daemon", category: "helpers")

    /// Runs informant-dns. The daemon opens and filters the BPF devices (this
    /// needs root) and passes them to the helper, which parses packets as
    /// `nobody` in a sandbox. Its output is treated as untrusted.
    final class DNSHelperSupervisor {
        private let queue: DispatchQueue
        private let onRecord: (IPAddress, UInt32, String) -> Void
        private var pid: pid_t = 0
        private var source: DispatchSourceRead?
        private var lineBuffer = Data()
        private var interfaces: [String] = []
        private var backoff: TimeInterval = 1
        private(set) var running = false
        private(set) var restarts = 0
        var helperPID: pid_t { pid }

        init(queue: DispatchQueue, onRecord: @escaping (IPAddress, UInt32, String) -> Void) {
            self.queue = queue
            self.onRecord = onRecord
        }

        func run(interfaces: [String]) {
            guard interfaces != self.interfaces || !running else { return }
            self.interfaces = interfaces
            stop()
            start()
        }

        private func start() {
            guard FileSecurity.isRootOwned(Paths.dnsHelper) else {
                os_log("refusing to run %{public}@: not root-owned", log: log, type: .error, Paths.dnsHelper)
                return
            }
            var fds = [Int32]()
            var args = [String]()
            for name in interfaces.prefix(16) {
                var hdr: Int32 = 0, blen: Int32 = 0
                let fd = inf_bpf_open_dns(name, &hdr, &blen)
                guard fd >= 0 else { continue }
                args.append("\(3 + fds.count):\(hdr):\(blen)")
                fds.append(fd)
            }
            defer { fds.forEach { close($0) } }
            guard !fds.isEmpty,
                let (p, _, out) = Subprocess.spawn(
                    Paths.dnsHelper, args, inherit: fds, wantInput: false, mergeStderr: false)
            else {
                scheduleRestart()
                return
            }
            pid = p
            running = true
            let src = DispatchSource.makeReadSource(fileDescriptor: out, queue: queue)
            src.setEventHandler { [weak self] in self?.readAvailable(out) }
            src.setCancelHandler { close(out) }
            src.resume()
            source = src
        }

        private func readAvailable(_ fd: Int32) {
            var buf = [UInt8](repeating: 0, count: 16384)
            let n = read(fd, &buf, buf.count)
            if n <= 0 {
                stop()
                scheduleRestart()
                return
            }
            backoff = 1
            lineBuffer.append(contentsOf: buf[0..<n])
            while let nl = lineBuffer.firstIndex(of: 0x0a) {
                let line = lineBuffer[lineBuffer.startIndex..<nl]
                lineBuffer.removeSubrange(lineBuffer.startIndex...nl)
                if let s = String(data: line, encoding: .utf8), let rec = HelperProtocol.parseDNSLine(Substring(s)) {
                    onRecord(rec.0, rec.1, rec.2)
                }
            }
            if lineBuffer.count > HelperProtocol.maxLineLength { lineBuffer.removeAll() }
        }

        func stop() {
            source?.cancel()
            source = nil
            if pid > 0 {
                Self.terminate(pid)
                pid = 0
            }
            running = false
            lineBuffer.removeAll()
        }

        /// Sends SIGTERM, then SIGKILL if the child is still running after a second.
        static func terminate(_ pid: pid_t) {
            kill(pid, SIGTERM)
            var st: Int32 = 0
            for _ in 0..<20 {
                let r = waitpid(pid, &st, WNOHANG)
                if r == pid || (r < 0 && errno != EINTR) { return }
                usleep(50_000)
            }
            kill(pid, SIGKILL)
            while waitpid(pid, &st, 0) < 0 && errno == EINTR {}
        }

        private func scheduleRestart() {
            restarts += 1
            let delay = backoff
            backoff = min(backoff * 2, 60)
            queue.asyncAfter(deadline: .now() + delay) { [weak self] in
                guard let self = self, !self.running else { return }
                self.start()
            }
        }
    }

    /// Downloads a feed through the sandboxed informant-feeds helper and checks
    /// everything it returns.
    enum FeedFetcher {
        struct Result {
            var entries: [CIDR]
            var rejected: Int
        }

        static func fetch(_ feed: FeedSource) throws -> Result {
            guard FileSecurity.isRootOwned(Paths.feedsHelper) else {
                throw ValidationError("feeds helper is not root-owned")
            }
            let r = Subprocess.run(
                Paths.feedsHelper, [feed.url], maxOutput: 8 * 1024 * 1024, timeout: 90,
                mergeStderr: false)
            let text = String(decoding: r.output, as: UTF8.self)
            guard r.status == 0, !r.truncated else {
                let msg = text.split(separator: "\n").last.map(String.init) ?? "exit \(r.status)"
                throw ValidationError("download failed: \(msg.prefix(200))")
            }
            // The final "# end <count>" line shows the output is complete.
            let lines = text.split(separator: "\n")
            guard let last = lines.last, last.hasPrefix("# end "), let count = Int(last.dropFirst(6)) else {
                throw ValidationError("incomplete helper output")
            }
            let parsed = FeedParser.parse(text)
            guard parsed.entries.count == count else { throw ValidationError("helper output failed validation") }
            return Result(entries: parsed.entries, rejected: parsed.rejected)
        }
    }
#endif
