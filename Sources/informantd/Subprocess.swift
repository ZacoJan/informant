#if os(macOS)
    import CInformant
    import Foundation

    /// Runs a program directly (never through a shell) with optional input, a
    /// size limit on output and a timeout.
    enum Subprocess {
        struct Result {
            var status: Int32
            var output: Data
            var truncated: Bool
        }

        /// `reaped` is only used while holding `lock`.
        private final class Child: @unchecked Sendable {
            let lock = NSLock()
            var reaped = false
        }

        static func run(
            _ path: String, _ args: [String], input: Data? = nil, inherit: [Int32] = [],
            maxOutput: Int = 1 << 20, timeout: TimeInterval = 30, mergeStderr: Bool = true
        ) -> Result {
            guard
                let (pid, inFD, outFD) = spawn(
                    path, args, inherit: inherit, wantInput: input != nil,
                    mergeStderr: mergeStderr)
            else {
                return Result(status: -1, output: Data(), truncated: false)
            }
            if let input = input, inFD >= 0 {
                DispatchQueue.global().async {
                    input.withUnsafeBytes { raw in
                        var off = 0
                        while off < raw.count {
                            let n = write(inFD, raw.baseAddress! + off, raw.count - off)
                            if n < 0 && errno == EINTR { continue }
                            if n <= 0 { break }
                            off += n
                        }
                    }
                    close(inFD)
                }
            }
            // Never signal a pid that was already reaped and may be reused.
            let child = Child()
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout) {
                child.lock.lock()
                if !child.reaped { kill(pid, SIGKILL) }
                child.lock.unlock()
            }

            var out = Data()
            var truncated = false
            var buf = [UInt8](repeating: 0, count: 65536)
            while true {
                let n = read(outFD, &buf, buf.count)
                if n < 0 && errno == EINTR { continue }
                if n <= 0 { break }
                if out.count + n <= maxOutput { out.append(contentsOf: buf[0..<n]) } else { truncated = true }
            }
            close(outFD)
            // It may close its output and go on running, so never hold the lock
            // while waiting: the timeout needs it.
            var status: Int32 = 0
            var pause: UInt32 = 500
            while true {
                child.lock.lock()
                let r = waitpid(pid, &status, WNOHANG)
                let gone = r == pid || (r < 0 && errno != EINTR)
                if gone { child.reaped = true }
                // Without an exit status, count it as failed.
                if r < 0 { status = SIGKILL }
                child.lock.unlock()
                if gone { break }
                usleep(pause)
                pause = min(pause * 2, 50_000)
            }
            let code: Int32 = (status & 0x7f) == 0 ? (status >> 8) & 0xff : -1
            return Result(status: code, output: out, truncated: truncated)
        }

        /// Starts a long-running child whose output is read as it arrives.
        static func spawn(
            _ path: String, _ args: [String], inherit: [Int32], wantInput: Bool,
            mergeStderr: Bool
        ) -> (pid_t, Int32, Int32)? {
            let argv: [UnsafeMutablePointer<CChar>?] = ([path] + args).map { strdup($0) } + [nil]
            defer { argv.forEach { free($0) } }
            var inFD: Int32 = -1, outFD: Int32 = -1
            let pid: pid_t = argv.withUnsafeBufferPointer { av in
                inherit.withUnsafeBufferPointer { fds in
                    wantInput
                        ? inf_spawn(
                            path, av.baseAddress, fds.baseAddress, Int32(fds.count), &inFD, &outFD, mergeStderr ? 1 : 0)
                        : inf_spawn(
                            path, av.baseAddress, fds.baseAddress, Int32(fds.count), nil, &outFD, mergeStderr ? 1 : 0)
                }
            }
            return pid > 0 ? (pid, inFD, outFD) : nil
        }
    }
#endif
